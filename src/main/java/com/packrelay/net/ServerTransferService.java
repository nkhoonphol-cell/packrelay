package com.packrelay.net;

import com.mojang.authlib.GameProfile;
import com.packrelay.core.Manifest;
import com.packrelay.core.PackRelayConstants;
import com.packrelay.core.PathsPolicy;
import com.packrelay.mixin.ServerLoginAccessor;
import com.packrelay.security.ServerIdentity;
import com.packrelay.server.PackPublisher;
import com.packrelay.server.PublisherConfig;
//? if >=1.20.5 {
/*import net.fabricmc.fabric.api.networking.v1.LoginPacketSender;*/
//?}
import net.fabricmc.fabric.api.networking.v1.PacketByteBufs;
import net.fabricmc.fabric.api.networking.v1.PacketSender;
import net.fabricmc.fabric.api.networking.v1.ServerLoginNetworking;
import net.fabricmc.loader.api.FabricLoader;
import net.minecraft.network.ClientConnection;
import net.minecraft.network.PacketByteBuf;
import net.minecraft.server.MinecraftServer;
import net.minecraft.server.network.ServerLoginNetworkHandler;
import net.minecraft.text.Text;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import java.io.EOFException;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.SocketAddress;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.*;
import java.util.function.Consumer;
import java.util.function.Predicate;

/** Server-side login transfer orchestrator with transport-security enforcement, access checks, and error sanitization. */
public final class ServerTransferService {
    public static final Logger LOG = LoggerFactory.getLogger(PackRelayConstants.DISPLAY_NAME);
    static final Map<ServerLoginNetworkHandler, ServerSession> SESSIONS = new ConcurrentHashMap<>();
    private static final Object PUBLISH_LOCK = new Object();

    private static volatile PackPublisher.PublishedPack published;
    private static volatile PublisherConfig activeConfig;
    private static volatile ServerIdentity.KeyMaterial serverIdentity;
    private static volatile ExecutorService io;
    private static volatile boolean publishing;
    private static volatile String lastPublicationError;
    private static Path game;

    private ServerTransferService() {}

    /** Marker exception whose message is guaranteed static and safe to display to remote clients. */
    static final class SafeClientError extends IOException {
        SafeClientError(String clientMessage) {
            super(clientMessage);
        }
    }

    public static boolean pending(Object handler) {
        return SESSIONS.containsKey(handler);
    }

    public static void onServerStarted(MinecraftServer server) {
        if (server.isSingleplayer()) {
            return;
        }
        if (!server.isOnlineMode()) {
            LOG.warn("Server is running with online-mode=false. PackRelay will only serve files to loopback connections (127.0.0.1 / ::1); remote clients will be rejected.");
        }
        try {
            game = PathsPolicy.gameRoot(FabricLoader.getInstance().getGameDir());
            serverIdentity = ServerIdentity.loadOrCreateServerKey(game);
            LOG.info("PackRelay server Ed25519 fingerprint: {}", serverIdentity.fingerprint());
            io = new ThreadPoolExecutor(2, 2, 0, TimeUnit.MILLISECONDS, new ArrayBlockingQueue<>(16), r -> {
                Thread t = new Thread(r, "PackRelay-ServerIO");
                t.setDaemon(true);
                return t;
            }, new ThreadPoolExecutor.AbortPolicy());
            publish(true);
        } catch (Exception e) {
            lastPublicationError = e.getMessage();
            LOG.error("PackRelay initialization failed: {}", lastPublicationError, e);
        }
    }

    public static void onServerStopping() {
        // Leave session gates uncompleted so Fabric's ServerLoginNetworkAddon.queryTick() never invokes acceptPlayer().
        SESSIONS.clear();
        ExecutorService worker;
        synchronized (PUBLISH_LOCK) {
            published = null;
            activeConfig = null;
            worker = io;
            io = null;
        }
        if (worker != null) {
            worker.shutdownNow();
        }
    }

    public static void onEndTick(MinecraftServer server) {
        onEndTick(server::execute, ServerTransferService::isHandlerOpen, System.nanoTime());
    }

    static boolean isHandlerOpen(ServerLoginNetworkHandler handler) {
        if (handler instanceof ServerLoginAccessor accessor) {
            ClientConnection conn = accessor.packrelay$connection();
            return conn != null && conn.isOpen();
        }
        return true;
    }

    static void onEndTick(Consumer<Runnable> serverExecutor, long now) {
        onEndTick(serverExecutor, ServerTransferService::isHandlerOpen, now);
    }

    static void onEndTick(
            Consumer<Runnable> serverExecutor,
            Predicate<ServerLoginNetworkHandler> connectionOpen,
            long now
    ) {
        SESSIONS.forEach((handler, session) -> {
            if (!connectionOpen.test(handler)) {
                // Another mod closed the socket directly; reap the slot without completing session.gate.
                SESSIONS.remove(handler, session);
                return;
            }
            String timeoutReason = session.timeoutReason(now);
            if (timeoutReason != null) {
                reject(serverExecutor, handler, session, timeoutReason);
            } else if (session.beginPulseIfDue(now) && SESSIONS.get(handler) == session) {
                session.sender.sendPacket(Wire.PULSE, PacketByteBufs.create());
            }
        });
    }

    public static void onQueryStart(
            ServerLoginNetworkHandler handler,
            MinecraftServer server,
            //? if >=1.20.5 {
            /*LoginPacketSender sender,*/
            //?} else {
            PacketSender sender,
            //?}
            ServerLoginNetworking.LoginSynchronizer synchronizer
    ) {
        if (server.isSingleplayer()) {
            return;
        }
        ServerLoginAccessor accessor = (ServerLoginAccessor) handler;
        ClientConnection conn = accessor.packrelay$connection();
        if (conn == null || !conn.isOpen()) {
            // An earlier-phase mod already disconnected this login handler; never allocate a slot or send an offer.
            return;
        }
        PackPublisher.PublishedPack offer = published;
        PublisherConfig cfg = activeConfig;
        if (offer == null) {
            String message = publishing
                    ? "PackRelay is preparing the server files. Reconnect shortly."
                    : "PackRelay has no active delivery. Ask the server operator to check the publication.";
            earlyDisconnect(handler, synchronizer, message);
            return;
        }

        SocketAddress rawAddress = conn.getAddress();
        InetAddress peerIp = rawAddress instanceof InetSocketAddress peer ? peer.getAddress() : null;
        if (!isTransportAllowed(server.isOnlineMode(), conn.isEncrypted(), peerIp)) {
            earlyDisconnect(handler, synchronizer,
                    "PackRelay requires online-mode and an encrypted connection for remote file delivery.");
            return;
        }

        GameProfile profile = accessor.packrelay$profile();
        String accessDenied = SessionAdmission.checkAccess(SessionAdmission.fromServer(server), profile, rawAddress);
        if (accessDenied != null) {
            earlyDisconnect(handler, synchronizer, accessDenied);
            return;
        }

        UUID playerId = SessionAdmission.profileId(profile);
        int maxSessions = cfg != null ? cfg.maxSessions() : PackRelayConstants.DEFAULT_MAX_SESSIONS;
        int maxPerIp = cfg != null ? cfg.maxSessionsPerIp() : PackRelayConstants.DEFAULT_MAX_SESSIONS_PER_IP;
        ServerSession session;
        synchronized (SESSIONS) {
            String denied = SessionAdmission.admissionError(SESSIONS.values(), playerId, peerIp, maxSessions, maxPerIp);
            if (denied != null) {
                earlyDisconnect(handler, synchronizer, denied);
                return;
            }
            session = new ServerSession(offer, sender, playerId, peerIp, System.nanoTime());
            SESSIONS.put(handler, session);
        }
        synchronizer.waitFor(session.gate);
        sender.sendPacket(Wire.OFFER, Wire.writeOffer(offer.encoded(), offer.publicKeyX509(), offer.signature()));
    }

    /**
     * Every early disconnect in QUERY_START MUST also park the Fabric LoginSynchronizer with an incomplete
     * future so queryTick() never falls through synchronously to acceptPlayer().
     */
    public static void earlyDisconnect(
            ServerLoginNetworkHandler handler,
            ServerLoginNetworking.LoginSynchronizer synchronizer,
            String message
    ) {
        earlyDisconnect(handler::disconnect, synchronizer::waitFor, message);
    }

    static void earlyDisconnect(
            Consumer<Text> disconnectAction,
            Consumer<CompletableFuture<?>> waitForAction,
            String message
    ) {
        disconnectAction.accept(Text.literal(message));
        waitForAction.accept(new CompletableFuture<>());
    }

    public static boolean isTransportAllowed(boolean onlineMode, boolean encrypted, InetAddress peerIp) {
        boolean loopback = peerIp != null && peerIp.isLoopbackAddress();
        return loopback || (onlineMode && encrypted);
    }

    public static void onDisconnect(ServerLoginNetworkHandler handler) {
        // Leave session.gate uncompleted so queryTick() cannot invoke acceptPlayer() on a disconnected handler.
        SESSIONS.remove(handler);
    }

    public static void onPulseResponse(
            MinecraftServer server,
            ServerLoginNetworkHandler handler,
            boolean understood,
            PacketByteBuf buf,
            ServerLoginNetworking.LoginSynchronizer synchronizer,
            PacketSender sender
    ) {
        onPulseResponse(server::execute, handler, understood, buf);
    }

    static void onPulseResponse(
            Consumer<Runnable> serverExecutor,
            ServerLoginNetworkHandler handler,
            boolean understood,
            PacketByteBuf buf
    ) {
        ServerSession s = SESSIONS.get(handler);
        if (s == null) {
            return;
        }
        if (!understood || buf.isReadable()) {
            reject(serverExecutor, handler, s, "PackRelay keepalive failed.");
            return;
        }
        s.ackPulse(System.nanoTime());
    }

    public static void onOfferOrFileResponse(
            MinecraftServer server,
            ServerLoginNetworkHandler handler,
            boolean understood,
            PacketByteBuf buf,
            ServerLoginNetworking.LoginSynchronizer synchronizer,
            PacketSender sender
    ) {
        onOfferOrFileResponse(server::execute, server.getVersion(), handler, understood, buf);
    }

    static void onOfferOrFileResponse(
            Consumer<Runnable> serverExecutor,
            ServerLoginNetworkHandler handler,
            boolean understood,
            PacketByteBuf buf
    ) {
        onOfferOrFileResponse(serverExecutor, null, handler, understood, buf);
    }

    static void onOfferOrFileResponse(
            Consumer<Runnable> serverExecutor,
            String mcVersion,
            ServerLoginNetworkHandler handler,
            boolean understood,
            PacketByteBuf buf
    ) {
        ServerSession s = SESSIONS.get(handler);
        if (s == null) {
            return;
        }
        if (!understood) {
            String msg = (mcVersion != null && !mcVersion.isBlank())
                    ? "Install PackRelay for Fabric " + mcVersion + " once to join this server."
                    : "Install the matching PackRelay for Fabric version once to join this server.";
            reject(serverExecutor, handler, s, msg);
            return;
        }
        try {
            long now = System.nanoTime();
            int action = buf.readUnsignedByte();
            String revision = buf.readString(64);
            if (!revision.equals(s.pack.revision()) || s.isExpired(now)) {
                throw new SafeClientError("PackRelay delivery revision expired. Reconnect to try again.");
            }
            if (action == Wire.READY) {
                if (buf.isReadable() || !s.canReady()) {
                    throw new SafeClientError("PackRelay protocol error: invalid ready response.");
                }
                if (SESSIONS.remove(handler, s)) {
                    s.gate.complete(null);
                }
                return;
            }
            if (action == Wire.DECLINE || action == Wire.FINISHED) {
                if (buf.isReadable()) {
                    throw new SafeClientError("PackRelay protocol error: unexpected trailing data.");
                }
                reject(serverExecutor, handler, s, action == Wire.FINISHED
                        ? "PackRelay download complete. Apply the files and reopen Minecraft."
                        : "PackRelay changes were not accepted.");
                return;
            }
            if (action == Wire.CDN_SYNC) {
                if (buf.isReadable()) {
                    throw new SafeClientError("PackRelay protocol error: unexpected trailing sync data.");
                }
                try {
                    s.beginCdnSync(now);
                } catch (IOException syncError) {
                    throw new SafeClientError("PackRelay protocol error: " + syncError.getMessage());
                }
                serverExecutor.accept(() -> {
                    if (SESSIONS.get(handler) != s) {
                        return;
                    }
                    s.sender.sendPacket(Wire.FILE, Wire.cdnSyncAck());
                });
                return;
            }
            if (action != Wire.REQUEST) {
                throw new SafeClientError("PackRelay protocol error: unknown response action.");
            }
            int index = buf.readVarInt();
            long offset = buf.readLong();
            if (buf.isReadable()) {
                throw new SafeClientError("PackRelay protocol error: unexpected trailing request data.");
            }
            if (index < 0 || index >= s.pack.manifest().entries().size()) {
                throw new SafeClientError("PackRelay protocol error: invalid file index.");
            }
            Manifest.Entry e = s.pack.manifest().entries().get(index);
            if (e.action() != Manifest.Action.DELIVER || offset < 0 || offset >= e.size()) {
                throw new SafeClientError("PackRelay protocol error: invalid file request.");
            }
            try {
                s.beginRequest(index, offset, now);
            } catch (IOException seqError) {
                throw new SafeClientError("PackRelay protocol error: " + seqError.getMessage());
            }
            ExecutorService worker = io;
            if (worker == null) {
                throw new SafeClientError("Server is shutting down. Reconnect later.");
            }
            try {
                worker.execute(() -> sendChunk(serverExecutor, handler, s, index, offset, e));
            } catch (RejectedExecutionException full) {
                throw new SafeClientError("Server I/O queue is busy. Reconnect shortly.");
            }
        } catch (Exception e) {
            reject(serverExecutor, handler, s, sanitizeClientError("PackRelay login response error", e));
        }
    }

    private static void sendChunk(
            Consumer<Runnable> serverExecutor,
            ServerLoginNetworkHandler handler,
            ServerSession s,
            int index,
            long offset,
            Manifest.Entry entry
    ) {
        try {
            int size = (int) Math.min(Manifest.CHUNK_BYTES, entry.size() - offset);
            byte[] bytes = new byte[size];
            Path object = s.pack.objects().resolve(entry.sha256());
            if (PathsPolicy.isLinked(object) || !Files.isRegularFile(object, LinkOption.NOFOLLOW_LINKS)) {
                throw new IOException("Published object missing or linked: " + object);
            }
            try (FileChannel f = FileChannel.open(object, StandardOpenOption.READ)) {
                f.position(offset);
                ByteBuffer b = ByteBuffer.wrap(bytes);
                while (b.hasRemaining()) {
                    if (f.read(b) < 0) {
                        throw new EOFException("Published object truncated: " + object);
                    }
                }
            }
            s.completeChunk(size, System.nanoTime());
            serverExecutor.accept(() -> {
                if (SESSIONS.get(handler) != s) {
                    return;
                }
                PacketByteBuf buf = PacketByteBufs.create();
                buf.writeVarInt(index);
                buf.writeLong(offset);
                buf.writeByteArray(bytes);
                s.sender.sendPacket(Wire.FILE, buf);
            });
        } catch (Exception e) {
            reject(serverExecutor, handler, s, sanitizeClientError("PackRelay file chunk send failed", e));
        }
    }

    /** Logs full error/stack server-side and returns a sanitized static message with zero host paths. */
    public static String sanitizeClientError(String context, Throwable error) {
        if (error instanceof SafeClientError safe) {
            LOG.debug("{}: {}", context, safe.getMessage());
            return safe.getMessage();
        }
        LOG.warn("{}: {}", context, error == null ? "unknown" : error.getMessage(), error);
        return "PackRelay transfer failed due to a server error. Contact the server administrator.";
    }

    static boolean reject(
            Consumer<Runnable> serverExecutor,
            ServerLoginNetworkHandler handler,
            ServerSession expected,
            String reason
    ) {
        // Atomically evict the expected session before queuing disconnect and never complete session.gate,
        // so Wire.READY and reject() are strictly mutually exclusive and neither queryTick() nor a pipelined
        // Wire.READY can invoke acceptPlayer() on a rejected login handler.
        if (!SESSIONS.remove(handler, expected)) {
            return false;
        }
        serverExecutor.accept(() -> handler.disconnect(Text.literal(reason)));
        return true;
    }

    public static String publicationStatus() {
        String state = publishing ? "Publishing" : "Idle";
        PackPublisher.PublishedPack active = published;
        ServerIdentity.KeyMaterial id = serverIdentity;
        String fp = id == null ? "unavailable" : id.fingerprint();
        String status = state + ". Key: " + fp + ". Active delivery: " + (active == null ? "none" : describe(active));
        String error = lastPublicationError;
        return error == null ? status : status + ". Last publication failed: " + error;
    }

    private static String describe(PackPublisher.PublishedPack delivery) {
        Manifest manifest = delivery.manifest();
        String description = "'%s' revision %s: %d instructions, %d bytes".formatted(
                manifest.name(), delivery.revision().substring(0, 12), manifest.entries().size(), manifest.bytes());
        return delivery.excluded() < 0 ? description : description + "; excluded " + delivery.excluded() + " files";
    }

    /** Returns a command error string when publication could not be queued, or null on success. */
    public static synchronized String publish(boolean restoreOnFailure) {
        ExecutorService worker = io;
        if (worker == null || serverIdentity == null) {
            return "PackRelay publisher is unavailable on this server. Check the server log.";
        }
        if (publishing) {
            return "PackRelay is already publishing. Run /packrelay status to check the result.";
        }
        publishing = true;
        try {
            worker.execute(() -> {
                try {
                    PublisherConfig config = PublisherConfig.load(game);
                    PackPublisher.PublishedPack next = PackPublisher.publish(game, config, serverIdentity);
                    synchronized (PUBLISH_LOCK) {
                        if (io == null) {
                            return;
                        }
                        published = next;
                        activeConfig = config;
                        lastPublicationError = null;
                    }
                    LOG.info("Published {}", describe(next));
                } catch (Exception e) {
                    lastPublicationError = e.getMessage();
                    if (restoreOnFailure && published == null && io != null) {
                        try {
                            PublisherConfig config = PublisherConfig.load(game);
                            PackPublisher.PublishedPack restored = PackPublisher.restore(game, config, serverIdentity);
                            synchronized (PUBLISH_LOCK) {
                                if (io == null) {
                                    return;
                                }
                                published = restored;
                                activeConfig = config;
                            }
                            LOG.warn("Restored {}", describe(restored));
                        } catch (Exception restoreError) {
                            LOG.warn("Previous delivery unavailable: {}", restoreError.getMessage());
                        }
                    }
                    PackPublisher.PublishedPack active = published;
                    LOG.error("Publication failed; {}: {}",
                            active == null ? "no active delivery" : "previous delivery remains active",
                            lastPublicationError);
                } finally {
                    publishing = false;
                }
            });
        } catch (RejectedExecutionException e) {
            publishing = false;
            return "PackRelay's work queue is full. Retry /packrelay publish shortly.";
        }
        return null;
    }
}
