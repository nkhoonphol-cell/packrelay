package com.packrelay.client;

import com.packrelay.client.ui.DeliveryScreen;
import com.packrelay.core.Manifest;
import com.packrelay.mixin.ClientLoginAccessor;
import com.packrelay.net.Wire;
import com.packrelay.security.ModrinthVerifier;
import net.fabricmc.api.ClientModInitializer;
import net.fabricmc.fabric.api.client.event.lifecycle.v1.ClientLifecycleEvents;
import net.fabricmc.fabric.api.client.event.lifecycle.v1.ClientTickEvents;
import net.fabricmc.fabric.api.client.networking.v1.ClientLoginNetworking;
import net.fabricmc.fabric.api.client.networking.v1.ClientPlayConnectionEvents;
import net.fabricmc.fabric.api.networking.v1.PacketByteBufs;
import net.fabricmc.loader.api.FabricLoader;
import net.minecraft.client.gui.screen.Screen;
import net.minecraft.client.network.ClientLoginNetworkHandler;
import net.minecraft.network.ClientConnection;
import net.minecraft.network.PacketByteBuf;
import net.minecraft.text.Text;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.SocketAddress;
import java.nio.file.Path;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicReference;

/** Client-side Fabric entrypoint enforcing transport encryption on OFFER, FILE, and PULSE packets. */
public final class PackRelayClient implements ClientModInitializer {
    private static final ExecutorService IO = new ThreadPoolExecutor(1, 1, 0, TimeUnit.MILLISECONDS, new ArrayBlockingQueue<>(8), r -> {
        Thread t = new Thread(r, "PackRelay-ClientIO");
        t.setDaemon(true);
        return t;
    }, new ThreadPoolExecutor.AbortPolicy());

    private static volatile ModrinthVerifier verifier = ModrinthVerifier.createDefault();
    private static Path game;
    private static volatile DeliverySession active;

    static String resolveUserAgent() {
        try {
            return FabricLoader.getInstance()
                    .getModContainer("packrelay")
                    .map(c -> "IsZaelye/PackRelay/" + c.getMetadata().getVersion().getFriendlyString()
                            + " (https://github.com/nkhoonphol-cell/packrelay)")
                    .orElse(ModrinthVerifier.DEFAULT_USER_AGENT);
        } catch (RuntimeException ignored) {
            return ModrinthVerifier.DEFAULT_USER_AGENT;
        }
    }

    @Override
    public void onInitializeClient() {
        game = FabricLoader.getInstance().getGameDir().toAbsolutePath();
        verifier = ModrinthVerifier.createDefault(resolveUserAgent());

        ClientLoginNetworking.registerGlobalReceiver(Wire.PULSE, (client, handler, buf, listener) -> {
            ClientConnection conn = ((ClientLoginAccessor) handler).packrelay$connection();
            if (!isTransportAllowed(conn.isEncrypted(), conn.getAddress())) {
                conn.disconnect(Text.literal("PackRelay refused an unencrypted remote keepalive."));
                return CompletableFuture.completedFuture(null);
            }
            if (buf.isReadable()) {
                DeliverySession s = active;
                if (s != null && s.handler() == handler) {
                    s.fail(new IOException("Malformed keepalive packet from server"));
                }
                conn.disconnect(Text.literal("PackRelay received a malformed keepalive packet."));
                return CompletableFuture.completedFuture(null);
            }
            return CompletableFuture.completedFuture(PacketByteBufs.create());
        });

        ClientLoginNetworking.registerGlobalReceiver(Wire.OFFER, (client, handler, buf, listener) -> {
            ClientConnection conn = ((ClientLoginAccessor) handler).packrelay$connection();
            if (!isTransportAllowed(conn.isEncrypted(), conn.getAddress())) {
                conn.disconnect(Text.literal("PackRelay requires an encrypted connection for remote servers."));
                return CompletableFuture.completedFuture(null);
            }
            CompletableFuture<PacketByteBuf> reply = new CompletableFuture<>();
            DeliverySession created = null;
            try {
                Wire.OfferPayload offer = Wire.readOffer(buf);
                DeliverySession old = active;
                if (old != null) {
                    old.abandon();
                }
                AtomicReference<DeliverySession> selfRef = new AtomicReference<>();
                DeliverySession session = new DeliverySession(
                        client, handler, game, IO, verifier, reply,
                        () -> active == selfRef.get(),
                        () -> {
                            if (active == selfRef.get()) {
                                active = null;
                            }
                        }
                );
                selfRef.set(session);
                created = session;
                active = session;
                client.execute(() -> {
                    if (!session.current()) {
                        return;
                    }
                    Screen current = client.currentScreen;
                    if (current instanceof DeliveryScreen) {
                        session.setPreviousScreen((old != null && !(old.previousScreen() instanceof DeliveryScreen))
                                ? old.previousScreen() : null);
                    } else {
                        session.setPreviousScreen(current);
                    }
                    session.ensureDeliveryScreen();
                });
                IO.execute(() -> session.processOffer(offer));
            } catch (Exception e) {
                if (created != null) {
                    created.fail(e);
                    reply.complete(Wire.response(Wire.DECLINE, created.revisionOrEmpty()));
                } else {
                    conn.disconnect(Text.literal("PackRelay rejected a malformed server offer."));
                    return CompletableFuture.completedFuture(null);
                }
            }
            return reply;
        });

        ClientLoginNetworking.registerGlobalReceiver(Wire.FILE, (client, handler, buf, listener) -> {
            ClientConnection conn = ((ClientLoginAccessor) handler).packrelay$connection();
            if (!isTransportAllowed(conn.isEncrypted(), conn.getAddress())) {
                DeliverySession s = active;
                if (s != null && s.handler() == handler) {
                    s.fail(new IOException("PackRelay requires an encrypted connection for remote downloads"));
                }
                conn.disconnect(Text.literal("PackRelay refused an unencrypted remote download packet."));
                return CompletableFuture.completedFuture(null);
            }
            DeliverySession session = active;
            if (session == null || session.handler() != handler || session.phase() != DeliverySession.Phase.DOWNLOADING) {
                return CompletableFuture.completedFuture(Wire.response(Wire.DECLINE, session == null ? "" : session.revisionOrEmpty()));
            }
            CompletableFuture<PacketByteBuf> reply = new CompletableFuture<>();
            try {
                int index = buf.readVarInt();
                long offset = buf.readLong();
                byte[] bytes = buf.readByteArray(Manifest.CHUNK_BYTES);
                if (buf.isReadable()) {
                    throw new IOException("Trailing download data");
                }
                if (index == Wire.CDN_SYNC_ACK_INDEX && offset == 0L && bytes.length == 0) {
                    session.onCdnSyncAck(reply);
                    return reply;
                }
                session.setPending(reply);
                IO.execute(() -> session.consumeChunk(index, offset, bytes, reply));
            } catch (Exception e) {
                session.fail(e);
                reply.complete(Wire.response(Wire.DECLINE, session.revisionOrEmpty()));
            }
            return reply;
        });

        // Run LATE on client tick so DeliveryScreen survives if FancyMenu / AutoReconnect / loading mods cut in.
        Wire.registerLate(ClientTickEvents.END_CLIENT_TICK, client -> {
            DeliverySession session = active;
            if (session != null) {
                session.onClientTick(System.nanoTime());
            }
        });

        // Clear active delivery session EARLY on world join before other mods' JOIN listeners execute.
        Wire.registerEarly(ClientPlayConnectionEvents.JOIN, (handler, sender, client) -> active = null);
        ClientLifecycleEvents.CLIENT_STOPPING.register(client -> {
            DeliverySession session = active;
            if (session != null) {
                session.closeOutput();
            }
            IO.shutdownNow();
        });
    }

    /** Enforces conn.isEncrypted() || loopback for all remote client login channels. */
    public static boolean isTransportAllowed(boolean encrypted, SocketAddress remoteAddress) {
        if (encrypted) {
            return true;
        }
        return remoteAddress instanceof InetSocketAddress peer
                && peer.getAddress() != null
                && peer.getAddress().isLoopbackAddress();
    }

    public static boolean handleDisconnect(Object handler, String reason) {
        return handleDisconnect(active, handler, reason);
    }

    public static boolean handleDisconnect(DeliverySession session, Object handler, String reason) {
        if (session == null
                || session.handler() != handler
                || session.phase() == DeliverySession.Phase.CANCELLED
                || session.phase() == DeliverySession.Phase.JOINING) {
            return false;
        }
        session.onDisconnected(reason);
        return true;
    }
}
