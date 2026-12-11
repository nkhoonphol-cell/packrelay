package com.packrelay.client;

import com.packrelay.client.ui.DeliveryScreen;
import com.packrelay.core.*;
import com.packrelay.mixin.ClientLoginAccessor;
import com.packrelay.net.Wire;
import com.packrelay.security.ModrinthVerifier;
import com.packrelay.security.ServerIdentity;
import net.fabricmc.loader.api.FabricLoader;
import net.minecraft.client.MinecraftClient;
import net.minecraft.client.gui.screen.Screen;
import net.minecraft.client.gui.screen.TitleScreen;
import net.minecraft.client.gui.screen.multiplayer.MultiplayerScreen;
import net.minecraft.client.network.ClientLoginNetworkHandler;
import net.minecraft.network.PacketByteBuf;
import net.minecraft.text.Text;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.MessageDigest;
import java.util.*;
import java.util.concurrent.*;
import java.util.function.BooleanSupplier;

/**
 * Client-side login delivery state machine enforcing Ed25519 signature verification,
 * endpoint-only TOFU trust pinning, Modrinth hybrid verification/CDN download,
 * Strict Mode enforcement, disk-space pre-checks, CDN keepalive sync, and idle-stall timeouts.
 */
public final class DeliverySession implements DeliveryScreen.View {
    private static final Logger LOG = LoggerFactory.getLogger(PackRelayConstants.DISPLAY_NAME);
    private static final long CDN_SYNC_HEARTBEAT_NANOS = TimeUnit.SECONDS.toNanos(20);
    private static final long CDN_ACK_WAIT_SECONDS = 15;

    interface Host {
        String displayAddress();
        String canonicalEndpoint() throws IOException;
        void execute(Runnable action);
        void restoreScreen(Screen previous);
        void ensureDeliveryScreen(DeliverySession session);
        void scheduleStop();
        void disconnect(String reason);
        void openMultiplayerScreen();
        List<Path> ownModPaths();

        static Host forClient(MinecraftClient client, ClientLoginNetworkHandler handler) {
            return new Host() {
                private DeliveryScreen cachedScreen;

                @Override
                public String displayAddress() {
                    if (client.getCurrentServerEntry() != null && client.getCurrentServerEntry().address != null
                            && !client.getCurrentServerEntry().address.isBlank()) {
                        return client.getCurrentServerEntry().address;
                    }
                    var endpoint = ((ClientLoginAccessor) handler).packrelay$connection().getAddress();
                    if (endpoint instanceof InetSocketAddress peer) {
                        return ServerIdentity.canonicalEndpoint(peer.getHostString(), peer.getPort());
                    }
                    return String.valueOf(endpoint);
                }

                @Override
                public String canonicalEndpoint() throws IOException {
                    try {
                        if (client.getCurrentServerEntry() != null && client.getCurrentServerEntry().address != null
                                && !client.getCurrentServerEntry().address.isBlank()) {
                            return ServerIdentity.canonicalEndpoint(client.getCurrentServerEntry().address);
                        }
                        var endpoint = ((ClientLoginAccessor) handler).packrelay$connection().getAddress();
                        if (endpoint instanceof InetSocketAddress peer) {
                            return ServerIdentity.canonicalEndpoint(peer.getHostString(), peer.getPort());
                        }
                        return ServerIdentity.canonicalEndpoint(String.valueOf(endpoint));
                    } catch (IllegalArgumentException e) {
                        throw new IOException("Unsupported server endpoint address", e);
                    }
                }

                @Override
                public void execute(Runnable action) {
                    client.execute(action);
                }

                @Override
                public void restoreScreen(Screen previous) {
                    client.setScreen(previous instanceof DeliveryScreen ? null : previous);
                }

                @Override
                public void ensureDeliveryScreen(DeliverySession session) {
                    if (client.currentScreen instanceof DeliveryScreen screen && screen.isFor(session)) {
                        cachedScreen = screen;
                        return;
                    }
                    if (cachedScreen == null || !cachedScreen.isFor(session)) {
                        cachedScreen = new DeliveryScreen(session);
                    }
                    client.setScreen(cachedScreen);
                }

                @Override
                public void scheduleStop() {
                    client.scheduleStop();
                }

                @Override
                public void disconnect(String reason) {
                    ((ClientLoginAccessor) handler).packrelay$connection().disconnect(Text.literal(reason));
                }

                @Override
                public void openMultiplayerScreen() {
                    client.setScreen(new MultiplayerScreen(new TitleScreen()));
                }

                @Override
                public List<Path> ownModPaths() {
                    var container = FabricLoader.getInstance().getModContainer(PackRelayConstants.MOD_ID);
                    return container.map(c -> c.getOrigin().getPaths()).orElse(List.of());
                }
            };
        }
    }

    public enum Phase {
        PREPARING,
        REVIEW,
        DOWNLOADING,
        READY,
        APPLYING,
        JOINING,
        ERROR,
        CANCELLED
    }

    private final Host host;
    private final ClientLoginNetworkHandler handler;
    private final Path game;
    private final ExecutorService io;
    private final ModrinthVerifier verifier;
    private final BooleanSupplier isActive;
    private final Runnable clearActive;
    private final String address;
    private final Object outputLock = new Object();

    private volatile String canonicalEndpoint;
    private volatile Screen previous;
    private volatile Phase phase = Phase.PREPARING;
    private volatile ClientConfig config = ClientConfig.defaults();
    private volatile boolean strictMode;
    private volatile Manifest manifest;
    private volatile String revision = "";
    private volatile byte[] serverPublicKey;
    private volatile ServerIdentity.TrustCheck trustCheck;
    private volatile Map<String, ModrinthVerifier.VerificationResult> verificationResults = Map.of();
    private volatile DeliveryPlan plan;
    private volatile long received;
    private volatile int completed;
    private volatile String currentName = "Verifying server offer";
    private volatile String message = "";
    private volatile CompletableFuture<PacketByteBuf> pending;
    private volatile CompletableFuture<CompletableFuture<PacketByteBuf>> cdnAckSlot;
    private volatile InstallTransaction transaction;
    private volatile List<Integer> relayIndices;
    private volatile List<Integer> allStagedIndices;
    private volatile boolean accepted;
    private volatile long lastRelayProgressAt;
    private volatile boolean awaitingRelayChunk;

    private String scope;
    private int position;
    private long offset;
    private OutputStream output;
    private MessageDigest digest256;
    private MessageDigest digest512;

    DeliverySession(
            MinecraftClient client,
            ClientLoginNetworkHandler handler,
            Path game,
            ExecutorService io,
            ModrinthVerifier verifier,
            CompletableFuture<PacketByteBuf> pending,
            BooleanSupplier isActive,
            Runnable clearActive
    ) {
        this(Host.forClient(client, handler), handler, game, io, verifier, pending, isActive, clearActive);
    }

    DeliverySession(
            Host host,
            ClientLoginNetworkHandler handler,
            Path game,
            ExecutorService io,
            ModrinthVerifier verifier,
            CompletableFuture<PacketByteBuf> pending,
            BooleanSupplier isActive,
            Runnable clearActive
    ) {
        this.host = Objects.requireNonNull(host);
        this.handler = handler;
        this.game = game;
        this.io = io;
        this.verifier = verifier;
        this.pending = pending;
        this.isActive = isActive;
        this.clearActive = clearActive;
        this.address = host.displayAddress();
    }

    public ClientLoginNetworkHandler handler() {
        return handler;
    }

    public Screen previousScreen() {
        return previous;
    }

    public void setPreviousScreen(Screen screen) {
        this.previous = screen;
    }

    void ensureDeliveryScreen() {
        host.ensureDeliveryScreen(this);
    }

    public void setPending(CompletableFuture<PacketByteBuf> reply) {
        this.pending = reply;
    }

    /** Delivers the fresh Wire.FILE reply future returned by the server for a Wire.CDN_SYNC keepalive. */
    void onCdnSyncAck(CompletableFuture<PacketByteBuf> reply) {
        this.pending = reply;
        CompletableFuture<CompletableFuture<PacketByteBuf>> slot = this.cdnAckSlot;
        if (slot != null) {
            slot.complete(reply);
        }
    }

    public boolean current() {
        return isActive.getAsBoolean() && phase != Phase.CANCELLED;
    }

    public String revisionOrEmpty() {
        return revision != null ? revision : "";
    }

    @Override
    public Phase phase() {
        return phase;
    }

    @Override
    public Manifest manifest() {
        return manifest;
    }

    @Override
    public DeliveryPlan plan() {
        return plan;
    }

    @Override
    public String server() {
        return address;
    }

    @Override
    public long received() {
        return received;
    }

    @Override
    public int completed() {
        return completed;
    }

    @Override
    public String currentFile() {
        return currentName;
    }

    @Override
    public String message() {
        return message;
    }

    @Override
    public ServerIdentity.TrustCheck trustCheck() {
        return trustCheck;
    }

    @Override
    public Map<String, ModrinthVerifier.VerificationResult> verificationResults() {
        return verificationResults;
    }

    @Override
    public boolean strictMode() {
        return strictMode;
    }

    @Override
    public boolean hasUnverifiedCode() {
        DeliveryPlan p = plan;
        Map<String, ModrinthVerifier.VerificationResult> results = verificationResults;
        if (p == null) {
            return false;
        }
        for (DeliveryPlan.Item item : p.items()) {
            if (item.hidden() || item.entry().action() != Manifest.Action.DELIVER) {
                continue;
            }
            if (!item.isExecutableTarget()) {
                continue;
            }
            ModrinthVerifier.VerificationResult r = results.get(item.entry().path());
            if (r == null || r.tier() != ModrinthVerifier.TrustTier.VERIFIED_MOD) {
                return true;
            }
        }
        return false;
    }

    @Override
    public void toggleStrictMode() {
        boolean next = !strictMode;
        strictMode = next;
        ClientConfig updated = new ClientConfig(config.verifyModrinth(), config.downloadModrinthCdn(), next);
        config = updated;
        try {
            io.execute(() -> {
                try {
                    ClientConfig.save(game, updated);
                } catch (IOException e) {
                    LOG.warn("Could not persist client Strict Mode setting: {}", e.getMessage());
                }
            });
        } catch (RejectedExecutionException ignored) {}
    }

    void processOffer(Wire.OfferPayload offer) {
        try {
            if (!current()) {
                return;
            }
            config = ClientConfig.load(game);
            strictMode = config.strictVerifiedModsOnly();
            canonicalEndpoint = host.canonicalEndpoint();

            // 1. Verify Ed25519 domain-separated signature BEFORE decoding, receipt fast-path, or anything else.
            if (!ServerIdentity.verifyOffer(offer.publicKeyX509(), offer.manifestBytes(), offer.signature())) {
                throw new IOException("Server offer signature verification failed");
            }
            serverPublicKey = offer.publicKeyX509();

            // 2. Check endpoint-only TOFU key store BEFORE receipt fast-path and nothingToApply() auto-accept.
            ServerIdentity.TrustCheck checked = ServerIdentity.checkTrust(game, canonicalEndpoint, serverPublicKey);
            trustCheck = checked;

            // 3. Decode canonical manifest and verify canonical encoding.
            Manifest decoded = Manifest.decode(offer.manifestBytes());
            if (!Arrays.equals(offer.manifestBytes(), decoded.encode())) {
                throw new IOException("Server offer manifest is not canonical");
            }
            manifest = decoded;
            revision = Manifest.hash(offer.manifestBytes());
            scope = Manifest.scope(canonicalEndpoint, decoded.packId());

            // 4. Receipt fast-path is ONLY allowed when the endpoint Ed25519 key is already MATCHED.
            if (checked.status() == ServerIdentity.TrustStatus.MATCHED
                    && InstallTransaction.acceptedRevision(game, scope).equals(revision)
                    && DeliveryPlan.targetsMatchReceipt(game, decoded)) {
                join();
                return;
            }

            // 5. Inspect exact paths named in the manifest (never enumerates local mods).
            currentName = "Checking local files...";
            DeliveryPlan reviewed = DeliveryPlan.review(game, decoded);
            checkSelfOverwrite(decoded);
            plan = reviewed;

            // 6. Query Modrinth v2 API by SHA-512 when enabled.
            if (config.verifyModrinth()) {
                currentName = "Verifying mods on Modrinth...";
            }
            verificationResults = verifier.verifyManifest(decoded, config.verifyModrinth());

            if (!current()) {
                return;
            }
            phase = Phase.REVIEW;
            // 7. Auto-accept nothingToApply() ONLY when server Ed25519 key is already MATCHED.
            if (checked.status() == ServerIdentity.TrustStatus.MATCHED && reviewed.nothingToApply()) {
                accept(true, true);
            }
        } catch (Exception e) {
            fail(e);
        }
    }

    private void checkSelfOverwrite(Manifest m) throws IOException {
        for (Path own : host.ownModPaths()) {
            Path normalizedOwn = own.toAbsolutePath().normalize();
            boolean ownExists = Files.exists(normalizedOwn, LinkOption.NOFOLLOW_LINKS);
            for (Manifest.Entry e : m.entries()) {
                Path target = PathsPolicy.target(game, e.path(), false).toAbsolutePath().normalize();
                if (target.equals(normalizedOwn)
                        || (ownExists && Files.exists(target, LinkOption.NOFOLLOW_LINKS) && Files.isSameFile(target, normalizedOwn))) {
                    throw new IOException("The running PackRelay mod cannot replace or remove itself");
                }
            }
        }
    }

    @Override
    public void accept(boolean changesConfirmed, boolean retrustConfirmed) {
        synchronized (this) {
            if (!current() || phase != Phase.REVIEW || plan == null || !changesConfirmed || accepted) {
                return;
            }
            if (trustCheck != null && trustCheck.status() == ServerIdentity.TrustStatus.MISMATCH && !retrustConfirmed) {
                return;
            }
            if (strictMode && hasUnverifiedCode()) {
                return;
            }
            accepted = true;
            phase = Phase.PREPARING;
            currentName = "Preparing download...";
        }
        try {
            io.execute(() -> {
                try {
                    if (!current()) {
                        return;
                    }
                    // Pin (or explicitly re-pin) the server Ed25519 key for this canonical endpoint.
                    if (serverPublicKey != null) {
                        ServerIdentity.pinTrust(game, canonicalEndpoint, serverPublicKey);
                    }
                    if (plan.nothingToApply()) {
                        PathsPolicy.writeAtomic(InstallTransaction.stateFile(game, scope), revision.getBytes(StandardCharsets.US_ASCII));
                        join();
                        return;
                    }
                    // Disk-space pre-check BEFORE staging downloads.
                    long requiredBytes = Math.addExact(plan.downloadBytes(), PackRelayConstants.DISK_SPACE_SAFETY_MARGIN);
                    PathsPolicy.requireUsableSpace(game, requiredBytes);

                    InstallTransaction tx = InstallTransaction.prepare(game, scope, plan);
                    List<Integer> downloadIndices = new ArrayList<>();
                    for (int i = 0; i < manifest.entries().size(); i++) {
                        if (manifest.entries().get(i).action() != Manifest.Action.DELIVER || plan.items().get(i).unchanged()) {
                            continue;
                        }
                        downloadIndices.add(i);
                    }
                    transaction = tx;
                    allStagedIndices = downloadIndices;
                    if (!current()) {
                        cleanupStaging(tx, downloadIndices);
                        return;
                    }
                    phase = Phase.DOWNLOADING;

                    // Hybrid verification: download VERIFIED_MOD entries from https://cdn.modrinth.com/ with clean relay fallback.
                    boolean hasCdnCandidates = false;
                    if (config.downloadModrinthCdn()) {
                        for (int index : downloadIndices) {
                            Manifest.Entry entry = manifest.entries().get(index);
                            ModrinthVerifier.VerificationResult ver = verificationResults.get(entry.path());
                            if (ver != null && ver.tier() == ModrinthVerifier.TrustTier.VERIFIED_MOD && ver.downloadUri() != null) {
                                hasCdnCandidates = true;
                                break;
                            }
                        }
                    }

                    CompletableFuture<PacketByteBuf> activeReply = pending;
                    long[] lastCdnSyncAt = {System.nanoTime()};
                    if (hasCdnCandidates) {
                        // Notify server immediately so PRE_CONSENT_TIMEOUT never kicks legitimate CDN downloads.
                        CompletableFuture<CompletableFuture<PacketByteBuf>> firstAck = new CompletableFuture<>();
                        cdnAckSlot = firstAck;
                        activeReply.complete(Wire.response(Wire.CDN_SYNC, revision));
                    }

                    List<Integer> serverRelayQueue = new ArrayList<>();
                    for (int index : downloadIndices) {
                        if (!current()) {
                            cleanupStaging(tx, downloadIndices);
                            return;
                        }
                        Manifest.Entry entry = manifest.entries().get(index);
                        ModrinthVerifier.VerificationResult ver = verificationResults.get(entry.path());
                        if (config.downloadModrinthCdn()
                                && ver != null
                                && ver.tier() == ModrinthVerifier.TrustTier.VERIFIED_MOD
                                && ver.downloadUri() != null) {
                            currentName = entry.name() + " (Modrinth CDN)";
                            long beforeReceived = received;
                            try {
                                verifier.downloadVerified(
                                        ver.downloadUri(),
                                        tx.staged(game, index),
                                        entry.size(),
                                        entry.sha256(),
                                        entry.sha512(),
                                        delta -> {
                                            received += delta;
                                            long now = System.nanoTime();
                                            if (now - lastCdnSyncAt[0] >= CDN_SYNC_HEARTBEAT_NANOS) {
                                                CompletableFuture<CompletableFuture<PacketByteBuf>> slot = cdnAckSlot;
                                                if (slot != null && slot.isDone() && !slot.isCompletedExceptionally()) {
                                                    CompletableFuture<PacketByteBuf> nextReply = slot.getNow(null);
                                                    if (nextReply != null && !nextReply.isDone()) {
                                                        cdnAckSlot = new CompletableFuture<>();
                                                        lastCdnSyncAt[0] = now;
                                                        nextReply.complete(Wire.response(Wire.CDN_SYNC, revision));
                                                    }
                                                }
                                            }
                                        },
                                        () -> !current()
                                );
                                completed++;
                                continue;
                            } catch (Exception cdnError) {
                                if (!current()) {
                                    cleanupStaging(tx, downloadIndices);
                                    return;
                                }
                                LOG.warn("Modrinth CDN download failed for {}; falling back to encrypted server relay: {}",
                                        entry.path(), cdnError.getMessage());
                                received = beforeReceived;
                                try {
                                    Files.deleteIfExists(tx.staged(game, index));
                                } catch (IOException ignored) {}
                            }
                        }
                        serverRelayQueue.add(index);
                    }
                    if (!current()) {
                        cleanupStaging(tx, downloadIndices);
                        return;
                    }
                    if (hasCdnCandidates) {
                        CompletableFuture<CompletableFuture<PacketByteBuf>> slot = cdnAckSlot;
                        if (slot != null) {
                            try {
                                activeReply = slot.get(CDN_ACK_WAIT_SECONDS, TimeUnit.SECONDS);
                            } finally {
                                cdnAckSlot = null;
                            }
                        }
                    }
                    relayIndices = serverRelayQueue;
                    advance(activeReply);
                } catch (Exception e) {
                    fail(e);
                }
            });
        } catch (RejectedExecutionException e) {
            fail(e);
        }
    }

    private void join() {
        if (!current()) {
            return;
        }
        phase = Phase.JOINING;
        host.execute(() -> {
            if (current()) {
                host.restoreScreen(previous);
            }
        });
        pending.complete(Wire.response(Wire.READY, revision));
    }

    private void advance(CompletableFuture<PacketByteBuf> reply) throws IOException {
        while (position < relayIndices.size()) {
            if (!current()) {
                closeOutput();
                return;
            }
            int index = relayIndices.get(position);
            Manifest.Entry e = manifest.entries().get(index);
            synchronized (outputLock) {
                if (!current()) {
                    closeOutput();
                    return;
                }
                if (output == null) {
                    currentName = e.name();
                    offset = 0;
                    digest256 = Manifest.digest();
                    digest512 = Manifest.digest512();
                    output = Files.newOutputStream(transaction.staged(game, index),
                            StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
                }
                if (e.size() == 0) {
                    closeOutput();
                    if (!e.sha256().equals(Manifest.hash(new byte[0]))
                            || !e.sha512().equals(Manifest.hash512(new byte[0]))) {
                        throw new IOException("Invalid empty file checksum");
                    }
                    completed++;
                    position++;
                    continue;
                }
            }
            lastRelayProgressAt = System.nanoTime();
            awaitingRelayChunk = true;
            reply.complete(Wire.request(revision, index, offset));
            return;
        }
        awaitingRelayChunk = false;
        currentName = "Verifying downloads...";
        transaction.validateDownloads(game);
        currentName = "Ready to apply";
        message = "Close Minecraft to apply the approved files. Then reopen your normal launcher.";
        phase = Phase.READY;
        reply.complete(Wire.response(Wire.FINISHED, revision));
    }

    void consumeChunk(int index, long receivedOffset, byte[] bytes, CompletableFuture<PacketByteBuf> reply) {
        try {
            awaitingRelayChunk = false;
            lastRelayProgressAt = System.nanoTime();
            if (!current() || phase != Phase.DOWNLOADING || relayIndices == null || position >= relayIndices.size()) {
                reply.complete(Wire.response(Wire.DECLINE, revisionOrEmpty()));
                return;
            }
            Manifest.Entry e = manifest.entries().get(relayIndices.get(position));
            if (index != relayIndices.get(position) || receivedOffset != offset
                    || bytes.length == 0 || bytes.length > e.size() - offset) {
                throw new IOException("Unexpected file packet");
            }
            synchronized (outputLock) {
                if (output == null || !current()) {
                    reply.complete(Wire.response(Wire.DECLINE, revisionOrEmpty()));
                    return;
                }
                output.write(bytes);
                digest256.update(bytes);
                digest512.update(bytes);
                offset += bytes.length;
                received += bytes.length;
                if (offset == e.size()) {
                    closeOutput();
                    HexFormat hex = HexFormat.of();
                    if (!hex.formatHex(digest256.digest()).equals(e.sha256())
                            || !hex.formatHex(digest512.digest()).equals(e.sha512())) {
                        throw new IOException("Download checksum failed: " + e.path());
                    }
                    completed++;
                    position++;
                }
            }
            advance(reply);
        } catch (Exception e) {
            fail(e);
        }
    }

    /** Returns true while PackRelay must retain DeliveryScreen visibility against competing screen/reconnect mods. */
    public boolean shouldKeepScreenVisible() {
        return current() && phase != Phase.JOINING && phase != Phase.CANCELLED;
    }

    /** Runs on LATE client tick: enforces chunk-stall deadline and recovers DeliveryScreen if another mod replaced it. */
    public void onClientTick(long now) {
        checkIdleTimeout(now);
        if (shouldKeepScreenVisible()) {
            host.ensureDeliveryScreen(this);
        }
    }

    /** Fails the session cleanly if the server stops sending chunks past CLIENT_CHUNK_IDLE_TIMEOUT_NANOS. */
    void checkIdleTimeout(long now) {
        if (current() && phase == Phase.DOWNLOADING && awaitingRelayChunk
                && now - lastRelayProgressAt > PackRelayConstants.CLIENT_CHUNK_IDLE_TIMEOUT_NANOS) {
            fail(new IOException("Download stalled waiting for server chunk. Reconnect to try again."));
        }
    }

    @Override
    public void applyAndExit() {
        synchronized (this) {
            if (!current() || phase != Phase.READY) {
                return;
            }
            phase = Phase.APPLYING;
        }
        try {
            io.execute(() -> {
                Process child = null;
                try {
                    Path helper = HelperJarBuilder.buildOrVerify(game);
                    boolean windows = System.getProperty("os.name", "").toLowerCase(Locale.ROOT).contains("win");
                    Path java = Path.of(System.getProperty("java.home"), "bin", windows ? "javaw.exe" : "java");
                    if (windows && !Files.isExecutable(java)) {
                        java = Path.of(System.getProperty("java.home"), "bin", "java.exe");
                    }
                    Path directory = transaction.directory(game);
                    Path log = directory.resolve("installer.log");
                    String start = ProcessHandle.current().info().startInstant().orElseThrow().toString();
                    child = new ProcessBuilder(
                            java.toString(), "-cp", helper.toString(),
                            "com.packrelay.installer.ApplyMain",
                            game.toString(), transaction.id(),
                            Long.toString(ProcessHandle.current().pid()), start)
                            .redirectErrorStream(true)
                            .redirectOutput(log.toFile())
                            .start();
                    Path ready = directory.resolve("helper-ready.txt");
                    long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
                    while (!Files.isRegularFile(ready, LinkOption.NOFOLLOW_LINKS)
                            && child.isAlive() && System.nanoTime() < deadline) {
                        Thread.sleep(100);
                    }
                    if (!Files.isRegularFile(ready, LinkOption.NOFOLLOW_LINKS) || !child.isAlive()) {
                        throw new IOException("Installer could not start. See packrelay/staging/" + transaction.id() + "/installer.log");
                    }
                    if (!current()) {
                        throw new IOException("Installer startup was cancelled");
                    }
                    Files.createFile(directory.resolve("helper-approved.txt"));
                    host.execute(host::scheduleStop);
                } catch (Exception e) {
                    if (child != null) {
                        child.destroyForcibly();
                    }
                    fail(e);
                }
            });
        } catch (RejectedExecutionException e) {
            fail(e);
        }
    }

    @Override
    public void leave() {
        if (phase == Phase.APPLYING) {
            return;
        }
        clearActive.run();
        abandon();
        host.disconnect("PackRelay cancelled");
        host.openMultiplayerScreen();
    }

    void abandon() {
        phase = Phase.CANCELLED;
        awaitingRelayChunk = false;
        CompletableFuture<CompletableFuture<PacketByteBuf>> slot = cdnAckSlot;
        cdnAckSlot = null;
        if (slot != null) {
            slot.completeExceptionally(new CancellationException("PackRelay cancelled"));
        }
        if (pending != null) {
            pending.complete(Wire.response(Wire.DECLINE, revisionOrEmpty()));
        }
        try {
            io.execute(() -> {
                closeOutput();
                cleanupStaging(transaction, allStagedIndices);
            });
        } catch (RejectedExecutionException ignored) {
            closeOutput();
        }
    }

    private void cleanupStaging(InstallTransaction tx, List<Integer> stagedIndices) {
        if (tx == null) {
            return;
        }
        if (stagedIndices != null) {
            for (int i : stagedIndices) {
                try {
                    Files.deleteIfExists(tx.staged(game, i));
                } catch (IOException ignored) {}
            }
        }
        try {
            Path dir = tx.directory(game);
            Files.deleteIfExists(dir.resolve("pending.bin"));
            Files.deleteIfExists(dir);
        } catch (IOException ignored) {}
    }

    void closeOutput() {
        synchronized (outputLock) {
            OutputStream out = output;
            output = null;
            if (out != null) {
                try {
                    out.close();
                } catch (IOException ignored) {}
            }
        }
    }

    void fail(Exception e) {
        if (!current()) {
            return;
        }
        awaitingRelayChunk = false;
        CompletableFuture<CompletableFuture<PacketByteBuf>> slot = cdnAckSlot;
        cdnAckSlot = null;
        if (slot != null) {
            slot.completeExceptionally(e);
        }
        closeOutput();
        Throwable cause = e;
        while (cause.getCause() != null) {
            cause = cause.getCause();
        }
        message = Objects.toString(cause.getMessage(), "Delivery could not finish");
        if (message.length() > 240) {
            message = message.substring(0, 240);
        }
        phase = Phase.ERROR;
        if (pending != null) {
            pending.complete(Wire.response(Wire.DECLINE, revisionOrEmpty()));
        }
    }

    void onDisconnected(String reason) {
        if (phase != Phase.READY && phase != Phase.APPLYING && phase != Phase.ERROR) {
            fail(new IOException(reason));
        }
        host.execute(() -> {
            if (current()) {
                host.ensureDeliveryScreen(this);
            }
        });
    }
}
