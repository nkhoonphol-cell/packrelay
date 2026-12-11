package com.packrelay.client;

import com.packrelay.core.*;
import com.packrelay.net.Wire;
import com.packrelay.security.ModrinthVerifier;
import com.packrelay.security.ServerIdentity;
import com.sun.net.httpserver.HttpServer;
import net.minecraft.client.gui.screen.Screen;
import net.minecraft.network.PacketByteBuf;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import static org.junit.jupiter.api.Assertions.*;

class DeliverySessionTest {
    @TempDir Path game;

    private static DeliverySession.Host stubHost(String endpoint, List<Path> ownPaths) {
        return new DeliverySession.Host() {
            @Override public String displayAddress() { return endpoint; }
            @Override public String canonicalEndpoint() { return ServerIdentity.canonicalEndpoint(endpoint); }
            @Override public void execute(Runnable action) { action.run(); }
            @Override public void restoreScreen(Screen previous) {}
            @Override public void ensureDeliveryScreen(DeliverySession session) {}
            @Override public void scheduleStop() {}
            @Override public void disconnect(String reason) {}
            @Override public void openMultiplayerScreen() {}
            @Override public List<Path> ownModPaths() { return ownPaths; }
        };
    }

    private static ExecutorService directExecutor() {
        return new AbstractExecutorService() {
            private volatile boolean shut;
            @Override public void shutdown() { shut = true; }
            @Override public List<Runnable> shutdownNow() { shut = true; return List.of(); }
            @Override public boolean isShutdown() { return shut; }
            @Override public boolean isTerminated() { return shut; }
            @Override public boolean awaitTermination(long timeout, TimeUnit unit) { return true; }
            @Override public void execute(Runnable command) { command.run(); }
        };
    }

    private static Wire.OfferPayload signManifest(ServerIdentity.KeyMaterial key, Manifest manifest) throws Exception {
        byte[] bytes = manifest.encode();
        byte[] sig = ServerIdentity.signOffer(key.privateKey(), bytes);
        return new Wire.OfferPayload(bytes, key.publicKeyX509(), sig);
    }

    @Test
    void rejectsTamperedSignatureAndEndpointTofuMismatchBeforeReceiptFastPath() throws Exception {
        ServerIdentity.KeyMaterial legit = ServerIdentity.generateKeyPair();
        ServerIdentity.KeyMaterial attacker = ServerIdentity.generateKeyPair();
        byte[] data = "asset-bytes".getBytes(StandardCharsets.UTF_8);
        Manifest manifest = new Manifest("pack_a", "Test Server", "", List.of(
                new Manifest.Entry(Manifest.Action.DELIVER, "resources/a.txt", "a.txt", "",
                        data.length, Manifest.hash(data), Manifest.hash512(data))));
        Path target = PathsPolicy.target(game, "resources/a.txt", true);
        Files.write(target, data);

        // Pin legitimate key and write matching receipt so fast-path WOULD trigger if TOFU were skipped.
        ServerIdentity.pinTrust(game, "play.example.org:25565", legit.publicKeyX509());
        String scope = Manifest.scope("play.example.org:25565", manifest.packId());
        PathsPolicy.writeAtomic(InstallTransaction.stateFile(game, scope), manifest.revision().getBytes(StandardCharsets.US_ASCII));
        ClientConfig.save(game, new ClientConfig(false, false, false));

        // 1. Bad signature must fail even when receipt + pinned key match.
        CompletableFuture<PacketByteBuf> badReply = new CompletableFuture<>();
        byte[] encoded = manifest.encode();
        byte[] badSig = ServerIdentity.signOffer(legit.privateKey(), encoded);
        badSig[0] ^= 0x5A;
        DeliverySession badSession = new DeliverySession(
                stubHost("play.example.org", List.of()), null, game, directExecutor(),
                ModrinthVerifier.createDefault(), badReply, () -> true, () -> {});
        badSession.processOffer(new Wire.OfferPayload(encoded, legit.publicKeyX509(), badSig));
        assertEquals(DeliverySession.Phase.ERROR, badSession.phase());
        assertTrue(badSession.message().contains("signature"));
        assertTrue(badReply.isDone());
        assertEquals(Wire.DECLINE, badReply.get().readUnsignedByte());

        // 2. Attacker valid signature with different key MUST trigger TOFU MISMATCH (no receipt fast-path, no auto-accept).
        CompletableFuture<PacketByteBuf> mitmReply = new CompletableFuture<>();
        DeliverySession mitmSession = new DeliverySession(
                stubHost("PLAY.EXAMPLE.ORG.", List.of()), null, game, directExecutor(),
                ModrinthVerifier.createDefault(), mitmReply, () -> true, () -> {});
        mitmSession.processOffer(signManifest(attacker, manifest));
        assertEquals(DeliverySession.Phase.REVIEW, mitmSession.phase());
        assertEquals(ServerIdentity.TrustStatus.MISMATCH, mitmSession.trustCheck().status());
        assertFalse(mitmReply.isDone(), "Must NOT take receipt fast-path or auto-accept on TOFU MISMATCH");

        // Accepting without retrust confirmation must be ignored.
        mitmSession.accept(true, false);
        assertEquals(DeliverySession.Phase.REVIEW, mitmSession.phase());
        assertFalse(mitmReply.isDone());

        // Explicit retrust confirmation re-pins key and completes READY (nothing to apply).
        mitmSession.accept(true, true);
        assertEquals(DeliverySession.Phase.JOINING, mitmSession.phase());
        assertTrue(mitmReply.isDone());
        assertEquals(Wire.READY, mitmReply.get().readUnsignedByte());
        assertEquals(ServerIdentity.TrustStatus.MATCHED,
                ServerIdentity.checkTrust(game, "play.example.org", attacker.publicKeyX509()).status());
    }

    @Test
    void matchedKeyWithMatchingReceiptTakesFastPathAndSelfOverwriteIsBlocked() throws Exception {
        ServerIdentity.KeyMaterial key = ServerIdentity.generateKeyPair();
        byte[] data = "existing-asset".getBytes(StandardCharsets.UTF_8);
        Manifest manifest = new Manifest("pack_fast", "Fast Pack", "", List.of(
                new Manifest.Entry(Manifest.Action.DELIVER, "resources/fast.txt", "fast.txt", "",
                        data.length, Manifest.hash(data), Manifest.hash512(data))));
        Files.write(PathsPolicy.target(game, "resources/fast.txt", true), data);
        ServerIdentity.pinTrust(game, "fast.example.org", key.publicKeyX509());
        String scope = Manifest.scope("fast.example.org:25565", manifest.packId());
        PathsPolicy.writeAtomic(InstallTransaction.stateFile(game, scope), manifest.revision().getBytes(StandardCharsets.US_ASCII));
        ClientConfig.save(game, new ClientConfig(false, false, false));

        CompletableFuture<PacketByteBuf> fastReply = new CompletableFuture<>();
        DeliverySession fastSession = new DeliverySession(
                stubHost("fast.example.org:25565", List.of()), null, game, directExecutor(),
                ModrinthVerifier.createDefault(), fastReply, () -> true, () -> {});
        fastSession.processOffer(signManifest(key, manifest));
        assertEquals(DeliverySession.Phase.JOINING, fastSession.phase());
        assertEquals(Wire.READY, fastReply.get().readUnsignedByte());

        // Self-overwrite guard rejects a manifest attempting to touch PackRelay's own JAR path.
        Path ownJar = PathsPolicy.target(game, "mods/packrelay-1.0.0+1.20.1.jar", true);
        Files.writeString(ownJar, "self");
        Manifest selfOverwrite = new Manifest("pack_evil", "Evil", "", List.of(
                new Manifest.Entry(Manifest.Action.REMOVE_MOD, "mods/packrelay-1.0.0+1.20.1.jar", "packrelay", "", 0, "", "")));
        CompletableFuture<PacketByteBuf> selfReply = new CompletableFuture<>();
        DeliverySession selfSession = new DeliverySession(
                stubHost("evil.example.org", List.of(ownJar)), null, game, directExecutor(),
                ModrinthVerifier.createDefault(), selfReply, () -> true, () -> {});
        selfSession.processOffer(signManifest(key, selfOverwrite));
        assertEquals(DeliverySession.Phase.ERROR, selfSession.phase());
        assertTrue(selfSession.message().contains("cannot replace or remove itself"));
    }

    @Test
    void hybridCdnSyncDownloadsVerifiedModFallsBackToRelayAndEnforcesStrictMode() throws Exception {
        byte[] verifiedJar = "verified-mod-jar-bytes".getBytes(StandardCharsets.UTF_8);
        byte[] fallbackJar = "cdn-broken-relay-fallback-bytes".getBytes(StandardCharsets.UTF_8);
        byte[] dataFile = "plain-data-asset".getBytes(StandardCharsets.UTF_8);
        String v512 = Manifest.hash512(verifiedJar);
        String f512 = Manifest.hash512(fallbackJar);

        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        int port = server.getAddress().getPort();
        String base = "http://127.0.0.1:" + port;
        try {
            server.createContext("/v2/version_files", exchange -> {
                String json = """
                        {
                          "%s": {
                            "id": "v1", "project_id": "p1",
                            "files": [{ "url": "%s/cdn/verified.jar", "size": %d, "hashes": { "sha512": "%s" } }]
                          },
                          "%s": {
                            "id": "v2", "project_id": "p2",
                            "files": [{ "url": "%s/cdn/broken.jar", "size": %d, "hashes": { "sha512": "%s" } }]
                          }
                        }
                        """.formatted(v512, base, verifiedJar.length, v512, f512, base, fallbackJar.length, f512);
                byte[] out = json.getBytes(StandardCharsets.UTF_8);
                exchange.sendResponseHeaders(200, out.length);
                exchange.getResponseBody().write(out);
                exchange.close();
            });
            server.createContext("/cdn/verified.jar", exchange -> {
                exchange.sendResponseHeaders(200, verifiedJar.length);
                exchange.getResponseBody().write(verifiedJar);
                exchange.close();
            });
            server.createContext("/cdn/broken.jar", exchange -> {
                exchange.sendResponseHeaders(503, -1);
                exchange.close();
            });
            server.start();

            ModrinthVerifier verifier = ModrinthVerifierTestHelper.createLocal(base + "/v2/version_files", port);
            ServerIdentity.KeyMaterial key = ServerIdentity.generateKeyPair();

            // Strict mode enabled blocks manifest containing an unverified KubeJS script.
            ClientConfig.save(game, new ClientConfig(true, true, true));
            byte[] script = "console.log('x')".getBytes(StandardCharsets.UTF_8);
            Manifest strictManifest = new Manifest("strict_pack", "Strict", "", List.of(
                    new Manifest.Entry(Manifest.Action.DELIVER, "mods/verified.jar", "Verified", "1.0",
                            verifiedJar.length, Manifest.hash(verifiedJar), v512),
                    new Manifest.Entry(Manifest.Action.DELIVER, "kubejs/client_scripts/a.js", "a.js", "",
                            script.length, Manifest.hash(script), Manifest.hash512(script))));
            CompletableFuture<PacketByteBuf> strictReply = new CompletableFuture<>();
            DeliverySession strictSession = new DeliverySession(
                    stubHost("strict.example.org", List.of()), null, game, directExecutor(),
                    verifier, strictReply, () -> true, () -> {});
            strictSession.processOffer(signManifest(key, strictManifest));
            assertEquals(DeliverySession.Phase.REVIEW, strictSession.phase());
            assertTrue(strictSession.strictMode());
            assertTrue(strictSession.hasUnverifiedCode());
            strictSession.accept(true, false);
            assertEquals(DeliverySession.Phase.REVIEW, strictSession.phase(), "Strict mode must block unverified code");

            // Hybrid download with 1 verified CDN mod + 1 CDN-503 fallback mod + 1 data asset (relay).
            Manifest hybridManifest = new Manifest("hybrid_pack", "Hybrid", "", List.of(
                    new Manifest.Entry(Manifest.Action.DELIVER, "mods/verified.jar", "Verified", "1.0",
                            verifiedJar.length, Manifest.hash(verifiedJar), v512),
                    new Manifest.Entry(Manifest.Action.DELIVER, "mods/fallback.jar", "Fallback", "1.0",
                            fallbackJar.length, Manifest.hash(fallbackJar), f512),
                    new Manifest.Entry(Manifest.Action.DELIVER, "resources/data.txt", "data.txt", "",
                            dataFile.length, Manifest.hash(dataFile), Manifest.hash512(dataFile))));
            ExecutorService worker = Executors.newSingleThreadExecutor();
            try {
                CompletableFuture<PacketByteBuf> offerReply = new CompletableFuture<>();
                DeliverySession session = new DeliverySession(
                        stubHost("hybrid.example.org", List.of()), null, game, worker,
                        verifier, offerReply, () -> true, () -> {});
                Wire.OfferPayload hybridOffer = signManifest(key, hybridManifest);
                worker.submit(() -> session.processOffer(hybridOffer)).get(10, TimeUnit.SECONDS);
                assertEquals(DeliverySession.Phase.REVIEW, session.phase());
                assertFalse(session.hasUnverifiedCode(), "Both mods verified on Modrinth and data.txt is DATA");

                // Accept triggers CDN_SYNC immediately on offerReply, then downloads verified.jar from CDN,
                // falls back on broken.jar (503), and requests fallback.jar + data.txt via server relay.
                session.accept(true, false);
                PacketByteBuf firstMsg = offerReply.get(10, TimeUnit.SECONDS);
                assertEquals(Wire.CDN_SYNC, firstMsg.readUnsignedByte());
                assertEquals(hybridManifest.revision(), firstMsg.readString(64));

                // Server acknowledges CDN_SYNC with fresh Wire.FILE reply future.
                CompletableFuture<PacketByteBuf> relayReq1 = new CompletableFuture<>();
                session.onCdnSyncAck(relayReq1);

                // Expect REQUEST for mods/fallback.jar (index 0 in sorted manifest: mods/fallback.jar < mods/verified.jar < resources/data.txt)
                PacketByteBuf req1 = relayReq1.get(10, TimeUnit.SECONDS);
                assertEquals(Wire.REQUEST, req1.readUnsignedByte());
                assertEquals(hybridManifest.revision(), req1.readString(64));
                int idx1 = req1.readVarInt();
                long off1 = req1.readLong();
                assertEquals("mods/fallback.jar", hybridManifest.entries().get(idx1).path());
                assertEquals(0L, off1);

                CompletableFuture<PacketByteBuf> relayReq2 = new CompletableFuture<>();
                session.setPending(relayReq2);
                worker.submit(() -> session.consumeChunk(idx1, 0L, fallbackJar, relayReq2));

                PacketByteBuf req2 = relayReq2.get(10, TimeUnit.SECONDS);
                assertEquals(Wire.REQUEST, req2.readUnsignedByte());
                assertEquals(hybridManifest.revision(), req2.readString(64));
                int idx2 = req2.readVarInt();
                long off2 = req2.readLong();
                assertEquals("resources/data.txt", hybridManifest.entries().get(idx2).path());
                assertEquals(0L, off2);

                CompletableFuture<PacketByteBuf> finishMsg = new CompletableFuture<>();
                session.setPending(finishMsg);
                worker.submit(() -> session.consumeChunk(idx2, 0L, dataFile, finishMsg));

                PacketByteBuf done = finishMsg.get(10, TimeUnit.SECONDS);
                assertEquals(Wire.FINISHED, done.readUnsignedByte());
                assertEquals(hybridManifest.revision(), done.readString(64));
                assertEquals(DeliverySession.Phase.READY, session.phase());
                assertEquals(3, session.completed());
                assertEquals(verifiedJar.length + fallbackJar.length + dataFile.length, session.received());
            } finally {
                worker.shutdownNow();
            }
        } finally {
            server.stop(0);
        }
    }

    @Test
    void checkIdleTimeoutFailsStalledRelayDownloadAndAbandonCancelsSlowCdn() throws Exception {
        byte[] slowBytes = new byte[128 * 1024];
        String slow512 = Manifest.hash512(slowBytes);
        CountDownLatch chunkSent = new CountDownLatch(1);
        CountDownLatch releaseServer = new CountDownLatch(1);

        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        int port = server.getAddress().getPort();
        String base = "http://127.0.0.1:" + port;
        try {
            server.createContext("/v2/version_files", exchange -> {
                String json = """
                        {"%s":{"id":"v1","project_id":"p1","files":[{"url":"%s/cdn/slow.jar","size":%d,"hashes":{"sha512":"%s"}}]}}
                        """.formatted(slow512, base, slowBytes.length, slow512);
                byte[] out = json.getBytes(StandardCharsets.UTF_8);
                exchange.sendResponseHeaders(200, out.length);
                exchange.getResponseBody().write(out);
                exchange.close();
            });
            server.createContext("/cdn/slow.jar", exchange -> {
                exchange.sendResponseHeaders(200, slowBytes.length);
                try (var out = exchange.getResponseBody()) {
                    out.write(slowBytes, 0, 1024);
                    out.flush();
                    chunkSent.countDown();
                    releaseServer.await(5, TimeUnit.SECONDS);
                    out.write(slowBytes, 1024, 1024);
                    out.flush();
                } catch (Exception ignored) {}
                exchange.close();
            });
            server.start();

            ModrinthVerifier verifier = ModrinthVerifierTestHelper.createLocal(base + "/v2/version_files", port);
            ServerIdentity.KeyMaterial key = ServerIdentity.generateKeyPair();
            ClientConfig.save(game, new ClientConfig(true, true, false));
            Manifest slowManifest = new Manifest("slow_pack", "Slow", "", List.of(
                    new Manifest.Entry(Manifest.Action.DELIVER, "mods/slow.jar", "Slow", "1.0",
                            slowBytes.length, Manifest.hash(slowBytes), slow512)));

            AtomicBoolean activeFlag = new AtomicBoolean(true);
            ExecutorService worker = Executors.newSingleThreadExecutor();
            try {
                CompletableFuture<PacketByteBuf> offerReply = new CompletableFuture<>();
                DeliverySession session = new DeliverySession(
                        stubHost("slow.example.org", List.of()), null, game, worker,
                        verifier, offerReply, activeFlag::get, () -> activeFlag.set(false));
                Wire.OfferPayload slowOffer = signManifest(key, slowManifest);
                worker.submit(() -> session.processOffer(slowOffer)).get(10, TimeUnit.SECONDS);
                session.accept(true, false);
                assertTrue(chunkSent.await(5, TimeUnit.SECONDS), "CDN should have started streaming");

                // Abandon while CDN is streaming -> must cancel promptly without waiting for full file.
                activeFlag.set(false);
                session.abandon();
                releaseServer.countDown();

                // Verify worker becomes free quickly.
                AtomicInteger probe = new AtomicInteger();
                worker.submit(() -> probe.set(42)).get(5, TimeUnit.SECONDS);
                assertEquals(42, probe.get());
                assertEquals(DeliverySession.Phase.CANCELLED, session.phase());
            } finally {
                worker.shutdownNow();
            }

            // Also verify client chunk-progress idle watchdog fails stalled relay download.
            byte[] relayData = "relay-data".getBytes(StandardCharsets.UTF_8);
            Manifest relayManifest = new Manifest("relay_pack", "Relay", "", List.of(
                    new Manifest.Entry(Manifest.Action.DELIVER, "resources/r.txt", "r.txt", "",
                            relayData.length, Manifest.hash(relayData), Manifest.hash512(relayData))));
            CompletableFuture<PacketByteBuf> relayReply = new CompletableFuture<>();
            DeliverySession relaySession = new DeliverySession(
                    stubHost("relay.example.org", List.of()), null, game, directExecutor(),
                    verifier, relayReply, () -> true, () -> {});
            relaySession.processOffer(signManifest(key, relayManifest));
            relaySession.accept(true, false);
            assertEquals(DeliverySession.Phase.DOWNLOADING, relaySession.phase());
            assertTrue(relayReply.isDone());
            relaySession.checkIdleTimeout(System.nanoTime() + PackRelayConstants.CLIENT_CHUNK_IDLE_TIMEOUT_NANOS + 1_000_000L);
            assertEquals(DeliverySession.Phase.ERROR, relaySession.phase());
            assertTrue(relaySession.message().contains("stalled"));
        } finally {
            releaseServer.countDown();
            server.stop(0);
        }
    }

    @Test
    void delayedCdnSyncAckAfterFastCdnCompletionDoesNotDeadlock() throws Exception {
        byte[] fastJar = "FAST-CDN-MOD".getBytes(StandardCharsets.UTF_8);
        String fast512 = Manifest.hash512(fastJar);
        CountDownLatch cdnServed = new CountDownLatch(1);

        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        int port = server.getAddress().getPort();
        String base = "http://127.0.0.1:" + port;
        try {
            server.createContext("/v2/version_files", exchange -> {
                String json = """
                        {"%s":{"id":"v1","project_id":"p1","files":[{"url":"%s/cdn/fast.jar","size":%d,"hashes":{"sha512":"%s"}}]}}
                        """.formatted(fast512, base, fastJar.length, fast512);
                byte[] out = json.getBytes(StandardCharsets.UTF_8);
                exchange.sendResponseHeaders(200, out.length);
                exchange.getResponseBody().write(out);
                exchange.close();
            });
            server.createContext("/cdn/fast.jar", exchange -> {
                exchange.sendResponseHeaders(200, fastJar.length);
                exchange.getResponseBody().write(fastJar);
                exchange.close();
                cdnServed.countDown();
            });
            server.start();

            ModrinthVerifier verifier = ModrinthVerifierTestHelper.createLocal(base + "/v2/version_files", port);
            ServerIdentity.KeyMaterial key = ServerIdentity.generateKeyPair();
            ClientConfig.save(game, new ClientConfig(true, true, false));
            Manifest fastManifest = new Manifest("fast_pack", "Fast", "", List.of(
                    new Manifest.Entry(Manifest.Action.DELIVER, "mods/fast.jar", "Fast", "1.0",
                            fastJar.length, Manifest.hash(fastJar), fast512)));

            ExecutorService worker = Executors.newSingleThreadExecutor();
            try {
                CompletableFuture<PacketByteBuf> offerReply = new CompletableFuture<>();
                DeliverySession session = new DeliverySession(
                        stubHost("fast.example.org", List.of()), null, game, worker,
                        verifier, offerReply, () -> true, () -> {});
                Wire.OfferPayload offer = signManifest(key, fastManifest);
                worker.submit(() -> session.processOffer(offer)).get(10, TimeUnit.SECONDS);

                session.accept(true, false);
                PacketByteBuf syncMsg = offerReply.get(10, TimeUnit.SECONDS);
                assertEquals(Wire.CDN_SYNC, syncMsg.readUnsignedByte());

                // Force worker to finish CDN download and park on slot.get(...) BEFORE server ACK arrives.
                assertTrue(cdnServed.await(5, TimeUnit.SECONDS));
                Thread.sleep(75);

                CompletableFuture<PacketByteBuf> afterAckReply = new CompletableFuture<>();
                session.onCdnSyncAck(afterAckReply);

                PacketByteBuf finished = afterAckReply.get(5, TimeUnit.SECONDS);
                assertEquals(Wire.FINISHED, finished.readUnsignedByte());
                assertEquals(DeliverySession.Phase.READY, session.phase());
                assertEquals(1, session.completed());
            } finally {
                worker.shutdownNow();
            }
        } finally {
            server.stop(0);
        }
    }

    @Test
    void removalOnlyManifestUnderStrictModeTransitionsToReadyWithoutDownloads() throws Exception {
        Path oldMod = PathsPolicy.target(game, "mods/retired-mod.jar", true);
        Files.writeString(oldMod, "legacy mod bytes");

        ServerIdentity.KeyMaterial key = ServerIdentity.generateKeyPair();
        ClientConfig.save(game, new ClientConfig(true, true, true)); // Strict Mode ON
        Manifest removeOnly = new Manifest("remove_only", "Remove Only", "", List.of(
                new Manifest.Entry(Manifest.Action.REMOVE_MOD, "mods/retired-mod.jar", "retired-mod.jar", "", 0, "", "")));

        ExecutorService worker = Executors.newSingleThreadExecutor();
        try {
            CompletableFuture<PacketByteBuf> offerReply = new CompletableFuture<>();
            DeliverySession session = new DeliverySession(
                    stubHost("remove.example.org", List.of()), null, game, worker,
                    ModrinthVerifier.createDefault(), offerReply, () -> true, () -> {});
            Wire.OfferPayload offer = signManifest(key, removeOnly);
            worker.submit(() -> session.processOffer(offer)).get(10, TimeUnit.SECONDS);

            assertEquals(DeliverySession.Phase.REVIEW, session.phase());
            assertTrue(session.strictMode());
            assertFalse(session.hasUnverifiedCode(), "REMOVE_MOD must not trigger Strict Mode unverified-code block");

            session.accept(true, false);
            PacketByteBuf reply = offerReply.get(10, TimeUnit.SECONDS);
            assertEquals(Wire.FINISHED, reply.readUnsignedByte());
            assertEquals(DeliverySession.Phase.READY, session.phase());
            assertEquals(0, session.completed());
            assertEquals("legacy mod bytes", Files.readString(oldMod), "Live mod stays untouched until post-exit ApplyMain");
        } finally {
            worker.shutdownNow();
        }
    }

    @Test
    void clientTickRecoversScreenHijackedByCompetingModAndDisconnectRespectsPhase() throws Exception {
        byte[] asset = "asset".getBytes(StandardCharsets.UTF_8);
        ServerIdentity.KeyMaterial key = ServerIdentity.generateKeyPair();
        ClientConfig.save(game, new ClientConfig(false, false, false));
        Manifest manifest = new Manifest("screen_guard", "Screen Guard", "", List.of(
                new Manifest.Entry(Manifest.Action.DELIVER, "resources/banner.txt", "banner.txt", "",
                        asset.length, Manifest.hash(asset), Manifest.hash512(asset))));

        java.util.concurrent.atomic.AtomicInteger screenRestores = new java.util.concurrent.atomic.AtomicInteger();
        java.util.concurrent.atomic.AtomicBoolean isActive = new java.util.concurrent.atomic.AtomicBoolean(true);
        DeliverySession.Host trackingHost = new DeliverySession.Host() {
            @Override public String displayAddress() { return "guard.example.org"; }
            @Override public String canonicalEndpoint() { return "guard.example.org:25565"; }
            @Override public void execute(Runnable action) { action.run(); }
            @Override public void restoreScreen(Screen previous) {}
            @Override public void ensureDeliveryScreen(DeliverySession session) { screenRestores.incrementAndGet(); }
            @Override public void scheduleStop() {}
            @Override public void disconnect(String reason) {}
            @Override public void openMultiplayerScreen() {}
            @Override public List<Path> ownModPaths() { return List.of(); }
        };

        ExecutorService worker = Executors.newSingleThreadExecutor();
        try {
            CompletableFuture<PacketByteBuf> offerReply = new CompletableFuture<>();
            DeliverySession session = new DeliverySession(
                    trackingHost, null, game, worker,
                    ModrinthVerifier.createDefault(), offerReply, isActive::get, () -> isActive.set(false));
            Wire.OfferPayload offer = signManifest(key, manifest);
            worker.submit(() -> session.processOffer(offer)).get(10, TimeUnit.SECONDS);

            assertEquals(DeliverySession.Phase.REVIEW, session.phase());
            assertTrue(session.shouldKeepScreenVisible());

            // Simulate another mod replacing DeliveryScreen -> LATE client tick restores DeliveryScreen.
            session.onClientTick(System.nanoTime());
            assertEquals(1, screenRestores.get());

            // Competing AutoReconnect / disconnect screen mod must be cancelled while session is active.
            assertTrue(PackRelayClient.handleDisconnect(session, null, "Simulated server disconnect"));
            assertEquals(DeliverySession.Phase.ERROR, session.phase());
            assertEquals(2, screenRestores.get());
            assertTrue(session.shouldKeepScreenVisible(), "ERROR screen must remain visible so user can read failure");

            // Leaving cancels session -> screen guard and disconnect interceptor both release cleanly.
            session.leave();
            assertFalse(session.shouldKeepScreenVisible());
            int countBeforeLeaveTick = screenRestores.get();
            session.onClientTick(System.nanoTime());
            assertEquals(countBeforeLeaveTick, screenRestores.get(), "Cancelled session must never re-open DeliveryScreen");
            assertFalse(PackRelayClient.handleDisconnect(session, null, "After cancel"),
                    "Cancelled session must allow normal disconnect handling by other mods");
        } finally {
            worker.shutdownNow();
        }
    }
}
