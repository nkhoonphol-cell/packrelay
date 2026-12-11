package com.packrelay.net;

import com.mojang.authlib.GameProfile;
import com.packrelay.client.PackRelayClient;
import com.packrelay.core.Manifest;
import com.packrelay.server.PackPublisher;
import net.minecraft.server.network.ServerLoginNetworkHandler;
import net.minecraft.text.Text;
import net.minecraft.util.Uuids;
import org.junit.jupiter.api.Test;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.SocketAddress;
import java.nio.file.Path;
import java.time.Duration;
import java.util.*;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.atomic.AtomicReference;
import static org.junit.jupiter.api.Assertions.*;

class ServerTransferTest {
    private PackPublisher.PublishedPack samplePack() {
        byte[] payload = new byte[1024];
        var entry = new Manifest.Entry(Manifest.Action.DELIVER, "resources/chunk.bin", "chunk.bin", "",
                payload.length, Manifest.hash(payload), Manifest.hash512(payload));
        Manifest manifest = new Manifest("test_pack", "Test Pack", "Notes", List.of(entry));
        return new PackPublisher.PublishedPack(manifest, manifest.revision(), Path.of("."), 0,
                manifest.encode(), new byte[0], new byte[0]);
    }

    @Test
    void enforcesPerUuidPerIpAndGlobalCapsWithLoopbackExemption() throws Exception {
        var pack = samplePack();
        InetAddress remoteA = InetAddress.getByName("203.0.113.10");
        InetAddress remoteB = InetAddress.getByName("203.0.113.11");
        InetAddress loopback4 = InetAddress.getByName("127.0.0.1");
        InetAddress loopback6 = InetAddress.getByName("::1");

        List<ServerSession> active = new ArrayList<>();
        UUID u1 = UUID.randomUUID();
        UUID u2 = UUID.randomUUID();
        UUID u3 = UUID.randomUUID();

        assertNull(SessionAdmission.admissionError(active, u1, remoteA, 8, 2));
        active.add(new ServerSession(pack, null, u1, remoteA, 0L));

        assertNotNull(SessionAdmission.admissionError(active, u1, remoteB, 8, 2));
        assertNull(SessionAdmission.admissionError(active, u2, remoteA, 8, 2));
        active.add(new ServerSession(pack, null, u2, remoteA, 0L));

        assertNotNull(SessionAdmission.admissionError(active, u3, remoteA, 8, 2));

        for (int i = 0; i < 3; i++) {
            UUID u = UUID.randomUUID();
            assertNull(SessionAdmission.admissionError(active, u, loopback4, 8, 2));
            active.add(new ServerSession(pack, null, u, loopback4, 0L));
        }
        for (int i = 0; i < 3; i++) {
            UUID u = UUID.randomUUID();
            assertNull(SessionAdmission.admissionError(active, u, loopback6, 8, 2));
            active.add(new ServerSession(pack, null, u, loopback6, 0L));
        }
        assertEquals(8, active.size());
        assertNotNull(SessionAdmission.admissionError(active, UUID.randomUUID(), remoteB, 8, 2));
    }

    @Test
    void enforcesPreConsentPulseRequestIdleAndMaxSessionDeadlines() throws Exception {
        var pack = samplePack();
        long t0 = 1_000_000_000L;
        var session = new ServerSession(pack, null, UUID.randomUUID(), InetAddress.getByName("127.0.0.1"), t0);

        // Pre-consent timeout: alive at 4m59s, expired at 5m01s
        assertNull(session.timeoutReason(t0 + Duration.ofMinutes(4).plusSeconds(59).toNanos()));
        assertNotNull(session.timeoutReason(t0 + Duration.ofMinutes(5).plusSeconds(1).toNanos()));

        // Pulse due after 10s, unacked pulse expires after 30s
        assertFalse(session.beginPulseIfDue(t0 + Duration.ofSeconds(9).toNanos()));
        long pulseSent = t0 + Duration.ofSeconds(11).toNanos();
        assertTrue(session.beginPulseIfDue(pulseSent));
        assertNull(session.timeoutReason(pulseSent + Duration.ofSeconds(29).toNanos()));
        assertNotNull(session.timeoutReason(pulseSent + Duration.ofSeconds(31).toNanos()));
        session.ackPulse(pulseSent + Duration.ofSeconds(1).toNanos());

        // Start transfer: READY rejected, duplicate concurrent request rejected
        assertTrue(session.canReady());
        long transferStart = t0 + Duration.ofMinutes(3).toNanos();
        session.beginRequest(0, 0L, transferStart);
        assertFalse(session.canReady());
        assertThrows(IOException.class, () -> session.beginRequest(0, 0L, transferStart + 1));

        // While busy (server reading disk), REQUEST_IDLE_TIMEOUT does not prematurely fire
        assertNull(session.timeoutReason(transferStart + Duration.ofSeconds(65).toNanos()));

        // Once chunk completes (!busy), client must send next request within REQUEST_IDLE_TIMEOUT (60s)
        long chunkDone = transferStart + Duration.ofSeconds(2).toNanos();
        session.completeChunk(512, chunkDone);
        assertNull(session.timeoutReason(chunkDone + Duration.ofSeconds(59).toNanos()));
        String idleReason = session.timeoutReason(chunkDone + Duration.ofSeconds(61).toNanos());
        assertNotNull(idleReason);
        assertTrue(idleReason.contains("stalled"));

        // If client stays active, MAX_SESSION (45m) still enforces overall ceiling
        long activeAt35m = transferStart + Duration.ofMinutes(35).toNanos();
        session.beginRequest(0, 512L, activeAt35m);
        session.completeChunk(512, activeAt35m + Duration.ofSeconds(1).toNanos());
        assertNull(session.timeoutReason(activeAt35m + Duration.ofSeconds(10).toNanos()));
        assertNotNull(session.timeoutReason(transferStart + Duration.ofMinutes(45).plusSeconds(1).toNanos()));
    }

    @Test
    void preOfferAccessChecksNormalizedProfilesBansWhitelistAndFullServerPreDownload() {
        UUID onlineUuid = UUID.randomUUID();
        GameProfile onlinePlayer = new GameProfile(onlineUuid, "OnlineAlice");
        UUID expectedOfflineUuid = Uuids.getOfflinePlayerUuid("OfflineBob");
        //? if <=1.20.1 {
        GameProfile offlinePlayer = new GameProfile(null, "OfflineBob");
        //?} else {
        /*GameProfile offlinePlayer = new GameProfile(expectedOfflineUuid, "OfflineBob");*/
        //?}
        assertEquals(expectedOfflineUuid, SessionAdmission.profileId(offlinePlayer));
        assertEquals(expectedOfflineUuid, SessionAdmission.normalizedProfile(offlinePlayer).getId());

        SocketAddress remoteAddr = new InetSocketAddress("203.0.113.50", 54321);

        // 1. Player ban check receives normalized UUID even for offline profile
        SessionAdmission.AccessContext bannedOfflineCtx = stubAccess(
                p -> expectedOfflineUuid.equals(p.getId()), a -> false, false, p -> false, p -> false, false);
        assertNotNull(SessionAdmission.checkAccess(bannedOfflineCtx, offlinePlayer, remoteAddr));

        // 2. IP ban blocks pre-offer
        SessionAdmission.AccessContext ipBannedCtx = stubAccess(
                p -> false, remoteAddr::equals, false, p -> false, p -> false, false);
        assertNotNull(SessionAdmission.checkAccess(ipBannedCtx, onlinePlayer, remoteAddr));

        // 3. Whitelist enabled blocks non-whitelisted
        SessionAdmission.AccessContext wlRejectCtx = stubAccess(
                p -> false, a -> false, true, p -> false, p -> false, false);
        assertNotNull(SessionAdmission.checkAccess(wlRejectCtx, onlinePlayer, remoteAddr));

        // 4. Server full STILL ALLOWS whitelisted players to pre-download!
        SessionAdmission.AccessContext fullAllowedWhitelistedCtx = stubAccess(
                p -> false, a -> false, true, p -> onlineUuid.equals(p.getId()), p -> false, true);
        assertNull(SessionAdmission.checkAccess(fullAllowedWhitelistedCtx, onlinePlayer, remoteAddr));

        // 5. Server full blocks non-whitelisted without bypass
        SessionAdmission.AccessContext fullBlockedCtx = stubAccess(
                p -> false, a -> false, false, p -> false, p -> false, true);
        assertNotNull(SessionAdmission.checkAccess(fullBlockedCtx, onlinePlayer, remoteAddr));

        // 6. Null profile must be rejected before offer/slot allocation (Authlib itself rejects both-null/blank)
        SessionAdmission.AccessContext openCtx = stubAccess(
                p -> false, a -> false, false, p -> false, p -> false, false);
        assertNotNull(SessionAdmission.checkAccess(openCtx, null, remoteAddr));
    }

    @Test
    void earlyDisconnectAlwaysParksSynchronizerWithIncompleteFuture() {
        AtomicReference<Text> disconnectMsg = new AtomicReference<>();
        AtomicReference<CompletableFuture<?>> parked = new AtomicReference<>();

        ServerTransferService.earlyDisconnect(disconnectMsg::set, parked::set, "Blocked before offer");
        assertNotNull(disconnectMsg.get());
        assertEquals("Blocked before offer", disconnectMsg.get().getString());
        assertNotNull(parked.get(), "QUERY_START early disconnect MUST call synchronizer.waitFor(...)");
        assertFalse(parked.get().isDone(), "Parked future must remain incomplete so Fabric never calls acceptPlayer()");
    }

    @Test
    void onlyWireReadyCompletesSessionGateWhileRejectDisconnectAndShutdownLeaveItIncomplete() throws Exception {
        var pack = samplePack();
        InetAddress loopback = InetAddress.getByName("127.0.0.1");
        long now = System.nanoTime();
        ServerTransferService.SESSIONS.clear();
        try {
            // 1. reject() evicts immediately, leaves gate incomplete, and blocks pipelined Wire.READY before disconnect runs
            AtomicReference<Text> rejectedReason = new AtomicReference<>();
            ServerLoginNetworkHandler rejectedHandler = recordingHandler(rejectedReason);
            ServerSession rejectedSession = new ServerSession(pack, null, UUID.randomUUID(), loopback, now);
            ServerTransferService.SESSIONS.put(rejectedHandler, rejectedSession);

            AtomicReference<Runnable> queuedDisconnect = new AtomicReference<>();
            assertTrue(ServerTransferService.reject(queuedDisconnect::set, rejectedHandler, rejectedSession, "PackRelay changes were not accepted."));
            assertFalse(ServerTransferService.pending(rejectedHandler), "reject() must evict session immediately");
            assertFalse(rejectedSession.gate.isDone(), "reject() must leave session.gate incomplete");
            assertNotNull(queuedDisconnect.get(), "reject() must schedule handler.disconnect on server executor");

            // Even if a pipelined Wire.READY arrives before the queued server-thread disconnect runs, gate stays incomplete
            ServerTransferService.onOfferOrFileResponse(
                    Runnable::run, rejectedHandler, true, Wire.response(Wire.READY, pack.revision()));
            assertFalse(rejectedSession.gate.isDone(), "Pipelined Wire.READY after reject() must not complete gate");

            queuedDisconnect.get().run();
            assertNotNull(rejectedReason.get());
            assertEquals("PackRelay changes were not accepted.", rejectedReason.get().getString());
            assertFalse(rejectedSession.gate.isDone(), "Running disconnect must still leave session.gate incomplete");

            // 2. onDisconnect() removes session and leaves gate incomplete
            ServerLoginNetworkHandler disconnectedHandler = recordingHandler(new AtomicReference<>());
            ServerSession disconnectedSession = new ServerSession(pack, null, UUID.randomUUID(), loopback, now);
            ServerTransferService.SESSIONS.put(disconnectedHandler, disconnectedSession);

            ServerTransferService.onDisconnect(disconnectedHandler);
            assertFalse(ServerTransferService.pending(disconnectedHandler));
            assertFalse(disconnectedSession.gate.isDone(), "onDisconnect() must leave session.gate incomplete");
            ServerTransferService.onOfferOrFileResponse(
                    Runnable::run, disconnectedHandler, true, Wire.response(Wire.READY, pack.revision()));
            assertFalse(disconnectedSession.gate.isDone(), "Wire.READY after onDisconnect() must not complete gate");

            // 3. onServerStopping() clears active sessions and leaves all gates incomplete
            ServerLoginNetworkHandler stoppingHandler = recordingHandler(new AtomicReference<>());
            ServerSession stoppingSession = new ServerSession(pack, null, UUID.randomUUID(), loopback, now);
            ServerTransferService.SESSIONS.put(stoppingHandler, stoppingSession);

            ServerTransferService.onServerStopping();
            assertFalse(ServerTransferService.pending(stoppingHandler));
            assertFalse(stoppingSession.gate.isDone(), "onServerStopping() must leave session.gate incomplete");

            // 4. Only Wire.READY on an active, valid session completes session.gate
            ServerLoginNetworkHandler readyHandler = recordingHandler(new AtomicReference<>());
            ServerSession readySession = new ServerSession(pack, null, UUID.randomUUID(), loopback, now);
            ServerTransferService.SESSIONS.put(readyHandler, readySession);

            ServerTransferService.onOfferOrFileResponse(
                    Runnable::run, readyHandler, true, Wire.response(Wire.READY, pack.revision()));
            assertFalse(ServerTransferService.pending(readyHandler));
            assertTrue(readySession.gate.isDone(), "Valid Wire.READY must complete session.gate");
            assertFalse(readySession.gate.isCompletedExceptionally());
        } finally {
            ServerTransferService.SESSIONS.clear();
        }
    }

    @Test
    void reapsDeadConnectionClosedByCompetingModWithoutCompletingGate() throws Exception {
        var pack = samplePack();
        InetAddress loopback = InetAddress.getByName("127.0.0.1");
        long now = System.nanoTime();
        ServerTransferService.SESSIONS.clear();
        try {
            ServerLoginNetworkHandler closedHandler = recordingHandler(new AtomicReference<>());
            ServerSession closedSession = new ServerSession(pack, null, UUID.randomUUID(), loopback, now);
            ServerLoginNetworkHandler liveHandler = recordingHandler(new AtomicReference<>());
            ServerSession liveSession = new ServerSession(pack, null, UUID.randomUUID(), loopback, now);
            ServerTransferService.SESSIONS.put(closedHandler, closedSession);
            ServerTransferService.SESSIONS.put(liveHandler, liveSession);

            // Simulate another mod closing closedHandler's socket without firing DISCONNECT.
            ServerTransferService.onEndTick(Runnable::run, h -> h == liveHandler, now + Duration.ofSeconds(1).toNanos());

            assertFalse(ServerTransferService.pending(closedHandler), "Closed handler must be reaped on next tick");
            assertFalse(closedSession.gate.isDone(), "Reaping a closed handler must never complete session.gate");
            assertTrue(ServerTransferService.pending(liveHandler), "Healthy session must remain active");
        } finally {
            ServerTransferService.SESSIONS.clear();
        }
    }

    @Test
    void missingClientDisconnectUsesActualServerMinecraftVersion() throws Exception {
        var pack = samplePack();
        InetAddress loopback = InetAddress.getByName("127.0.0.1");
        long now = System.nanoTime();
        ServerTransferService.SESSIONS.clear();
        try {
            AtomicReference<Text> reason121 = new AtomicReference<>();
            ServerLoginNetworkHandler h121 = recordingHandler(reason121);
            ServerTransferService.SESSIONS.put(h121, new ServerSession(pack, null, UUID.randomUUID(), loopback, now));
            ServerTransferService.onOfferOrFileResponse(Runnable::run, "1.21.1", h121, false, null);
            assertNotNull(reason121.get());
            assertEquals("Install PackRelay for Fabric 1.21.1 once to join this server.", reason121.get().getString());

            AtomicReference<Text> reasonFallback = new AtomicReference<>();
            ServerLoginNetworkHandler hFallback = recordingHandler(reasonFallback);
            ServerTransferService.SESSIONS.put(hFallback, new ServerSession(pack, null, UUID.randomUUID(), loopback, now));
            ServerTransferService.onOfferOrFileResponse(Runnable::run, null, hFallback, false, null);
            assertNotNull(reasonFallback.get());
            assertEquals("Install the matching PackRelay for Fabric version once to join this server.", reasonFallback.get().getString());
        } finally {
            ServerTransferService.SESSIONS.clear();
        }
    }

    private static ServerLoginNetworkHandler recordingHandler(AtomicReference<Text> disconnectReason) {
        //? if >=1.20.5 {
        /*return new ServerLoginNetworkHandler(null, null, false) {*/
        //?} else {
        return new ServerLoginNetworkHandler(null, null) {
        //?}
            @Override
            public void disconnect(Text reason) {
                disconnectReason.set(reason);
            }
        };
    }

    @Test
    void sanitizesInternalPathsFromClientDisconnectMessages() {
        IOException internalLeak = new IOException("Published object missing: C:\\Users\\Admin\\server\\packrelay\\objects\\abc");
        String sanitized = ServerTransferService.sanitizeClientError("test", internalLeak);
        assertFalse(sanitized.contains("C:\\"), "Must never leak host paths: " + sanitized);
        assertFalse(sanitized.contains("packrelay\\objects"), "Must never leak internal paths: " + sanitized);

        var safeErr = new ServerTransferService.SafeClientError("PackRelay delivery revision expired.");
        assertEquals("PackRelay delivery revision expired.", ServerTransferService.sanitizeClientError("test", safeErr));
    }

    @Test
    void transportSecurityRequiresEncryptionForRemoteOnBothServerAndClient() throws Exception {
        InetAddress remote = InetAddress.getByName("203.0.113.99");
        InetAddress loopback4 = InetAddress.getByName("127.0.0.1");
        InetAddress loopback6 = InetAddress.getByName("::1");

        // Server: remote requires BOTH online-mode AND encryption; loopback allowed without encryption
        assertTrue(ServerTransferService.isTransportAllowed(true, true, remote));
        assertFalse(ServerTransferService.isTransportAllowed(true, false, remote));
        assertFalse(ServerTransferService.isTransportAllowed(false, true, remote));
        assertFalse(ServerTransferService.isTransportAllowed(false, false, remote));
        assertTrue(ServerTransferService.isTransportAllowed(false, false, loopback4));
        assertTrue(ServerTransferService.isTransportAllowed(false, false, loopback6));

        // Client: remote requires encryption; loopback allowed without encryption
        assertTrue(PackRelayClient.isTransportAllowed(true, new InetSocketAddress(remote, 25565)));
        assertFalse(PackRelayClient.isTransportAllowed(false, new InetSocketAddress(remote, 25565)));
        assertTrue(PackRelayClient.isTransportAllowed(false, new InetSocketAddress(loopback4, 25565)));
        assertTrue(PackRelayClient.isTransportAllowed(false, new InetSocketAddress(loopback6, 25565)));
    }

    @Test
    void signedOfferWireCodecRoundTripsAndRejectsTrailingBytes() throws Exception {
        var pack = samplePack();
        byte[] pub = new byte[]{1, 2, 3, 4};
        byte[] sig = new byte[]{5, 6, 7, 8};
        var buf = Wire.writeOffer(pack.encoded(), pub, sig);
        Wire.OfferPayload decoded = Wire.readOffer(buf);
        assertArrayEquals(pack.encoded(), decoded.manifestBytes());
        assertArrayEquals(pub, decoded.publicKeyX509());
        assertArrayEquals(sig, decoded.signature());

        var trailing = Wire.writeOffer(pack.encoded(), pub, sig);
        trailing.writeByte(0x42);
        assertThrows(IOException.class, () -> Wire.readOffer(trailing));

        var ack = Wire.cdnSyncAck();
        assertEquals(Wire.CDN_SYNC_ACK_INDEX, ack.readVarInt());
        assertEquals(0L, ack.readLong());
        assertEquals(0, ack.readByteArray(Manifest.CHUNK_BYTES).length);
        assertFalse(ack.isReadable());
    }

    @Test
    void cdnSyncTransitionsOutOfPreConsentTimeoutWhileKeepingIdleAndMaxDeadlines() throws Exception {
        var pack = samplePack();
        long t0 = 1_000_000_000L;
        var session = new ServerSession(pack, null, UUID.randomUUID(), InetAddress.getByName("127.0.0.1"), t0);

        // Client approves at 2m and starts Modrinth CDN downloads via CDN_SYNC.
        long tConsent = t0 + Duration.ofMinutes(2).toNanos();
        session.beginCdnSync(tConsent);
        assertFalse(session.canReady(), "READY must be blocked once CDN sync started");

        // Heartbeat every 30s keeps session alive WELL PAST the 5-minute PRE_CONSENT_TIMEOUT!
        long now = tConsent;
        for (int i = 0; i < 12; i++) { // 6 more minutes -> total 8m > 5m PRE_CONSENT_TIMEOUT
            now += Duration.ofSeconds(30).toNanos();
            assertNull(session.timeoutReason(now), "Active CDN sync must survive past 5m PRE_CONSENT_TIMEOUT");
            session.beginCdnSync(now);
        }

        // Stalled CDN client that stops sending CDN_SYNC is still caught by REQUEST_IDLE_TIMEOUT (60s).
        assertNotNull(session.timeoutReason(now + Duration.ofSeconds(61).toNanos()));

        // Client can cleanly transition from CDN_SYNC to server relay fallback (Wire.REQUEST).
        session.beginRequest(0, 0L, now + Duration.ofSeconds(10).toNanos());
        session.completeChunk(512, now + Duration.ofSeconds(11).toNanos());
        // CDN_SYNC after relay chunks already served must be rejected.
        long afterRelay = now + Duration.ofSeconds(12).toNanos();
        assertThrows(IOException.class, () -> session.beginCdnSync(afterRelay));
    }

    @Test
    void clientConfigSavesReloadsAndHandlesUtf8Bom(@org.junit.jupiter.api.io.TempDir Path gameDir) throws Exception {
        var defaults = com.packrelay.client.ClientConfig.load(gameDir);
        assertTrue(defaults.verifyModrinth());
        assertTrue(defaults.downloadModrinthCdn());
        assertFalse(defaults.strictVerifiedModsOnly());

        var strict = new com.packrelay.client.ClientConfig(true, false, true);
        com.packrelay.client.ClientConfig.save(gameDir, strict);
        assertEquals(strict, com.packrelay.client.ClientConfig.load(gameDir));

        Path cfgFile = gameDir.resolve("config/packrelay-client.properties");
        java.nio.file.Files.writeString(cfgFile, "\uFEFFverify.modrinth=false\nstrict.verified_mods_only=true\n");
        var bomLoaded = com.packrelay.client.ClientConfig.load(gameDir);
        assertFalse(bomLoaded.verifyModrinth());
        assertTrue(bomLoaded.downloadModrinthCdn());
        assertTrue(bomLoaded.strictVerifiedModsOnly());
    }

    private static SessionAdmission.AccessContext stubAccess(
            java.util.function.Predicate<GameProfile> banned,
            java.util.function.Predicate<SocketAddress> ipBanned,
            boolean wlEnabled,
            java.util.function.Predicate<GameProfile> whitelisted,
            java.util.function.Predicate<GameProfile> bypass,
            boolean full
    ) {
        return new SessionAdmission.AccessContext() {
            @Override public boolean isPlayerBanned(GameProfile p) { return banned.test(p); }
            @Override public boolean isIpBanned(SocketAddress a) { return ipBanned.test(a); }
            @Override public boolean isWhitelistEnabled() { return wlEnabled; }
            @Override public boolean isWhitelisted(GameProfile p) { return whitelisted.test(p); }
            @Override public boolean canBypassPlayerLimit(GameProfile p) { return bypass.test(p); }
            @Override public boolean isServerFull() { return full; }
        };
    }
}
