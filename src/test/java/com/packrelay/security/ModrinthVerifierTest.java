package com.packrelay.security;

import com.packrelay.core.Manifest;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;
import static org.junit.jupiter.api.Assertions.*;

class ModrinthVerifierTest {
    @TempDir Path tempDir;

    @Test
    void productionCdnAllowlistBlocksSsrfNonHttpsAndLookalikeHosts() {
        assertTrue(ModrinthVerifier.isProductionModrinthCdnUri(
                URI.create("https://cdn.modrinth.com/data/AANobbMI/versions/12345/sodium-0.5.8.jar")));
        assertTrue(ModrinthVerifier.isProductionModrinthCdnUri(
                URI.create("https://cdn.modrinth.com:443/data/abc/file.jar")));

        // SSRF / protocol / host spoofing vectors must all be rejected
        assertFalse(ModrinthVerifier.isProductionModrinthCdnUri(URI.create("http://cdn.modrinth.com/data/a.jar")));
        assertFalse(ModrinthVerifier.isProductionModrinthCdnUri(URI.create("https://evil.example.com/a.jar")));
        assertFalse(ModrinthVerifier.isProductionModrinthCdnUri(URI.create("https://cdn.modrinth.com.evil.com/a.jar")));
        assertFalse(ModrinthVerifier.isProductionModrinthCdnUri(URI.create("https://169.254.169.254/latest/meta-data/")));
        assertFalse(ModrinthVerifier.isProductionModrinthCdnUri(URI.create("https://user@cdn.modrinth.com/data/a.jar")));
        assertFalse(ModrinthVerifier.isProductionModrinthCdnUri(URI.create("https://cdn.modrinth.com:8443/data/a.jar")));
        assertFalse(ModrinthVerifier.isProductionModrinthCdnUri(URI.create("file:///etc/passwd")));
    }

    @Test
    void batchLookupClassifiesDataVerifiedModUnverifiedAndRejectsDisallowedDownloadUrls() throws Exception {
        byte[] verifiedJar = "verified-mod-payload".getBytes(StandardCharsets.UTF_8);
        byte[] ssrfJar = "ssrf-mod-payload".getBytes(StandardCharsets.UTF_8);
        byte[] unknownJar = "custom-mod-payload".getBytes(StandardCharsets.UTF_8);
        byte[] rpBytes = "pack-data".getBytes(StandardCharsets.UTF_8);
        byte[] jsBytes = "console.log('hi')".getBytes(StandardCharsets.UTF_8);

        String verified512 = Manifest.hash512(verifiedJar);
        String ssrf512 = Manifest.hash512(ssrfJar);

        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        int port = server.getAddress().getPort();
        String base = "http://127.0.0.1:" + port;
        try {
            server.createContext("/v2/version_files", exchange -> {
                String json = """
                        {
                          "%s": {
                            "id": "ver123",
                            "project_id": "proj123",
                            "files": [
                              {
                                "url": "%s/cdn/verified.jar",
                                "size": %d,
                                "hashes": { "sha512": "%s" }
                              }
                            ]
                          },
                          "%s": {
                            "id": "ver999",
                            "project_id": "proj999",
                            "files": [
                              {
                                "url": "https://evil.attacker.invalid/malware.jar",
                                "size": %d,
                                "hashes": { "sha512": "%s" }
                              }
                            ]
                          }
                        }
                        """.formatted(
                        verified512, base, verifiedJar.length, verified512,
                        ssrf512, ssrfJar.length, ssrf512
                );
                byte[] out = json.getBytes(StandardCharsets.UTF_8);
                exchange.getResponseHeaders().add("Content-Type", "application/json");
                exchange.sendResponseHeaders(200, out.length);
                exchange.getResponseBody().write(out);
                exchange.close();
            });
            server.createContext("/cdn/verified.jar", exchange -> {
                exchange.sendResponseHeaders(200, verifiedJar.length);
                exchange.getResponseBody().write(verifiedJar);
                exchange.close();
            });
            server.createContext("/cdn/tampered.jar", exchange -> {
                byte[] bad = "tampered-mod-payload".getBytes(StandardCharsets.UTF_8);
                exchange.sendResponseHeaders(200, bad.length);
                exchange.getResponseBody().write(bad);
                exchange.close();
            });
            server.start();

            ModrinthVerifier verifier = new ModrinthVerifier(
                    URI.create(base + "/v2/version_files"),
                    uri -> uri.getHost() != null && uri.getHost().equals("127.0.0.1") && uri.getPort() == port
            );

            Manifest manifest = new Manifest("pack", "Test", "", List.of(
                    new Manifest.Entry(Manifest.Action.DELIVER, "mods/verified.jar", "Verified", "1.0",
                            verifiedJar.length, Manifest.hash(verifiedJar), verified512),
                    new Manifest.Entry(Manifest.Action.DELIVER, "mods/ssrf.jar", "SSRF", "1.0",
                            ssrfJar.length, Manifest.hash(ssrfJar), ssrf512),
                    new Manifest.Entry(Manifest.Action.DELIVER, "mods/custom.jar", "Custom", "1.0",
                            unknownJar.length, Manifest.hash(unknownJar), Manifest.hash512(unknownJar)),
                    new Manifest.Entry(Manifest.Action.DELIVER, "resourcepacks/cozy.zip", "Cozy", "1.0",
                            rpBytes.length, Manifest.hash(rpBytes), Manifest.hash512(rpBytes)),
                    new Manifest.Entry(Manifest.Action.DELIVER, "kubejs/client_scripts/ui.js", "ui.js", "",
                            jsBytes.length, Manifest.hash(jsBytes), Manifest.hash512(jsBytes))
            ));

            Map<String, ModrinthVerifier.VerificationResult> results = verifier.verifyManifest(manifest, true);
            assertEquals(ModrinthVerifier.TrustTier.VERIFIED_MOD, results.get("mods/verified.jar").tier());
            assertEquals("proj123", results.get("mods/verified.jar").projectId());
            assertEquals(ModrinthVerifier.TrustTier.UNVERIFIED_CODE, results.get("mods/ssrf.jar").tier());
            assertTrue(results.get("mods/ssrf.jar").reason().contains("Rejected non-Modrinth"));
            assertEquals(ModrinthVerifier.TrustTier.UNVERIFIED_CODE, results.get("mods/custom.jar").tier());
            assertEquals(ModrinthVerifier.TrustTier.DATA, results.get("resourcepacks/cozy.zip").tier());
            assertEquals(ModrinthVerifier.TrustTier.UNVERIFIED_CODE, results.get("kubejs/client_scripts/ui.js").tier());

            // Verified CDN download succeeds and checks both SHA-256 and SHA-512
            Path destOk = tempDir.resolve("ok.download");
            AtomicLong progress = new AtomicLong();
            verifier.downloadVerified(
                    results.get("mods/verified.jar").downloadUri(),
                    destOk, verifiedJar.length, Manifest.hash(verifiedJar), verified512,
                    progress::addAndGet);
            assertEquals(verifiedJar.length, progress.get());
            assertArrayEquals(verifiedJar, Files.readAllBytes(destOk));

            // Hash mismatch on CDN rejects and deletes partial file
            Path destBad = tempDir.resolve("bad.download");
            IOException hashErr = assertThrows(IOException.class, () -> verifier.downloadVerified(
                    URI.create(base + "/cdn/tampered.jar"),
                    destBad, verifiedJar.length, Manifest.hash(verifiedJar), verified512, null));
            assertTrue(hashErr.getMessage().contains("checksum mismatch"));
            assertFalse(Files.exists(destBad));

            // Disallowed host rejected immediately before any network connection
            Path destSsrf = tempDir.resolve("ssrf.download");
            assertThrows(IOException.class, () -> verifier.downloadVerified(
                    URI.create("https://evil.attacker.invalid/malware.jar"),
                    destSsrf, ssrfJar.length, Manifest.hash(ssrfJar), ssrf512, null));
            assertFalse(Files.exists(destSsrf));
        } finally {
            server.stop(0);
        }
    }

    @Test
    void offlineOrUnreachableApiFallsBackToUnverifiedWithoutCrashing() {
        // Bind & close an ephemeral port so connection is deterministically refused
        ModrinthVerifier verifier = new ModrinthVerifier(
                URI.create("http://127.0.0.1:1/v2/version_files"),
                ModrinthVerifier::isProductionModrinthCdnUri
        );
        byte[] jar = "offline-test".getBytes(StandardCharsets.UTF_8);
        byte[] rp = "data-test".getBytes(StandardCharsets.UTF_8);
        Manifest manifest = new Manifest("p", "Offline", "", List.of(
                new Manifest.Entry(Manifest.Action.DELIVER, "mods/a.jar", "A", "1.0", jar.length, Manifest.hash(jar), Manifest.hash512(jar)),
                new Manifest.Entry(Manifest.Action.DELIVER, "resources/b.txt", "b.txt", "", rp.length, Manifest.hash(rp), Manifest.hash512(rp))
        ));

        Map<String, ModrinthVerifier.VerificationResult> res = verifier.verifyManifest(manifest, true);
        assertEquals(ModrinthVerifier.TrustTier.UNVERIFIED_CODE, res.get("mods/a.jar").tier());
        assertTrue(res.get("mods/a.jar").reason().contains("unreachable"));
        assertEquals(ModrinthVerifier.TrustTier.DATA, res.get("resources/b.txt").tier());
    }

    @Test
    void chunksLargeBatchRequestsNormalizesUppercaseKeysAndPreservesPreExistingDest() throws Exception {
        java.util.concurrent.atomic.AtomicInteger requestCount = new java.util.concurrent.atomic.AtomicInteger();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        int port = server.getAddress().getPort();
        String base = "http://127.0.0.1:" + port;

        byte[][] payloads = new byte[5][];
        String[] hashes512 = new String[5];
        java.util.List<Manifest.Entry> entries = new java.util.ArrayList<>();
        for (int i = 0; i < 5; i++) {
            payloads[i] = ("batch-mod-" + i).getBytes(StandardCharsets.UTF_8);
            hashes512[i] = Manifest.hash512(payloads[i]);
            entries.add(new Manifest.Entry(Manifest.Action.DELIVER, "mods/m" + i + ".jar", "M" + i, "1.0",
                    payloads[i].length, Manifest.hash(payloads[i]), hashes512[i]));
        }

        try {
            server.createContext("/v2/version_files", exchange -> {
                requestCount.incrementAndGet();
                String body = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
                StringBuilder resp = new StringBuilder("{");
                boolean first = true;
                for (int i = 0; i < 5; i++) {
                    if (body.contains(hashes512[i])) {
                        if (!first) resp.append(',');
                        first = false;
                        // Return UPPERCASE hex key to test case-insensitive merge
                        resp.append("\"").append(hashes512[i].toUpperCase(java.util.Locale.ROOT)).append("\":")
                                .append("{\"id\":\"v").append(i).append("\",\"project_id\":\"p").append(i)
                                .append("\",\"files\":[{\"url\":\"").append(base).append("/cdn/m").append(i).append(".jar")
                                .append("\",\"size\":").append(payloads[i].length)
                                .append(",\"hashes\":{\"sha512\":\"").append(hashes512[i].toUpperCase(java.util.Locale.ROOT)).append("\"}}]}");
                    }
                }
                resp.append('}');
                byte[] out = resp.toString().getBytes(StandardCharsets.UTF_8);
                exchange.sendResponseHeaders(200, out.length);
                exchange.getResponseBody().write(out);
                exchange.close();
            });
            server.createContext("/cdn/m0.jar", exchange -> {
                exchange.sendResponseHeaders(200, payloads[0].length);
                exchange.getResponseBody().write(payloads[0]);
                exchange.close();
            });
            server.start();

            ModrinthVerifier chunked = new ModrinthVerifier(
                    URI.create(base + "/v2/version_files"),
                    uri -> uri.getHost() != null && uri.getHost().equals("127.0.0.1") && uri.getPort() == port,
                    2
            );
            Manifest manifest = new Manifest("chunk_pack", "Chunked", "", entries);
            Map<String, ModrinthVerifier.VerificationResult> results = chunked.verifyManifest(manifest, true);
            assertEquals(3, requestCount.get(), "5 unique mods with batchSize=2 must issue exactly 3 POST batches");
            for (int i = 0; i < 5; i++) {
                assertEquals(ModrinthVerifier.TrustTier.VERIFIED_MOD, results.get("mods/m" + i + ".jar").tier());
            }

            // Pre-existing destination file must NOT be deleted when CREATE_NEW fails.
            Path existing = tempDir.resolve("keep-me.download");
            Files.writeString(existing, "important-existing-content");
            assertThrows(IOException.class, () -> chunked.downloadVerified(
                    URI.create(base + "/cdn/m0.jar"),
                    existing, payloads[0].length, Manifest.hash(payloads[0]), hashes512[0], null));
            assertEquals("important-existing-content", Files.readString(existing));

            // Pre-cancelled download fails immediately without creating destination file.
            Path cancelledDest = tempDir.resolve("cancelled.download");
            IOException cancelErr = assertThrows(IOException.class, () -> chunked.downloadVerified(
                    URI.create(base + "/cdn/m0.jar"),
                    cancelledDest, payloads[0].length, Manifest.hash(payloads[0]), hashes512[0], null, () -> true));
            assertTrue(cancelErr.getMessage().contains("cancelled"));
            assertFalse(Files.exists(cancelledDest));
        } finally {
            server.stop(0);
        }
    }
}
