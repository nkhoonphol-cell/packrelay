package com.packrelay.security;

import com.packrelay.core.Manifest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.Signature;
import java.util.List;
import static org.junit.jupiter.api.Assertions.*;

class ServerIdentityTest {
    @TempDir Path game;

    @Test
    void persistsEd25519KeypairAndVerifiesDomainSeparatedOfferSignature() throws Exception {
        ServerIdentity.KeyMaterial created = ServerIdentity.loadOrCreateServerKey(game);
        ServerIdentity.KeyMaterial reloaded = ServerIdentity.loadOrCreateServerKey(game);
        assertArrayEquals(created.publicKeyX509(), reloaded.publicKeyX509());
        assertEquals(created.fingerprint(), reloaded.fingerprint());
        assertTrue(Files.isRegularFile(game.resolve("packrelay/server.key")));

        byte[] manifestBytes = new Manifest("pack_a", "Test Server", "Notes", List.of()).encode();
        byte[] sig = ServerIdentity.signOffer(created.privateKey(), manifestBytes);
        assertTrue(ServerIdentity.verifyOffer(created.publicKeyX509(), manifestBytes, sig));

        // Tampered manifest bytes must fail verification
        byte[] tampered = manifestBytes.clone();
        tampered[tampered.length - 1] ^= 0x01;
        assertFalse(ServerIdentity.verifyOffer(created.publicKeyX509(), tampered, sig));

        // Signature without domain-separation prefix must fail verification
        Signature rawSig = Signature.getInstance("Ed25519");
        rawSig.initSign(created.privateKey());
        rawSig.update(manifestBytes);
        assertFalse(ServerIdentity.verifyOffer(created.publicKeyX509(), manifestBytes, rawSig.sign()));

        // Wrong public key must fail verification
        ServerIdentity.KeyMaterial other = ServerIdentity.generateKeyPair();
        assertFalse(ServerIdentity.verifyOffer(other.publicKeyX509(), manifestBytes, sig));
    }

    @Test
    void canonicalizesHostPortDnsTrailingDotAndIpv6Endpoints() {
        assertEquals("play.example.org:25565", ServerIdentity.canonicalEndpoint("PLAY.EXAMPLE.ORG."));
        assertEquals("play.example.org:25565", ServerIdentity.canonicalEndpoint("play.example.org:25565"));
        assertEquals("play.example.org:25565", ServerIdentity.canonicalEndpoint("play.example.org..:25565"));
        assertEquals("play.example.org:25570", ServerIdentity.canonicalEndpoint("Play.Example.Org:25570"));
        assertEquals("[::1]:25565", ServerIdentity.canonicalEndpoint("::1"));
        assertEquals("[::1]:25565", ServerIdentity.canonicalEndpoint("[::1]:25565"));
        assertEquals("[::1]:25577", ServerIdentity.canonicalEndpoint("[::1]:25577"));
    }

    @Test
    void endpointOnlyTofuDetectsKeyMismatchEvenWhenAttackerChangesPackId() throws Exception {
        ServerIdentity.KeyMaterial legitimate = ServerIdentity.generateKeyPair();
        ServerIdentity.KeyMaterial attacker = ServerIdentity.generateKeyPair();

        // First connection to play.example.org (implicit :25565)
        var first = ServerIdentity.checkTrust(game, "play.example.org", legitimate.publicKeyX509());
        assertEquals(ServerIdentity.TrustStatus.FIRST_SEEN, first.status());
        assertEquals("play.example.org:25565", first.canonicalEndpoint());

        // User approves -> key is pinned strictly by canonical endpoint (NOT packId)
        ServerIdentity.pinTrust(game, "play.example.org", legitimate.publicKeyX509());

        // Reconnect with uppercase + trailing dot + explicit default port matches pinned key
        var matched = ServerIdentity.checkTrust(game, "PLAY.EXAMPLE.ORG.:25565", legitimate.publicKeyX509());
        assertEquals(ServerIdentity.TrustStatus.MATCHED, matched.status());
        assertEquals(legitimate.fingerprint(), matched.pinnedFingerprint());

        // Attacker MITM presents a brand-new manifest with a DIFFERENT packId and different key
        Manifest attackerManifest = new Manifest("brand_new_pack_id_999", "Fake Pack", "", List.of());
        byte[] attackerBytes = attackerManifest.encode();
        byte[] attackerSig = ServerIdentity.signOffer(attacker.privateKey(), attackerBytes);
        assertTrue(ServerIdentity.verifyOffer(attacker.publicKeyX509(), attackerBytes, attackerSig));

        // Endpoint-only TOFU MUST still detect MISMATCH regardless of attacker's packId!
        var mismatch = ServerIdentity.checkTrust(game, "play.example.org:25565", attacker.publicKeyX509());
        assertEquals(ServerIdentity.TrustStatus.MISMATCH, mismatch.status());
        assertEquals(legitimate.fingerprint(), mismatch.pinnedFingerprint());
        assertEquals(attacker.fingerprint(), mismatch.presentedFingerprint());
    }

    @Test
    void malformedKeysOrSignaturesReturnFalseCleanly() {
        byte[] data = "hello".getBytes(StandardCharsets.UTF_8);
        assertFalse(ServerIdentity.verifyOffer(null, data, new byte[64]));
        assertFalse(ServerIdentity.verifyOffer(new byte[]{1, 2, 3}, data, new byte[64]));
        assertFalse(ServerIdentity.verifyOffer(new byte[300], data, new byte[64]));
    }
}
