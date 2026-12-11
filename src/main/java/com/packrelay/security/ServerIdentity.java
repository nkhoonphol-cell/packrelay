package com.packrelay.security;

import com.packrelay.core.Manifest;
import com.packrelay.core.PathsPolicy;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.nio.file.attribute.PosixFilePermission;
import java.security.*;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.*;

/** Pure JDK 17 Ed25519 server identity, domain-separated offer signatures, and endpoint-only client TOFU store. */
public final class ServerIdentity {
    public static final byte[] OFFER_DOMAIN = "PackRelay-Offer-v1\0".getBytes(StandardCharsets.US_ASCII);
    public static final int MAX_KEY_BYTES = 256;
    public static final int MAX_SIGNATURE_BYTES = 256;
    private static final String KEY_MAGIC = "PACKRELAY-ED25519-V1";
    private static final int DEFAULT_MC_PORT = 25565;

    public record KeyMaterial(PrivateKey privateKey, byte[] publicKeyX509, String fingerprint) {
        public KeyMaterial {
            Objects.requireNonNull(privateKey);
            publicKeyX509 = Objects.requireNonNull(publicKeyX509).clone();
            if (publicKeyX509.length == 0 || publicKeyX509.length > MAX_KEY_BYTES) {
                throw new IllegalArgumentException("Invalid Ed25519 public key length");
            }
            Objects.requireNonNull(fingerprint);
        }

        @Override
        public byte[] publicKeyX509() {
            return publicKeyX509.clone();
        }
    }

    public enum TrustStatus {
        FIRST_SEEN,
        MATCHED,
        MISMATCH
    }

    public record TrustCheck(
            TrustStatus status,
            String canonicalEndpoint,
            String presentedFingerprint,
            String pinnedFingerprint
    ) {}

    private ServerIdentity() {}

    public static KeyMaterial generateKeyPair() throws GeneralSecurityException {
        KeyPairGenerator gen = KeyPairGenerator.getInstance("Ed25519");
        KeyPair pair = gen.generateKeyPair();
        byte[] pub = pair.getPublic().getEncoded();
        return new KeyMaterial(pair.getPrivate(), pub, fingerprint(pub));
    }

    /** Loads packrelay/server.key or generates a new Ed25519 identity with 0600 permissions where POSIX is supported. */
    public static KeyMaterial loadOrCreateServerKey(Path game) throws IOException, GeneralSecurityException {
        Path keyFile = PathsPolicy.internal(game, "server.key");
        if (PathsPolicy.isLinked(keyFile)) {
            throw new IOException("Refusing linked server identity key");
        }
        if (Files.exists(keyFile, LinkOption.NOFOLLOW_LINKS)) {
            if (!Files.isRegularFile(keyFile, LinkOption.NOFOLLOW_LINKS) || Files.size(keyFile) > 4096) {
                throw new IOException("Invalid server identity key file");
            }
            List<String> lines = Files.readAllLines(keyFile, StandardCharsets.US_ASCII);
            if (lines.size() != 3 || !KEY_MAGIC.equals(lines.get(0))) {
                throw new IOException("Corrupt server identity key format");
            }
            byte[] pkcs8 = Base64.getDecoder().decode(lines.get(1));
            byte[] x509 = Base64.getDecoder().decode(lines.get(2));
            KeyFactory kf = KeyFactory.getInstance("Ed25519");
            PrivateKey priv = kf.generatePrivate(new PKCS8EncodedKeySpec(pkcs8));
            PublicKey pub = kf.generatePublic(new X509EncodedKeySpec(x509));
            byte[] encodedPub = pub.getEncoded();
            // Self-test that private and public keys form a matching pair.
            byte[] probe = "key-self-check".getBytes(StandardCharsets.US_ASCII);
            if (!verifyOffer(encodedPub, probe, signOffer(priv, probe))) {
                throw new IOException("Server identity keypair mismatch");
            }
            applyOwnerOnlyPermissions(keyFile);
            return new KeyMaterial(priv, encodedPub, fingerprint(encodedPub));
        }

        KeyMaterial generated = generateKeyPair();
        String serialized = KEY_MAGIC + "\n"
                + Base64.getEncoder().encodeToString(generated.privateKey().getEncoded()) + "\n"
                + Base64.getEncoder().encodeToString(generated.publicKeyX509()) + "\n";
        PathsPolicy.writeAtomic(keyFile, serialized.getBytes(StandardCharsets.US_ASCII));
        applyOwnerOnlyPermissions(keyFile);
        return generated;
    }

    private static void applyOwnerOnlyPermissions(Path file) {
        try {
            if (Files.getFileStore(file).supportsFileAttributeView("posix")) {
                Files.setPosixFilePermissions(file, EnumSet.of(
                        PosixFilePermission.OWNER_READ,
                        PosixFilePermission.OWNER_WRITE));
            }
        } catch (UnsupportedOperationException | IOException ignored) {
            // Windows NTFS or filesystems without POSIX view.
        }
    }

    /** Signs domain-separated payload: "PackRelay-Offer-v1\0" || canonicalManifestBytes. */
    public static byte[] signOffer(PrivateKey privateKey, byte[] canonicalManifestBytes) throws GeneralSecurityException {
        Objects.requireNonNull(privateKey);
        Objects.requireNonNull(canonicalManifestBytes);
        Signature sig = Signature.getInstance("Ed25519");
        sig.initSign(privateKey);
        sig.update(OFFER_DOMAIN);
        sig.update(canonicalManifestBytes);
        return sig.sign();
    }

    /** Verifies domain-separated Ed25519 offer signature. Returns false on invalid signature or malformed key. */
    public static boolean verifyOffer(byte[] publicKeyX509, byte[] canonicalManifestBytes, byte[] signatureBytes) {
        if (publicKeyX509 == null || canonicalManifestBytes == null || signatureBytes == null
                || publicKeyX509.length == 0 || publicKeyX509.length > MAX_KEY_BYTES
                || signatureBytes.length == 0 || signatureBytes.length > MAX_SIGNATURE_BYTES) {
            return false;
        }
        try {
            KeyFactory kf = KeyFactory.getInstance("Ed25519");
            PublicKey publicKey = kf.generatePublic(new X509EncodedKeySpec(publicKeyX509));
            Signature sig = Signature.getInstance("Ed25519");
            sig.initVerify(publicKey);
            sig.update(OFFER_DOMAIN);
            sig.update(canonicalManifestBytes);
            return sig.verify(signatureBytes);
        } catch (GeneralSecurityException | IllegalArgumentException e) {
            return false;
        }
    }

    /** Human-readable 128-bit colon-grouped SHA-256 fingerprint of an X.509 public key. */
    public static String fingerprint(byte[] publicKeyX509) {
        String hex = Manifest.hash(publicKeyX509).toUpperCase(Locale.ROOT);
        StringBuilder out = new StringBuilder(39);
        for (int i = 0; i < 32; i += 4) {
            if (i > 0) {
                out.append(':');
            }
            out.append(hex, i, i + 4);
        }
        return out.toString();
    }

    /**
     * Canonicalizes a server endpoint for endpoint-only TOFU pinning:
     * lowercased host, trailing DNS dot(s) stripped, default port :25565 normalized.
     */
    public static String canonicalEndpoint(String rawAddress) {
        if (rawAddress == null) {
            throw new IllegalArgumentException("Missing server endpoint");
        }
        String trimmed = rawAddress.trim();
        if (trimmed.isEmpty()) {
            throw new IllegalArgumentException("Blank server endpoint");
        }
        String host;
        int port = DEFAULT_MC_PORT;
        if (trimmed.startsWith("[")) {
            int close = trimmed.indexOf(']');
            if (close < 0) {
                throw new IllegalArgumentException("Malformed IPv6 endpoint: " + rawAddress);
            }
            host = trimmed.substring(1, close);
            String remainder = trimmed.substring(close + 1);
            if (remainder.startsWith(":")) {
                port = parsePort(remainder.substring(1));
            } else if (!remainder.isEmpty()) {
                throw new IllegalArgumentException("Malformed IPv6 endpoint suffix: " + rawAddress);
            }
        } else {
            int firstColon = trimmed.indexOf(':');
            int lastColon = trimmed.lastIndexOf(':');
            if (firstColon >= 0 && firstColon == lastColon) {
                host = trimmed.substring(0, lastColon);
                port = parsePort(trimmed.substring(lastColon + 1));
            } else {
                // Bare hostname without port, or bare unbracketed IPv6 literal (multiple colons).
                host = trimmed;
            }
        }
        return canonicalEndpoint(host, port);
    }

    public static String canonicalEndpoint(String rawHost, int port) {
        if (rawHost == null || rawHost.isBlank()) {
            throw new IllegalArgumentException("Blank server host");
        }
        if (port < 1 || port > 65535) {
            throw new IllegalArgumentException("Invalid port: " + port);
        }
        String host = rawHost.trim().toLowerCase(Locale.ROOT);
        if (host.startsWith("[") && host.endsWith("]") && host.length() > 2) {
            host = host.substring(1, host.length() - 1);
        }
        while (host.endsWith(".")) {
            host = host.substring(0, host.length() - 1);
        }
        if (host.isEmpty()) {
            throw new IllegalArgumentException("Empty host after normalization");
        }
        if (host.indexOf(':') >= 0) {
            return "[" + host + "]:" + port;
        }
        return host + ":" + port;
    }

    private static int parsePort(String rawPort) {
        try {
            int port = Integer.parseInt(rawPort.trim());
            if (port < 1 || port > 65535) {
                throw new IllegalArgumentException("Port out of range: " + rawPort);
            }
            return port;
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("Invalid port: " + rawPort, e);
        }
    }

    /** Endpoint-only TOFU trust file path: packrelay/trust/<sha256(canonicalHost:port)>.key (never uses packId). */
    public static Path trustFile(Path game, String canonicalEndpoint) throws IOException {
        String normalized = canonicalEndpoint(canonicalEndpoint);
        String keyId = Manifest.hash(normalized.getBytes(StandardCharsets.UTF_8));
        return PathsPolicy.internal(game, "trust", keyId + ".key");
    }

    /** Checks the presented Ed25519 key against the endpoint-only TOFU store without auto-pinning. */
    public static TrustCheck checkTrust(Path game, String rawEndpoint, byte[] presentedPublicKey) throws IOException {
        if (presentedPublicKey == null || presentedPublicKey.length == 0 || presentedPublicKey.length > MAX_KEY_BYTES) {
            throw new IOException("Invalid server public key");
        }
        String canonical = canonicalEndpoint(rawEndpoint);
        String presentedFp = fingerprint(presentedPublicKey);
        Path file = trustFile(game, canonical);
        if (PathsPolicy.isLinked(file)) {
            throw new IOException("Refusing linked trust store file");
        }
        if (!Files.exists(file, LinkOption.NOFOLLOW_LINKS)) {
            return new TrustCheck(TrustStatus.FIRST_SEEN, canonical, presentedFp, "");
        }
        if (!Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS) || Files.size(file) > 1024) {
            throw new IOException("Corrupt server trust pin for " + canonical);
        }
        String encoded = Files.readString(file, StandardCharsets.US_ASCII).trim();
        byte[] pinnedKey;
        try {
            pinnedKey = Base64.getDecoder().decode(encoded);
        } catch (IllegalArgumentException e) {
            throw new IOException("Corrupt server trust pin for " + canonical, e);
        }
        String pinnedFp = fingerprint(pinnedKey);
        if (Arrays.equals(pinnedKey, presentedPublicKey)) {
            return new TrustCheck(TrustStatus.MATCHED, canonical, presentedFp, pinnedFp);
        }
        return new TrustCheck(TrustStatus.MISMATCH, canonical, presentedFp, pinnedFp);
    }

    /** Pins (or explicitly re-pins after user confirmation) the server's Ed25519 key for canonicalEndpoint. */
    public static void pinTrust(Path game, String rawEndpoint, byte[] publicKeyX509) throws IOException {
        if (publicKeyX509 == null || publicKeyX509.length == 0 || publicKeyX509.length > MAX_KEY_BYTES) {
            throw new IOException("Invalid server public key");
        }
        String canonical = canonicalEndpoint(rawEndpoint);
        Path file = trustFile(game, canonical);
        String content = Base64.getEncoder().encodeToString(publicKeyX509) + "\n";
        PathsPolicy.writeAtomic(file, content.getBytes(StandardCharsets.US_ASCII));
    }
}
