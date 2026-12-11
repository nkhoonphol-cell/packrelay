package com.packrelay.security;

import com.packrelay.core.Manifest;
import com.packrelay.core.PathsPolicy;
import java.io.*;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.MessageDigest;
import java.time.Duration;
import java.util.*;
import java.util.function.BooleanSupplier;
import java.util.function.Predicate;

/**
 * Hybrid Modrinth-Verified client resolver. Pure JDK 17 (zero external dependencies).
 * Hardcodes https://api.modrinth.com/v2/version_files and strictly allowlists https://cdn.modrinth.com/...
 * Never accepts arbitrary download URLs from game servers (zero SSRF).
 */
public final class ModrinthVerifier {
    public static final URI PRODUCTION_API_URI = URI.create("https://api.modrinth.com/v2/version_files");
    public static final String ALLOWED_CDN_HOST = "cdn.modrinth.com";
    public static final String DEFAULT_USER_AGENT = "IsZaelye/PackRelay (https://github.com/nkhoonphol-cell/packrelay)";
    static final int DEFAULT_BATCH_SIZE = 100;
    private static final int MAX_API_RESPONSE_BYTES = 8 * 1024 * 1024;
    private static final int MAX_JSON_DEPTH = 32;
    private static final Duration CONNECT_TIMEOUT = Duration.ofSeconds(8);
    private static final Duration API_TIMEOUT = Duration.ofSeconds(15);
    private static final Duration DOWNLOAD_TIMEOUT = Duration.ofSeconds(60);

    public enum TrustTier {
        DATA,
        VERIFIED_MOD,
        UNVERIFIED_CODE
    }

    public record VerificationResult(
            TrustTier tier,
            String projectId,
            String versionId,
            URI downloadUri,
            String reason
    ) {
        public static VerificationResult data() {
            return new VerificationResult(TrustTier.DATA, "", "", null, "Non-executable asset");
        }

        public static VerificationResult verified(String projectId, String versionId, URI downloadUri) {
            return new VerificationResult(TrustTier.VERIFIED_MOD, projectId, versionId, downloadUri, "Verified on Modrinth");
        }

        public static VerificationResult unverified(String reason) {
            return new VerificationResult(TrustTier.UNVERIFIED_CODE, "", "", null, reason);
        }
    }

    @FunctionalInterface
    public interface ProgressListener {
        void onBytes(long deltaBytes);
    }

    private final HttpClient http;
    private final URI apiUri;
    private final Predicate<URI> downloadAllowlist;
    private final int batchSize;
    private final String userAgent;

    public static ModrinthVerifier createDefault() {
        return createDefault(DEFAULT_USER_AGENT);
    }

    public static ModrinthVerifier createDefault(String userAgent) {
        return new ModrinthVerifier(PRODUCTION_API_URI, ModrinthVerifier::isProductionModrinthCdnUri, DEFAULT_BATCH_SIZE, userAgent);
    }

    /** Package-private constructor for deterministic local HttpServer testing. */
    ModrinthVerifier(URI apiUri, Predicate<URI> downloadAllowlist) {
        this(apiUri, downloadAllowlist, DEFAULT_BATCH_SIZE, DEFAULT_USER_AGENT);
    }

    /** Package-private constructor with configurable batch size for multi-batch testing. */
    ModrinthVerifier(URI apiUri, Predicate<URI> downloadAllowlist, int batchSize) {
        this(apiUri, downloadAllowlist, batchSize, DEFAULT_USER_AGENT);
    }

    ModrinthVerifier(URI apiUri, Predicate<URI> downloadAllowlist, int batchSize, String userAgent) {
        this.apiUri = Objects.requireNonNull(apiUri);
        this.downloadAllowlist = Objects.requireNonNull(downloadAllowlist);
        this.batchSize = Math.max(1, batchSize);
        this.userAgent = (userAgent == null || userAgent.isBlank()) ? DEFAULT_USER_AGENT : userAgent.trim();
        this.http = HttpClient.newBuilder()
                .connectTimeout(CONNECT_TIMEOUT)
                .followRedirects(HttpClient.Redirect.NEVER)
                .build();
    }

    public String userAgent() {
        return userAgent;
    }

    /** Production SSRF guard: HTTPS only, exact host cdn.modrinth.com, default port 443, no userInfo. */
    public static boolean isProductionModrinthCdnUri(URI uri) {
        if (uri == null || uri.getScheme() == null || uri.getHost() == null) {
            return false;
        }
        if (!"https".equalsIgnoreCase(uri.getScheme())) {
            return false;
        }
        if (!ALLOWED_CDN_HOST.equalsIgnoreCase(uri.getHost())) {
            return false;
        }
        int port = uri.getPort();
        if (port != -1 && port != 443) {
            return false;
        }
        if (uri.getRawUserInfo() != null) {
            return false;
        }
        String path = uri.getRawPath();
        return path != null && path.startsWith("/") && path.length() > 1;
    }

    public boolean isAllowedDownloadUri(URI uri) {
        return uri != null && downloadAllowlist.test(uri);
    }

    /**
     * Classifies every entry in the manifest without sending client inventory.
     * Only SHA-512 hashes of server-offered DELIVER mods are queried against Modrinth.
     */
    public Map<String, VerificationResult> verifyManifest(Manifest manifest, boolean queryModrinth) {
        Map<String, VerificationResult> results = new LinkedHashMap<>();
        List<Manifest.Entry> modDeliveries = new ArrayList<>();
        for (Manifest.Entry entry : manifest.entries()) {
            String path = entry.path();
            if (path.startsWith("resourcepacks/") || path.startsWith("resources/") || path.startsWith("shaderpacks/")) {
                results.put(path, VerificationResult.data());
            } else if (path.startsWith("kubejs/")) {
                results.put(path, VerificationResult.unverified("Executable KubeJS script"));
            } else if (path.startsWith("mods/")) {
                if (entry.action() == Manifest.Action.REMOVE_MOD) {
                    results.put(path, VerificationResult.unverified("Named mod removal"));
                } else {
                    modDeliveries.add(entry);
                }
            } else {
                results.put(path, VerificationResult.unverified("Unclassified path"));
            }
        }

        if (modDeliveries.isEmpty()) {
            return Collections.unmodifiableMap(results);
        }
        if (!queryModrinth) {
            for (Manifest.Entry entry : modDeliveries) {
                results.put(entry.path(), VerificationResult.unverified("Modrinth verification disabled"));
            }
            return Collections.unmodifiableMap(results);
        }

        Map<String, Object> lookupResponse;
        try {
            lookupResponse = batchLookupSha512(modDeliveries);
        } catch (IOException | InterruptedException e) {
            if (e instanceof InterruptedException) {
                Thread.currentThread().interrupt();
            }
            for (Manifest.Entry entry : modDeliveries) {
                results.put(entry.path(), VerificationResult.unverified("Modrinth API unreachable"));
            }
            return Collections.unmodifiableMap(results);
        }

        for (Manifest.Entry entry : modDeliveries) {
            results.put(entry.path(), evaluateModEntry(entry, lookupResponse));
        }
        return Collections.unmodifiableMap(results);
    }

    @SuppressWarnings("unchecked")
    private VerificationResult evaluateModEntry(Manifest.Entry entry, Map<String, Object> responseMap) {
        Object rawVersion = responseMap.get(entry.sha512());
        if (!(rawVersion instanceof Map<?, ?> versionObj)) {
            return VerificationResult.unverified("Not found on Modrinth");
        }
        String projectId = asString(versionObj.get("project_id"));
        String versionId = asString(versionObj.get("id"));
        Object rawFiles = versionObj.get("files");
        if (!(rawFiles instanceof List<?> filesList)) {
            return VerificationResult.unverified("Incomplete Modrinth metadata");
        }
        boolean sawRejectedHost = false;
        for (Object fileItem : filesList) {
            if (!(fileItem instanceof Map<?, ?> fileObj)) {
                continue;
            }
            Object rawHashes = fileObj.get("hashes");
            if (!(rawHashes instanceof Map<?, ?> hashesObj)) {
                continue;
            }
            String apiSha512 = asString(hashesObj.get("sha512"));
            if (!entry.sha512().equalsIgnoreCase(apiSha512)) {
                continue;
            }
            Object rawSize = fileObj.get("size");
            if (rawSize instanceof Number n && n.longValue() != entry.size()) {
                return VerificationResult.unverified("Modrinth file size mismatch");
            }
            String rawUrl = asString(fileObj.get("url"));
            URI uri;
            try {
                uri = URI.create(rawUrl);
            } catch (IllegalArgumentException e) {
                sawRejectedHost = true;
                continue;
            }
            if (!isAllowedDownloadUri(uri)) {
                sawRejectedHost = true;
                continue;
            }
            return VerificationResult.verified(projectId, versionId, uri);
        }
        if (sawRejectedHost) {
            return VerificationResult.unverified("Rejected non-Modrinth download URL");
        }
        return VerificationResult.unverified("Hash not present in Modrinth version files");
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> batchLookupSha512(List<Manifest.Entry> entries) throws IOException, InterruptedException {
        List<String> uniqueHashes = new ArrayList<>();
        Set<String> seen = new LinkedHashSet<>();
        for (Manifest.Entry entry : entries) {
            if (seen.add(entry.sha512())) {
                uniqueHashes.add(entry.sha512());
            }
        }
        Map<String, Object> merged = new LinkedHashMap<>();
        for (int offset = 0; offset < uniqueHashes.size(); offset += batchSize) {
            int end = Math.min(uniqueHashes.size(), offset + batchSize);
            List<String> chunk = uniqueHashes.subList(offset, end);
            Map<String, Object> part = postVersionFilesChunk(chunk);
            for (Map.Entry<String, Object> kv : part.entrySet()) {
                if (kv.getKey() != null) {
                    merged.put(kv.getKey().toLowerCase(Locale.ROOT), kv.getValue());
                }
            }
        }
        return merged;
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> postVersionFilesChunk(List<String> hashes) throws IOException, InterruptedException {
        StringBuilder json = new StringBuilder(hashes.size() * 136 + 64);
        json.append("{\"hashes\":[");
        for (int i = 0; i < hashes.size(); i++) {
            if (i > 0) {
                json.append(',');
            }
            json.append('"').append(hashes.get(i)).append('"');
        }
        json.append("],\"algorithm\":\"sha512\"}");

        HttpRequest request = HttpRequest.newBuilder(apiUri)
                .timeout(API_TIMEOUT)
                .header("User-Agent", userAgent)
                .header("Content-Type", "application/json")
                .header("Accept", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(json.toString(), StandardCharsets.UTF_8))
                .build();

        HttpResponse<InputStream> response = http.send(request, HttpResponse.BodyHandlers.ofInputStream());
        if (response.statusCode() != 200) {
            try (InputStream body = response.body()) {
                body.readNBytes(1024);
            }
            throw new IOException("Modrinth API returned HTTP " + response.statusCode());
        }
        byte[] raw;
        try (InputStream body = response.body()) {
            raw = body.readNBytes(MAX_API_RESPONSE_BYTES + 1);
        }
        if (raw.length > MAX_API_RESPONSE_BYTES) {
            throw new IOException("Modrinth API response exceeded size limit");
        }
        Object parsed = new JsonMini(new String(raw, StandardCharsets.UTF_8)).parse();
        if (!(parsed instanceof Map<?, ?> map)) {
            throw new IOException("Unexpected Modrinth API JSON root");
        }
        return (Map<String, Object>) map;
    }

    /**
     * Downloads a Modrinth-verified file strictly from an allowlisted CDN URI and verifies
     * exact byte size, SHA-256, and SHA-512 before returning. Deletes partial file on any error.
     */
    public void downloadVerified(
            URI downloadUri,
            Path destination,
            long expectedSize,
            String expectedSha256,
            String expectedSha512,
            ProgressListener progress
    ) throws IOException, InterruptedException {
        downloadVerified(downloadUri, destination, expectedSize, expectedSha256, expectedSha512, progress, () -> false);
    }

    /**
     * Cancellable variant of {@link #downloadVerified}: checks {@code cancelled} before starting and on every chunk,
     * and never deletes a pre-existing file if {@code CREATE_NEW} fails.
     */
    public void downloadVerified(
            URI downloadUri,
            Path destination,
            long expectedSize,
            String expectedSha256,
            String expectedSha512,
            ProgressListener progress,
            BooleanSupplier cancelled
    ) throws IOException, InterruptedException {
        if (cancelled != null && cancelled.getAsBoolean()) {
            throw new IOException("Download cancelled");
        }
        if (!isAllowedDownloadUri(downloadUri)) {
            throw new IOException("Refusing non-allowlisted download URI: " + downloadUri);
        }
        if (PathsPolicy.isLinked(destination)) {
            throw new IOException("Refusing linked download destination");
        }
        HttpRequest request = HttpRequest.newBuilder(downloadUri)
                .timeout(DOWNLOAD_TIMEOUT)
                .header("User-Agent", userAgent)
                .GET()
                .build();

        HttpResponse<InputStream> response = http.send(request, HttpResponse.BodyHandlers.ofInputStream());
        if (response.statusCode() != 200) {
            try (InputStream body = response.body()) {
                body.readNBytes(1024);
            }
            throw new IOException("Modrinth CDN returned HTTP " + response.statusCode());
        }

        MessageDigest d256 = Manifest.digest();
        MessageDigest d512 = Manifest.digest512();
        long total = 0;
        boolean createdFile = false;
        boolean ok = false;
        try (InputStream in = response.body()) {
            try (OutputStream out = Files.newOutputStream(destination, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE)) {
                createdFile = true;
                byte[] buffer = new byte[64 * 1024];
                int n;
                while ((n = in.read(buffer)) != -1) {
                    if (cancelled != null && cancelled.getAsBoolean()) {
                        throw new IOException("Download cancelled");
                    }
                    total += n;
                    if (total > expectedSize) {
                        throw new IOException("Modrinth CDN file exceeded expected size");
                    }
                    out.write(buffer, 0, n);
                    d256.update(buffer, 0, n);
                    d512.update(buffer, 0, n);
                    if (progress != null) {
                        progress.onBytes(n);
                    }
                }
                if (total != expectedSize) {
                    throw new IOException("Modrinth CDN file truncated (" + total + " / " + expectedSize + " B)");
                }
                HexFormat hex = HexFormat.of();
                String actual256 = hex.formatHex(d256.digest());
                String actual512 = hex.formatHex(d512.digest());
                if (!actual256.equals(expectedSha256) || !actual512.equals(expectedSha512)) {
                    throw new IOException("Modrinth CDN checksum mismatch");
                }
                ok = true;
            }
        } finally {
            if (createdFile && !ok) {
                try {
                    Files.deleteIfExists(destination);
                } catch (IOException ignored) {}
            }
        }
    }

    private static String asString(Object value) {
        return value instanceof String s ? s : "";
    }

    /** Minimal, bounded, pure-JDK JSON parser for Modrinth v2 API responses. */
    private static final class JsonMini {
        private final String src;
        private int pos;

        JsonMini(String src) {
            this.src = src;
        }

        Object parse() throws IOException {
            skipWhitespace();
            Object value = readValue(0);
            skipWhitespace();
            if (pos != src.length()) {
                throw new IOException("Trailing JSON content");
            }
            return value;
        }

        private Object readValue(int depth) throws IOException {
            if (depth > MAX_JSON_DEPTH) {
                throw new IOException("JSON nesting exceeds limit");
            }
            skipWhitespace();
            if (pos >= src.length()) {
                throw new IOException("Unexpected end of JSON");
            }
            char c = src.charAt(pos);
            return switch (c) {
                case '{' -> readObject(depth + 1);
                case '[' -> readArray(depth + 1);
                case '"' -> readString();
                case 't' -> readLiteral("true", Boolean.TRUE);
                case 'f' -> readLiteral("false", Boolean.FALSE);
                case 'n' -> readLiteral("null", null);
                default -> {
                    if (c == '-' || (c >= '0' && c <= '9')) {
                        yield readNumber();
                    }
                    throw new IOException("Unexpected JSON token at " + pos);
                }
            };
        }

        private Map<String, Object> readObject(int depth) throws IOException {
            pos++; // '{'
            Map<String, Object> map = new LinkedHashMap<>();
            skipWhitespace();
            if (peek('}')) {
                pos++;
                return map;
            }
            while (true) {
                skipWhitespace();
                if (!peek('"')) {
                    throw new IOException("Expected JSON string key at " + pos);
                }
                String key = readString();
                skipWhitespace();
                if (!peek(':')) {
                    throw new IOException("Expected ':' at " + pos);
                }
                pos++;
                Object val = readValue(depth);
                map.put(key, val);
                skipWhitespace();
                if (peek(',')) {
                    pos++;
                    continue;
                }
                if (peek('}')) {
                    pos++;
                    return map;
                }
                throw new IOException("Expected ',' or '}' at " + pos);
            }
        }

        private List<Object> readArray(int depth) throws IOException {
            pos++; // '['
            List<Object> list = new ArrayList<>();
            skipWhitespace();
            if (peek(']')) {
                pos++;
                return list;
            }
            while (true) {
                list.add(readValue(depth));
                skipWhitespace();
                if (peek(',')) {
                    pos++;
                    continue;
                }
                if (peek(']')) {
                    pos++;
                    return list;
                }
                throw new IOException("Expected ',' or ']' at " + pos);
            }
        }

        private String readString() throws IOException {
            pos++; // '"'
            StringBuilder out = new StringBuilder();
            while (pos < src.length()) {
                char c = src.charAt(pos++);
                if (c == '"') {
                    return out.toString();
                }
                if (c == '\\') {
                    if (pos >= src.length()) {
                        throw new IOException("Unterminated escape");
                    }
                    char esc = src.charAt(pos++);
                    switch (esc) {
                        case '"', '\\', '/' -> out.append(esc);
                        case 'b' -> out.append('\b');
                        case 'f' -> out.append('\f');
                        case 'n' -> out.append('\n');
                        case 'r' -> out.append('\r');
                        case 't' -> out.append('\t');
                        case 'u' -> {
                            if (pos + 4 > src.length()) {
                                throw new IOException("Truncated unicode escape");
                            }
                            try {
                                out.append((char) Integer.parseInt(src.substring(pos, pos + 4), 16));
                            } catch (NumberFormatException e) {
                                throw new IOException("Invalid unicode escape", e);
                            }
                            pos += 4;
                        }
                        default -> throw new IOException("Invalid JSON escape: \\" + esc);
                    }
                } else {
                    out.append(c);
                }
            }
            throw new IOException("Unterminated JSON string");
        }

        private Number readNumber() throws IOException {
            int start = pos;
            if (peek('-')) {
                pos++;
            }
            while (pos < src.length() && isAsciiDigit(src.charAt(pos))) {
                pos++;
            }
            boolean decimal = false;
            if (peek('.')) {
                decimal = true;
                pos++;
                while (pos < src.length() && isAsciiDigit(src.charAt(pos))) {
                    pos++;
                }
            }
            if (peek('e') || peek('E')) {
                decimal = true;
                pos++;
                if (peek('+') || peek('-')) {
                    pos++;
                }
                while (pos < src.length() && isAsciiDigit(src.charAt(pos))) {
                    pos++;
                }
            }
            String token = src.substring(start, pos);
            try {
                return decimal ? Double.parseDouble(token) : Long.parseLong(token);
            } catch (NumberFormatException e) {
                throw new IOException("Invalid JSON number: " + token, e);
            }
        }

        private Object readLiteral(String literal, Object value) throws IOException {
            if (!src.startsWith(literal, pos)) {
                throw new IOException("Invalid JSON literal at " + pos);
            }
            pos += literal.length();
            return value;
        }

        private void skipWhitespace() {
            while (pos < src.length() && Character.isWhitespace(src.charAt(pos))) {
                pos++;
            }
        }

        private boolean peek(char expected) {
            return pos < src.length() && src.charAt(pos) == expected;
        }

        private static boolean isAsciiDigit(char c) {
            return c >= '0' && c <= '9';
        }
    }
}
