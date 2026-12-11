package com.packrelay.server;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.google.gson.stream.JsonReader;
import com.packrelay.core.Manifest;
import com.packrelay.core.PackRelayConstants;
import com.packrelay.core.PathsPolicy;
import com.packrelay.security.ServerIdentity;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import java.io.IOException;
import java.io.InputStream;
import java.io.StringReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.nio.file.attribute.BasicFileAttributes;
import java.security.GeneralSecurityException;
import java.util.*;
import java.util.zip.ZipEntry;
import java.util.zip.ZipException;
import java.util.zip.ZipFile;

/** Reads only the dedicated packrelay/files/ staging tree, never the runtime server mods/ folder. */
public final class PackPublisher {
    private static final Logger LOG = LoggerFactory.getLogger(PackRelayConstants.DISPLAY_NAME);

    public record PublishedPack(
            Manifest manifest,
            String revision,
            Path objects,
            int excluded,
            byte[] encoded,
            byte[] publicKeyX509,
            byte[] signature
    ) {
        public PublishedPack {
            encoded = encoded != null ? encoded.clone() : manifest.encode();
            publicKeyX509 = publicKeyX509 != null ? publicKeyX509.clone() : new byte[0];
            signature = signature != null ? signature.clone() : new byte[0];
        }

        @Override
        public byte[] encoded() {
            return encoded.clone();
        }

        @Override
        public byte[] publicKeyX509() {
            return publicKeyX509.clone();
        }

        @Override
        public byte[] signature() {
            return signature.clone();
        }

        @Override
        public boolean equals(Object o) {
            return this == o || (o instanceof PublishedPack p
                    && excluded == p.excluded
                    && Objects.equals(manifest, p.manifest)
                    && Objects.equals(revision, p.revision)
                    && Objects.equals(objects, p.objects)
                    && Arrays.equals(encoded, p.encoded)
                    && Arrays.equals(publicKeyX509, p.publicKeyX509)
                    && Arrays.equals(signature, p.signature));
        }

        @Override
        public int hashCode() {
            int result = Objects.hash(manifest, revision, objects, excluded);
            result = 31 * result + Arrays.hashCode(encoded);
            result = 31 * result + Arrays.hashCode(publicKeyX509);
            result = 31 * result + Arrays.hashCode(signature);
            return result;
        }
    }

    private PackPublisher() {}

    public static PublishedPack publish(Path game, PublisherConfig config, ServerIdentity.KeyMaterial identity)
            throws IOException, GeneralSecurityException {
        game = PathsPolicy.gameRoot(game);
        Path sourceRoot = PathsPolicy.directory(game, "files");
        List<Manifest.Entry> entries = new ArrayList<>();
        int[] excluded = {0};
        Set<String> removalsLower = new HashSet<>();

        for (String name : config.removeMods()) {
            String path = "mods/" + name;
            try {
                PathsPolicy.validate(path);
            } catch (IllegalArgumentException e) {
                throw new IOException("Invalid explicit removal: " + name, e);
            }
            requireRemovableMod(path);
            if (removalsLower.add(path.toLowerCase(Locale.ROOT))) {
                entries.add(new Manifest.Entry(Manifest.Action.REMOVE_MOD, path, name, "", 0, "", ""));
            }
        }

        Set<String> folders = new LinkedHashSet<>();
        for (String folder : config.publishFolders()) {
            if (!PathsPolicy.ROOTS.contains(folder)) {
                throw new IOException("Unsupported publish folder: " + folder);
            }
            folders.add(folder);
        }

        Map<String, Path> sources = new HashMap<>();
        Map<String, String> modPaths = new HashMap<>();
        for (String folder : folders) {
            Path start = PathsPolicy.directory(game, "files", folder);
            if (PathsPolicy.isLinked(start) || !Files.isDirectory(start, LinkOption.NOFOLLOW_LINKS)) {
                throw new IOException("Linked or invalid source folder: " + folder);
            }
            int maxDepth = folder.equals("mods") ? 1 : PackRelayConstants.MAX_WALK_DEPTH;
            Files.walkFileTree(start, EnumSet.noneOf(FileVisitOption.class), maxDepth, new SimpleFileVisitor<>() {
                @Override
                public FileVisitResult preVisitDirectory(Path dir, BasicFileAttributes attrs) throws IOException {
                    if (dir.equals(start)) {
                        return FileVisitResult.CONTINUE;
                    }
                    if (dir.getFileName().toString().startsWith(".")) {
                        return FileVisitResult.SKIP_SUBTREE;
                    }
                    if (attrs.isSymbolicLink() || attrs.isOther()) {
                        throw new IOException("Linked files cannot be published: " + folder);
                    }
                    return FileVisitResult.CONTINUE;
                }

                @Override
                public FileVisitResult visitFile(Path file, BasicFileAttributes attrs) throws IOException {
                    if (file.equals(start)) {
                        return FileVisitResult.CONTINUE;
                    }
                    if (file.getFileName().toString().startsWith(".")) {
                        return FileVisitResult.CONTINUE;
                    }
                    if (attrs.isSymbolicLink() || attrs.isOther()) {
                        throw new IOException("Linked files cannot be published: " + folder);
                    }
                    if (!attrs.isRegularFile()) {
                        return FileVisitResult.CONTINUE;
                    }
                    String path = sourceRoot.relativize(file).toString().replace('\\', '/');
                    if (folder.equals("mods") && !path.toLowerCase(Locale.ROOT).endsWith(".jar")) {
                        return FileVisitResult.CONTINUE;
                    }
                    if (removalsLower.contains(path.toLowerCase(Locale.ROOT))) {
                        LOG.info("Skipping {}: listed in remove.mods", path);
                        return FileVisitResult.CONTINUE;
                    }
                    Manifest.Entry entry = inspect(file, path, config, modPaths);
                    if (entry == null) {
                        excluded[0]++;
                        return FileVisitResult.CONTINUE;
                    }
                    if (folder.equals("mods") && path.contains(",")) {
                        throw new IOException("Cannot publish " + path
                                + ": rename the JAR without commas so remove.mods can name it.");
                    }
                    entries.add(entry);
                    sources.put(path, file);
                    if (entries.size() > Manifest.MAX_ENTRIES) {
                        throw new IOException("Too many published files");
                    }
                    return FileVisitResult.CONTINUE;
                }
            });
        }

        Manifest manifest;
        try {
            String notes = normalizeNotes(config.packNotes());
            manifest = new Manifest(config.packId(), config.packName(), notes, entries);
        } catch (RuntimeException e) {
            throw new IOException("Invalid published delivery: " + e.getMessage(), e);
        }

        byte[] encoded = manifest.encode();
        Path objects = PathsPolicy.directory(game, "objects");
        long stored = 0;
        try (DirectoryStream<Path> all = Files.newDirectoryStream(objects)) {
            for (Path p : all) {
                String fname = p.getFileName().toString();
                if (fname.endsWith(".part") && Files.isRegularFile(p, LinkOption.NOFOLLOW_LINKS)) {
                    Files.deleteIfExists(p);
                    continue;
                }
                if (Files.isRegularFile(p, LinkOption.NOFOLLOW_LINKS)) {
                    stored += Files.size(p);
                }
            }
        } catch (DirectoryIteratorException e) {
            throw e.getCause();
        }

        Map<String, String> snapshotModPaths = new HashMap<>();
        for (Manifest.Entry entry : manifest.entries()) {
            if (entry.action() != Manifest.Action.DELIVER) {
                continue;
            }
            Path target = PathsPolicy.internal(game, "objects", entry.sha256());
            if (Files.exists(target, LinkOption.NOFOLLOW_LINKS)) {
                if (!Files.isRegularFile(target, LinkOption.NOFOLLOW_LINKS)) {
                    throw new IOException("Corrupt or ineligible published object: " + entry.path());
                }
                Map<String, String> checkModPaths = new HashMap<>(snapshotModPaths);
                try {
                    verifySnapshot(target, entry, config, checkModPaths, "Corrupt or ineligible published object");
                    snapshotModPaths.putAll(checkModPaths);
                    continue;
                } catch (IOException corrupt) {
                    LOG.warn("Repairing corrupt cached object for {}: {}", entry.path(), corrupt.getMessage());
                    long existingSize = Files.size(target);
                    if (Math.max(0, stored - existingSize) + entry.size() > PackRelayConstants.MAX_OBJECT_CACHE) {
                        throw new IOException("Published object cache reached 4 GiB; clean unused revisions while the server is stopped");
                    }
                    Path temp = PathsPolicy.internal(game, "objects", UUID.randomUUID() + ".part");
                    try {
                        Files.copy(sources.get(entry.path()), temp, LinkOption.NOFOLLOW_LINKS);
                        verifySnapshot(temp, entry, config, snapshotModPaths, "Source changed during publication");
                        PathsPolicy.moveReplace(temp, target);
                        stored = Math.max(0, stored - existingSize) + entry.size();
                    } finally {
                        Files.deleteIfExists(temp);
                    }
                    continue;
                }
            }
            if (stored + entry.size() > PackRelayConstants.MAX_OBJECT_CACHE) {
                throw new IOException("Published object cache reached 4 GiB; clean unused revisions while the server is stopped");
            }
            Path temp = PathsPolicy.internal(game, "objects", UUID.randomUUID() + ".part");
            try {
                Files.copy(sources.get(entry.path()), temp, LinkOption.NOFOLLOW_LINKS);
                verifySnapshot(temp, entry, config, snapshotModPaths, "Source changed during publication");
                PathsPolicy.moveNew(temp, target);
                stored += entry.size();
            } finally {
                Files.deleteIfExists(temp);
            }
        }

        PathsPolicy.writeAtomic(PathsPolicy.internal(game, "published.bin"), encoded);
        byte[] sig = ServerIdentity.signOffer(identity.privateKey(), encoded);
        return new PublishedPack(manifest, Manifest.hash(encoded), objects, excluded[0], encoded, identity.publicKeyX509(), sig);
    }

    public static PublishedPack restore(Path game, PublisherConfig config, ServerIdentity.KeyMaterial identity)
            throws IOException, GeneralSecurityException {
        Path snapshot = PathsPolicy.internal(game, "published.bin");
        if (!Files.isRegularFile(snapshot, LinkOption.NOFOLLOW_LINKS)) {
            throw new IOException("No previous published manifest");
        }
        byte[] encoded;
        try (InputStream in = Files.newInputStream(snapshot)) {
            encoded = in.readNBytes(Manifest.MAX_MANIFEST + 1);
        }
        Manifest manifest = Manifest.decode(encoded);
        if (!Arrays.equals(encoded, manifest.encode())) {
            throw new IOException("Previous published manifest is not canonical");
        }
        Path objects = PathsPolicy.internal(game, "objects");
        if (!Files.isDirectory(objects, LinkOption.NOFOLLOW_LINKS)) {
            throw new IOException("No published object directory");
        }
        Map<String, String> modPaths = new HashMap<>();
        for (Manifest.Entry entry : manifest.entries()) {
            if (entry.action() == Manifest.Action.REMOVE_MOD) {
                requireRemovableMod(entry.path());
            } else {
                Path object = PathsPolicy.internal(game, "objects", entry.sha256());
                verifySnapshot(object, entry, config, modPaths, "Corrupt or ineligible published object");
            }
        }
        byte[] sig = ServerIdentity.signOffer(identity.privateKey(), encoded);
        return new PublishedPack(manifest, Manifest.hash(encoded), objects, -1, encoded, identity.publicKeyX509(), sig);
    }

    /** Verifies eligibility on the exact bytes that will be served, even for cached objects. */
    public static void verifySnapshot(
            Path file,
            Manifest.Entry expected,
            PublisherConfig config,
            Map<String, String> modPaths,
            String failure
    ) throws IOException {
        if (!Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS)
                || PathsPolicy.isLinked(file)
                || !expected.equals(inspect(file, expected.path(), config, modPaths))) {
            throw new IOException(failure + ": " + expected.path());
        }
    }

    static Manifest.Entry inspect(Path file, String path, PublisherConfig config, Map<String, String> modPaths) throws IOException {
        // Check file size BEFORE opening ZIP archives or hashing to avoid wasted I/O and OOM/CPU stalls.
        long fileSize = Files.size(file);
        if (fileSize > Manifest.MAX_FILE) {
            throw new IOException("File exceeds 256 MiB limit: " + path);
        }

        String fileName = path.substring(path.lastIndexOf('/') + 1);
        if (config.isFilenameExcluded(fileName)) {
            LOG.info("Excluding {}: matches exclude.filename_patterns", path);
            return null;
        }
        String name = fileName;
        String version = "";

        if (path.startsWith("mods/") || fileName.toLowerCase(Locale.ROOT).endsWith(".jar")) {
            try (ZipFile jar = new ZipFile(file.toFile())) {
                if (jar.size() > PackRelayConstants.MAX_ZIP_ENTRIES) {
                    throw new IOException("JAR exceeds maximum ZIP entry count (" + PackRelayConstants.MAX_ZIP_ENTRIES + "): " + path);
                }
                ZipEntry info = jar.getEntry("fabric.mod.json");
                if (info == null) {
                    if (path.startsWith("mods/")) {
                        LOG.info("Excluding {}: missing fabric.mod.json", path);
                        return null;
                    }
                } else {
                    byte[] bytes;
                    try (InputStream in = jar.getInputStream(info)) {
                        bytes = in.readNBytes(PackRelayConstants.MAX_MOD_JSON_BYTES + 1);
                    }
                    if (bytes.length > PackRelayConstants.MAX_MOD_JSON_BYTES) {
                        throw new IOException("Mod metadata too large: " + fileName);
                    }
                    String jsonText = stripTrailingCommas(new String(bytes, StandardCharsets.UTF_8));
                    checkJsonNestingDepth(jsonText, PackRelayConstants.MAX_JSON_NESTING, path);
                    JsonReader reader = new JsonReader(new StringReader(jsonText));
                    reader.setLenient(true);
                    JsonElement parsed;
                    try {
                        parsed = JsonParser.parseReader(reader);
                    } catch (StackOverflowError err) {
                        throw new IOException("Invalid Fabric metadata (excessive nesting): " + path);
                    }
                    if (!parsed.isJsonObject()) {
                        throw new IOException("Invalid Fabric metadata: " + path);
                    }
                    JsonObject m = parsed.getAsJsonObject();
                    String rawId = jsonString(m, "id");
                    if (rawId == null || rawId.isBlank()) {
                        throw new IOException("Invalid Fabric metadata: " + path);
                    }
                    String normalizedId = rawId.trim().toLowerCase(Locale.ROOT);
                    String rawVersion = jsonString(m, "version");
                    if (rawVersion == null) {
                        rawVersion = "";
                    }
                    String env = jsonString(m, "environment");
                    if (config.excludeModIds().contains(normalizedId)) {
                        LOG.info("Excluding {}: excluded mod id '{}'", path, normalizedId);
                        return null;
                    }
                    if (rawVersion.toLowerCase(Locale.ROOT).contains("-dev")) {
                        LOG.info("Excluding {}: dev version '{}'", path, rawVersion);
                        return null;
                    }
                    if (env != null && env.trim().equalsIgnoreCase("server")) {
                        LOG.info("Excluding {}: server-only environment", path);
                        return null;
                    }
                    if (path.startsWith("mods/")) {
                        String previous = modPaths.putIfAbsent(normalizedId, path);
                        if (previous != null) {
                            throw new IOException("Duplicate Fabric mod ID '" + normalizedId + "' in "
                                    + previous + " and " + path + ". Keep one JAR in packrelay/files/mods.");
                        }
                    }
                    version = sanitizeLabel(rawVersion, "", 100);
                    String rawName = jsonString(m, "name");
                    name = sanitizeLabel(rawName, fileName, 120);
                }
            } catch (ZipException e) {
                throw new IOException("Invalid JAR: " + path + ". Finish uploading or replace the file, then publish again.", e);
            } catch (RuntimeException e) {
                throw new IOException("Invalid Fabric metadata: " + path, e);
            }
        }

        Manifest.Digests digests = Manifest.hashBoth(file);
        try {
            return new Manifest.Entry(
                    Manifest.Action.DELIVER,
                    path,
                    sanitizeLabel(name, fileName, 120),
                    version,
                    fileSize,
                    digests.sha256(),
                    digests.sha512()
            );
        } catch (IllegalArgumentException e) {
            throw new IOException("Unsafe published file: " + path, e);
        }
    }

    /** Linear O(n) nesting depth check before invoking Gson to prevent StackOverflowError DoS. */
    static void checkJsonNestingDepth(String json, int maxDepth, String path) throws IOException {
        int depth = 0;
        int len = json.length();
        for (int i = 0; i < len; i++) {
            char c = json.charAt(i);
            if (c == '"' || c == '\'') {
                char quote = c;
                while (++i < len) {
                    char ch = json.charAt(i);
                    if (ch == '\\' && i + 1 < len) {
                        i++;
                    } else if (ch == quote) {
                        break;
                    }
                }
            } else if (c == '/' && i + 1 < len && json.charAt(i + 1) == '/') {
                while (i < len && json.charAt(i) != '\n') {
                    i++;
                }
            } else if (c == '/' && i + 1 < len && json.charAt(i + 1) == '*') {
                i += 2;
                while (i + 1 < len && !(json.charAt(i) == '*' && json.charAt(i + 1) == '/')) {
                    i++;
                }
                i++;
            } else if (c == '{' || c == '[') {
                if (++depth > maxDepth) {
                    throw new IOException("Invalid Fabric metadata (excessive nesting): " + path);
                }
            } else if (c == '}' || c == ']') {
                depth = Math.max(0, depth - 1);
            }
        }
    }

    private static String normalizeNotes(String raw) {
        if (raw == null) {
            return "";
        }
        StringBuilder out = new StringBuilder(raw.length());
        boolean lastSpace = false;
        for (int i = 0; i < raw.length(); i++) {
            char c = raw.charAt(i);
            if (c == '\r' || c == '\n' || c == '\t') {
                if (!lastSpace && out.length() > 0) {
                    out.append(' ');
                    lastSpace = true;
                }
            } else {
                out.append(c);
                lastSpace = (c == ' ');
            }
        }
        return out.toString().trim();
    }

    private static String stripTrailingCommas(String raw) {
        int start = (!raw.isEmpty() && raw.charAt(0) == '\uFEFF') ? 1 : 0;
        StringBuilder out = new StringBuilder(raw.length());
        int len = raw.length();
        for (int i = start; i < len; i++) {
            char c = raw.charAt(i);
            if (c == '"' || c == '\'') {
                out.append(c);
                char quote = c;
                while (++i < len) {
                    char ch = raw.charAt(i);
                    out.append(ch);
                    if (ch == '\\' && i + 1 < len) {
                        out.append(raw.charAt(++i));
                    } else if (ch == quote) {
                        break;
                    }
                }
            } else if (c == '/' && i + 1 < len && raw.charAt(i + 1) == '/') {
                while (i < len && raw.charAt(i) != '\n') {
                    out.append(raw.charAt(i++));
                }
                if (i < len) {
                    out.append('\n');
                }
            } else if (c == '/' && i + 1 < len && raw.charAt(i + 1) == '*') {
                out.append("/*");
                i += 2;
                while (i < len) {
                    char ch = raw.charAt(i);
                    out.append(ch);
                    if (ch == '*' && i + 1 < len && raw.charAt(i + 1) == '/') {
                        out.append('/');
                        i++;
                        break;
                    }
                    i++;
                }
            } else if (c == ',') {
                int j = i + 1;
                while (j < len) {
                    char next = raw.charAt(j);
                    if (Character.isWhitespace(next)) {
                        j++;
                        continue;
                    }
                    if (next == '/' && j + 1 < len && raw.charAt(j + 1) == '/') {
                        j += 2;
                        while (j < len && raw.charAt(j) != '\n') {
                            j++;
                        }
                        continue;
                    }
                    if (next == '/' && j + 1 < len && raw.charAt(j + 1) == '*') {
                        j += 2;
                        while (j + 1 < len && !(raw.charAt(j) == '*' && raw.charAt(j + 1) == '/')) {
                            j++;
                        }
                        j = Math.min(len, j + 2);
                        continue;
                    }
                    break;
                }
                if (j >= len || (raw.charAt(j) != '}' && raw.charAt(j) != ']')) {
                    out.append(c);
                }
            } else {
                out.append(c);
            }
        }
        return out.toString();
    }

    private static String jsonString(JsonObject obj, String key) {
        JsonElement el = obj.get(key);
        return (el != null && el.isJsonPrimitive()) ? el.getAsString() : null;
    }

    private static String sanitizeLabel(String raw, String fallback, int max) {
        String s = raw == null ? "" : raw.replaceAll("\u00a7.?", "");
        StringBuilder out = new StringBuilder(s.length());
        boolean lastSpace = false;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (Character.isISOControl(c) || c == '\u00a7') {
                if (!lastSpace && out.length() > 0) {
                    out.append(' ');
                    lastSpace = true;
                }
            } else {
                out.append(c);
                lastSpace = (c == ' ');
            }
        }
        String cleaned = out.toString().trim();
        if (cleaned.length() > max) {
            cleaned = cleaned.substring(0, max).trim();
        }
        if (cleaned.isBlank() && fallback != null) {
            return sanitizeLabel(fallback, null, max);
        }
        return cleaned;
    }

    private static void requireRemovableMod(String path) throws IOException {
        String lower = path.toLowerCase(Locale.ROOT);
        if (lower.contains("packrelay")) {
            throw new IOException("PackRelay cannot remove itself via remove.mods");
        }
    }
}
