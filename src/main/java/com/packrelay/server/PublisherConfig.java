package com.packrelay.server;

import com.packrelay.core.PackRelayConstants;
import com.packrelay.core.PathsPolicy;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.*;
import java.util.regex.Pattern;

/** Typed server configuration backed by config/packrelay-server.properties. */
public record PublisherConfig(
        String packId,
        String packName,
        String packNotes,
        List<String> publishFolders,
        List<String> removeMods,
        Set<String> excludeModIds,
        List<String> excludeFilenamePatterns,
        int maxSessions,
        int maxSessionsPerIp
) {
    /** Built-in protected mod IDs that PackRelay must never redistribute. */
    public static final Set<String> BUILTIN_EXCLUDED_IDS = Set.of("packrelay");
    public static final String DEFAULT_FOLDERS = "mods,resourcepacks,resources,shaderpacks,kubejs";
    public static final String DEFAULT_EXCLUDE_PATTERNS = "*-dev*.jar";

    public PublisherConfig {
        publishFolders = List.copyOf(publishFolders);
        removeMods = List.copyOf(removeMods);
        Set<String> mergedIds = new LinkedHashSet<>(BUILTIN_EXCLUDED_IDS);
        for (String id : excludeModIds) {
            if (id != null && !id.isBlank()) {
                mergedIds.add(id.trim().toLowerCase(Locale.ROOT));
            }
        }
        excludeModIds = Collections.unmodifiableSet(mergedIds);
        excludeFilenamePatterns = List.copyOf(excludeFilenamePatterns);
        maxSessions = clamp(maxSessions, 1, PackRelayConstants.HARD_MAX_SESSIONS);
        maxSessionsPerIp = clamp(maxSessionsPerIp, 1, PackRelayConstants.HARD_MAX_SESSIONS_PER_IP);
    }

    public boolean isFilenameExcluded(String fileName) {
        String lower = fileName.toLowerCase(Locale.ROOT);
        for (String glob : excludeFilenamePatterns) {
            if (globMatches(glob.toLowerCase(Locale.ROOT), lower)) {
                return true;
            }
        }
        return false;
    }

    static boolean globMatches(String glob, String text) {
        StringBuilder regex = new StringBuilder(glob.length() * 2 + 2);
        regex.append('^');
        for (int i = 0; i < glob.length(); i++) {
            char c = glob.charAt(i);
            switch (c) {
                case '*' -> regex.append(".*");
                case '?' -> regex.append('.');
                default -> regex.append(Pattern.quote(String.valueOf(c)));
            }
        }
        regex.append('$');
        return Pattern.matches(regex.toString(), text);
    }

    public static Properties loadProperties(Path game) throws IOException {
        Path root = PathsPolicy.gameRoot(game);
        Path config = root.resolve("config");
        if (PathsPolicy.isLinked(config)) {
            throw new IOException("Refusing linked config directory");
        }
        Files.createDirectories(config);
        Path file = config.resolve("packrelay-server.properties");
        if (PathsPolicy.isLinked(file)) {
            throw new IOException("Refusing linked settings");
        }
        Properties p = new Properties();
        if (!Files.exists(file, LinkOption.NOFOLLOW_LINKS)) {
            Files.writeString(file, """
                    # PackRelay server settings
                    # After edits, run /packrelay publish in the server console.

                    # 1. Pack identity
                    # Keep pack.id when changing the display name or notes.
                    pack.id=%s
                    pack.name=My Server
                    pack.notes=Files provided by this server. Review the list before continuing.

                    # 2. Folders to distribute (under packrelay/files/)
                    publish.folders=%s

                    # 3. Mods to remove from player profiles
                    # List exact JAR filenames separated by commas. Players approve each update.
                    # For a multiline list, end each continuing line with ,\\ (no trailing spaces).
                    remove.mods=

                    # 4. Exclusions (comma-separated)
                    # Built-in exclusions always protect packrelay and server-only mods.
                    exclude.mod_ids=
                    exclude.filename_patterns=%s

                    # 5. Concurrent download limits (hard ceilings: max_sessions<=64, max_sessions_per_ip<=16)
                    limits.max_sessions=%d
                    limits.max_sessions_per_ip=%d
                    """.formatted(
                    UUID.randomUUID(),
                    DEFAULT_FOLDERS,
                    DEFAULT_EXCLUDE_PATTERNS,
                    PackRelayConstants.DEFAULT_MAX_SESSIONS,
                    PackRelayConstants.DEFAULT_MAX_SESSIONS_PER_IP
            ), StandardOpenOption.CREATE_NEW);
        }
        try (var in = Files.newBufferedReader(file)) {
            in.mark(1);
            if (in.read() != '\uFEFF') {
                in.reset();
            }
            p.load(in);
        }
        return p;
    }

    public static PublisherConfig load(Path game) throws IOException {
        return fromProperties(loadProperties(game));
    }

    public static PublisherConfig fromProperties(Properties p) {
        return new PublisherConfig(
                p.getProperty("pack.id"),
                p.getProperty("pack.name", "My Server"),
                p.getProperty("pack.notes", ""),
                splitCsv(p.getProperty("publish.folders", DEFAULT_FOLDERS)),
                splitCsv(p.getProperty("remove.mods", "")),
                new LinkedHashSet<>(splitCsv(p.getProperty("exclude.mod_ids", ""))),
                splitCsv(p.getProperty("exclude.filename_patterns", DEFAULT_EXCLUDE_PATTERNS)),
                parseInt(p.getProperty("limits.max_sessions"), PackRelayConstants.DEFAULT_MAX_SESSIONS),
                parseInt(p.getProperty("limits.max_sessions_per_ip"), PackRelayConstants.DEFAULT_MAX_SESSIONS_PER_IP)
        );
    }

    private static List<String> splitCsv(String raw) {
        if (raw == null || raw.isBlank()) {
            return List.of();
        }
        List<String> out = new ArrayList<>();
        for (String token : raw.split(",")) {
            String trimmed = token.trim();
            if (!trimmed.isEmpty()) {
                out.add(trimmed);
            }
        }
        return out;
    }

    private static int parseInt(String raw, int fallback) {
        if (raw == null || raw.isBlank()) {
            return fallback;
        }
        try {
            return Integer.parseInt(raw.trim());
        } catch (NumberFormatException e) {
            return fallback;
        }
    }

    private static int clamp(int value, int min, int max) {
        return Math.max(min, Math.min(max, value));
    }
}
