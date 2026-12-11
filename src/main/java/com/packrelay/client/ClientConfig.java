package com.packrelay.client;

import com.packrelay.core.PathsPolicy;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.Properties;

/** Client-side verification and download settings backed by config/packrelay-client.properties. */
public record ClientConfig(
        boolean verifyModrinth,
        boolean downloadModrinthCdn,
        boolean strictVerifiedModsOnly
) {
    public static ClientConfig defaults() {
        return new ClientConfig(true, true, false);
    }

    public static ClientConfig load(Path game) throws IOException {
        Path root = PathsPolicy.gameRoot(game);
        Path configDir = root.resolve("config");
        if (PathsPolicy.isLinked(configDir)) {
            throw new IOException("Refusing linked config directory");
        }
        Files.createDirectories(configDir);
        Path file = configDir.resolve("packrelay-client.properties");
        if (PathsPolicy.isLinked(file)) {
            throw new IOException("Refusing linked client config");
        }
        if (!Files.exists(file, LinkOption.NOFOLLOW_LINKS)) {
            ClientConfig defaults = defaults();
            save(game, defaults);
            return defaults;
        }
        Properties p = new Properties();
        try (var in = Files.newBufferedReader(file, StandardCharsets.UTF_8)) {
            in.mark(1);
            if (in.read() != '\uFEFF') {
                in.reset();
            }
            p.load(in);
        }
        return new ClientConfig(
                parseBool(p.getProperty("verify.modrinth"), true),
                parseBool(p.getProperty("download.modrinth_cdn"), true),
                parseBool(p.getProperty("strict.verified_mods_only"), false)
        );
    }

    public static void save(Path game, ClientConfig cfg) throws IOException {
        Path root = PathsPolicy.gameRoot(game);
        Path configDir = root.resolve("config");
        if (PathsPolicy.isLinked(configDir)) {
            throw new IOException("Refusing linked config directory");
        }
        Files.createDirectories(configDir);
        Path file = configDir.resolve("packrelay-client.properties");
        if (PathsPolicy.isLinked(file)) {
            throw new IOException("Refusing linked client config");
        }
        String text = """
                # PackRelay client settings
                # verify.modrinth: check offered mod SHA-512 hashes against https://api.modrinth.com/v2/version_files
                verify.modrinth=%s
                # download.modrinth_cdn: fetch verified mods directly from https://cdn.modrinth.com/ with server fallback
                download.modrinth_cdn=%s
                # strict.verified_mods_only: block installation if any unverified mod JAR or KubeJS script is offered
                strict.verified_mods_only=%s
                """.formatted(cfg.verifyModrinth(), cfg.downloadModrinthCdn(), cfg.strictVerifiedModsOnly());
        PathsPolicy.writeAtomic(file, text.getBytes(StandardCharsets.UTF_8));
    }

    private static boolean parseBool(String value, boolean fallback) {
        if (value == null || value.isBlank()) {
            return fallback;
        }
        String trimmed = value.trim();
        if (trimmed.equalsIgnoreCase("true")) {
            return true;
        }
        if (trimmed.equalsIgnoreCase("false")) {
            return false;
        }
        return fallback;
    }
}
