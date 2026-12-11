package com.packrelay.server;

import com.packrelay.core.Manifest;
import com.packrelay.core.PathsPolicy;
import com.packrelay.security.ServerIdentity;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import java.util.stream.Collectors;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;
import static org.junit.jupiter.api.Assertions.*;

class PackPublisherTest {
    @TempDir Path game;

    private ServerIdentity.KeyMaterial identity() throws Exception {
        return ServerIdentity.loadOrCreateServerKey(game);
    }

    private PublisherConfig config() throws Exception {
        return PublisherConfig.load(game);
    }

    private void jar(String file, String id, String version, String environment) throws Exception {
        Path target = PathsPolicy.target(PathsPolicy.directory(game, "files"), "mods/" + file, true);
        try (ZipOutputStream out = new ZipOutputStream(Files.newOutputStream(target))) {
            out.putNextEntry(new ZipEntry("fabric.mod.json"));
            out.write(("{\"schemaVersion\":1,\"id\":\"" + id + "\",\"name\":\"" + id
                    + "\",\"version\":\"" + version + "\",\"environment\":\"" + environment + "\"}")
                    .getBytes(StandardCharsets.UTF_8));
            out.closeEntry();
        }
    }

    private void rawJar(String file, String fabricModJson) throws Exception {
        Path target = PathsPolicy.target(PathsPolicy.directory(game, "files"), "mods/" + file, true);
        try (ZipOutputStream out = new ZipOutputStream(Files.newOutputStream(target))) {
            out.putNextEntry(new ZipEntry("fabric.mod.json"));
            out.write(fabricModJson.getBytes(StandardCharsets.UTF_8));
            out.closeEntry();
        }
    }

    @Test
    void writesReadableDefaultsAndSupportsUtf8BomConfig() throws Exception {
        Properties original = PublisherConfig.loadProperties(game);
        String text = Files.readString(game.resolve("config/packrelay-server.properties"));
        assertTrue(text.contains("# 1. Pack identity"));
        assertTrue(text.contains("exclude.mod_ids="));
        assertTrue(text.contains("limits.max_sessions="));
        assertEquals(PublisherConfig.DEFAULT_FOLDERS, original.getProperty("publish.folders"));
        assertEquals(original, PublisherConfig.loadProperties(game));

        Path file = game.resolve("config/packrelay-server.properties");
        String bomConfig = "\uFEFFpack.id=windows-editor\nremove.mods=old.jar\nlimits.max_sessions=999\n";
        Files.writeString(file, bomConfig);
        PublisherConfig loaded = PublisherConfig.load(game);
        assertEquals("windows-editor", loaded.packId());
        assertEquals(List.of("old.jar"), loaded.removeMods());
        assertEquals(64, loaded.maxSessions()); // clamped to hard ceiling
        assertEquals(bomConfig, Files.readString(file));
    }

    @Test
    void publishesDualHashesAndValidEd25519SignatureAndRestoresCleanly() throws Exception {
        jar("good.jar", "good", "1.2.3", "*");
        var id = identity();
        var cfg = config();
        var published = PackPublisher.publish(game, cfg, id);

        assertEquals(1, published.manifest().entries().size());
        Manifest.Entry entry = published.manifest().entries().get(0);
        assertEquals(64, entry.sha256().length());
        assertEquals(128, entry.sha512().length());
        assertTrue(ServerIdentity.verifyOffer(published.publicKeyX509(), published.encoded(), published.signature()));

        // Defensive clone check
        byte[] encoded = published.encoded();
        encoded[0] ^= (byte) 0xFF;
        assertArrayEquals(published.manifest().encode(), published.encoded());

        // Damaged upload fails and preserves previous published.bin
        Path manifestFile = game.resolve("packrelay/published.bin");
        byte[] previous = Files.readAllBytes(manifestFile);
        Files.writeString(game.resolve("packrelay/files/mods/incomplete.jar"), "partial upload");
        IOException error = assertThrows(IOException.class, () -> PackPublisher.publish(game, cfg, id));
        assertTrue(error.getMessage().contains("mods/incomplete.jar"));
        assertArrayEquals(previous, Files.readAllBytes(manifestFile));

        var restored = PackPublisher.restore(game, cfg, id);
        assertEquals(published.manifest(), restored.manifest());
        assertEquals(published.revision(), restored.revision());
        assertTrue(ServerIdentity.verifyOffer(restored.publicKeyX509(), restored.encoded(), restored.signature()));
    }

    @Test
    void excludesBuiltinConfigurableIdsFilenamePatternsServerOnlyAndDevJars() throws Exception {
        jar("self.jar", "packrelay", "1.0.0", "*");
        jar("custom_excl.jar", "private_admin", "1.0", "*");
        jar("extra_excl.jar", "custom_helper", "2.0", "*");
        jar("server.jar", "server_only", "1", "server");
        jar("dev_ver.jar", "example", "1.0-dev", "*");
        jar("test-dev.jar", "example_test", "1.0", "*");
        jar("ok.jar", "normal", "1.0", "*");

        Properties props = PublisherConfig.loadProperties(game);
        props.setProperty("exclude.mod_ids", "private_admin,custom_helper");
        PublisherConfig cfg = PublisherConfig.fromProperties(props);

        var result = PackPublisher.publish(game, cfg, identity());
        assertEquals(6, result.excluded());
        assertEquals(List.of("mods/ok.jar"), result.manifest().entries().stream().map(Manifest.Entry::path).toList());
    }

    @Test
    void enforcesMaxDepth16ForNonModFoldersAndDepth1ForModsAndSkipsHiddenDirs() throws Exception {
        Path filesRoot = PathsPolicy.directory(game, "files");
        Path nestedMod = filesRoot.resolve("mods/nested");
        Files.createDirectories(nestedMod);
        try (ZipOutputStream out = new ZipOutputStream(Files.newOutputStream(nestedMod.resolve("deep.jar")))) {
            out.putNextEntry(new ZipEntry("fabric.mod.json"));
            out.write("{\"schemaVersion\":1,\"id\":\"deep\",\"name\":\"Deep\",\"version\":\"1.0\"}".getBytes(StandardCharsets.UTF_8));
            out.closeEntry();
        }
        // Hidden directory skipped
        Path gitCfg = filesRoot.resolve("kubejs/.git/config");
        Files.createDirectories(gitCfg.getParent());
        Files.writeString(gitCfg, "[core]\n");

        // Depth 16 inside resources/ (15 nested dirs + file = depth 16 from start) -> included
        Path depth16 = filesRoot.resolve("resources");
        for (int i = 1; i <= 15; i++) {
            depth16 = depth16.resolve("d" + i);
        }
        Files.createDirectories(depth16);
        Files.writeString(depth16.resolve("ok16.txt"), "at-depth-16");

        // Depth 17 inside resources/ (16 nested dirs + file = depth 17 from start) -> skipped by maxDepth=16
        Path depth17 = depth16.resolve("d16");
        Files.createDirectories(depth17);
        Files.writeString(depth17.resolve("too_deep.txt"), "at-depth-17");

        var result = PackPublisher.publish(game, config(), identity());
        List<String> paths = result.manifest().entries().stream().map(Manifest.Entry::path).toList();
        assertTrue(paths.stream().anyMatch(p -> p.endsWith("/ok16.txt")), "Expected depth-16 file to be published: " + paths);
        assertFalse(paths.stream().anyMatch(p -> p.endsWith("/too_deep.txt")), "Depth-17 file must be excluded: " + paths);
        assertFalse(paths.stream().anyMatch(p -> p.contains("deep.jar")));
        assertFalse(paths.stream().anyMatch(p -> p.contains(".git")));
    }

    @Test
    void rejectsOversizedFileBeforeOpeningZipOrHashing() throws Exception {
        Path oversized = PathsPolicy.target(PathsPolicy.directory(game, "files"), "mods/huge.jar", true);
        // Create a sparse file > 256 MiB (takes ~0 disk blocks on NTFS/ext4) containing invalid ZIP bytes.
        // Because size is checked BEFORE ZipFile open, error MUST report 256 MiB limit, NOT Invalid JAR.
        try (FileChannel ch = FileChannel.open(oversized,
                StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE, StandardOpenOption.SPARSE)) {
            ch.position(Manifest.MAX_FILE + 1024L);
            ch.write(ByteBuffer.wrap(new byte[]{1}));
        }
        IOException error = assertThrows(IOException.class,
                () -> PackPublisher.publish(game, config(), identity()));
        assertTrue(error.getMessage().contains("256 MiB"), () -> "Expected size-before-zip error, got: " + error.getMessage());
    }

    @Test
    void rejectsZipExceedingMaxEntryCountCap() throws Exception {
        Path bomb = PathsPolicy.target(PathsPolicy.directory(game, "files"), "mods/many_entries.jar", true);
        try (ZipOutputStream out = new ZipOutputStream(Files.newOutputStream(bomb))) {
            out.setLevel(0);
            for (int i = 0; i < 65_537; i++) {
                out.putNextEntry(new ZipEntry("e" + i));
                out.closeEntry();
            }
        }
        IOException error = assertThrows(IOException.class,
                () -> PackPublisher.publish(game, config(), identity()));
        assertTrue(error.getMessage().contains("maximum ZIP entry count"),
                () -> "Expected ZIP entry-count cap error, got: " + error.getMessage());
    }

    @Test
    void rejectsDeeplyNestedFabricModJsonWithoutStackOverflow() throws Exception {
        String deep = "{\"schemaVersion\":1,\"id\":\"deep\",\"name\":\"Deep\",\"version\":\"1.0\",\"custom\":"
                + "[".repeat(120) + "1" + "]".repeat(120) + "}";
        rawJar("deep_json.jar", deep);
        IOException error = assertThrows(IOException.class,
                () -> PackPublisher.publish(game, config(), identity()));
        assertTrue(error.getMessage().contains("excessive nesting"),
                () -> "Expected nesting guard error, got: " + error.getMessage());
    }

    @Test
    void fabricModJsonResilientToTrailingCommasNullBlankNameFormattingCodesAndDuplicateIds() throws Exception {
        rawJar("lenient.jar", "\uFEFF{\"schemaVersion\":1,\"id\":\"LenientMod\",\"name\":null,\"version\":\"1.0\u00a7a\\n" + "9".repeat(120) + "\", /* trailing */ }");
        rawJar("blankname.jar", "{\"schemaVersion\":1,\"id\":\"blank_mod\",\"name\":\"   \",\"version\":\"1.0\",\"authors\":[\"a\",],}");
        rawJar("formatted.jar", "{\"schemaVersion\":1,\"id\":\"fmt_mod\",\"name\":\"\u00a76Gold,}\u00a7lMod\\t" + "A".repeat(140) + "\",\"version\":\"2.0\"}");
        rawJar("server_upper.jar", "{\"schemaVersion\":1,\"id\":\"srv_upper\",\"name\":\"Srv\",\"version\":\"1.0\",\"environment\":\"SERVER\"}");

        var result = PackPublisher.publish(game, config(), identity());
        assertEquals(1, result.excluded());
        Map<String, Manifest.Entry> byPath = result.manifest().entries().stream()
                .collect(Collectors.toMap(Manifest.Entry::path, e -> e));
        assertEquals(3, byPath.size());
        assertEquals("lenient.jar", byPath.get("mods/lenient.jar").name());
        assertEquals("blankname.jar", byPath.get("mods/blankname.jar").name());
        assertTrue(byPath.get("mods/formatted.jar").name().startsWith("Gold,}Mod"));

        rawJar("dup_case.jar", "{\"schemaVersion\":1,\"id\":\"lenientmod\",\"name\":\"Dup\",\"version\":\"2.0\"}");
        IOException dupErr = assertThrows(IOException.class, () -> PackPublisher.publish(game, config(), identity()));
        assertTrue(dupErr.getMessage().contains("Duplicate Fabric mod ID 'lenientmod'"));
    }

    @Test
    void prunesOrphanPartsSelfHealsCorruptCachedObjectsAndPreventsSelfRemoval() throws Exception {
        jar("heal.jar", "healmod", "1.0", "*");
        Path res = PathsPolicy.target(PathsPolicy.directory(game, "files"), "resources/note.txt", true);
        Files.writeString(res, "healthy content");

        var id = identity();
        var cfg = config();
        var first = PackPublisher.publish(game, cfg, id);
        Path orphanPart = first.objects().resolve("leftover.part");
        Files.writeString(orphanPart, "partial garbage");

        var resEntry = first.manifest().entries().stream().filter(e -> e.path().equals("resources/note.txt")).findFirst().orElseThrow();
        Path resObj = first.objects().resolve(resEntry.sha256());
        Files.writeString(resObj, "corrupted bytes");

        var modEntry = first.manifest().entries().stream().filter(e -> e.path().equals("mods/heal.jar")).findFirst().orElseThrow();
        Path modObj = first.objects().resolve(modEntry.sha256());
        try (ZipOutputStream out = new ZipOutputStream(Files.newOutputStream(modObj))) {
            out.putNextEntry(new ZipEntry("fabric.mod.json"));
            out.write("{\"schemaVersion\":1,\"id\":\"healmod\",\"name\":\"healmod\",\"version\":\"0.9\",\"environment\":\"*\"}".getBytes(StandardCharsets.UTF_8));
            out.closeEntry();
        }

        var healed = PackPublisher.publish(game, cfg, id);
        assertFalse(Files.exists(orphanPart, LinkOption.NOFOLLOW_LINKS));
        assertEquals(resEntry.sha256(), Manifest.hash(resObj));
        assertEquals(modEntry.sha256(), Manifest.hash(modObj));
        assertEquals(healed.manifest(), PackPublisher.restore(game, cfg, id).manifest());

        // Self-removal must be blocked
        Properties p = PublisherConfig.loadProperties(game);
        p.setProperty("remove.mods", "packrelay-1.0.0+1.20.1.jar");
        assertThrows(IOException.class, () -> PackPublisher.publish(game, PublisherConfig.fromProperties(p), id));
    }

    @Test
    void filenameExclusionAppliesToNonJarFoldersAndCaseInsensitiveRemoveModsSkipsStagedJar() throws Exception {
        jar("OldMod.jar", "oldmod", "1.0", "*");
        Path resOk = PathsPolicy.target(PathsPolicy.directory(game, "files"), "resources/public.txt", true);
        Path resExcluded = PathsPolicy.target(PathsPolicy.directory(game, "files"), "resources/notes-secret.txt", true);
        Path jsExcluded = PathsPolicy.target(PathsPolicy.directory(game, "files"), "kubejs/client_scripts/debug.bak", true);
        Files.writeString(resOk, "visible");
        Files.writeString(resExcluded, "hidden");
        Files.writeString(jsExcluded, "backup");

        Properties props = PublisherConfig.loadProperties(game);
        props.setProperty("exclude.filename_patterns", "*-dev*.jar,*-secret*.txt,*.bak");
        props.setProperty("remove.mods", "oldmod.jar"); // differs in case from OldMod.jar
        PublisherConfig cfg = PublisherConfig.fromProperties(props);

        var published = PackPublisher.publish(game, cfg, identity());
        assertEquals(2, published.excluded());
        assertEquals(List.of("mods/oldmod.jar", "resources/public.txt"),
                published.manifest().entries().stream().map(Manifest.Entry::path).toList());
        assertEquals(Manifest.Action.REMOVE_MOD, published.manifest().entries().get(0).action());
    }

    @Test
    void identicalContentAcrossMultipleFoldersSharesSingleCasObject() throws Exception {
        Path a = PathsPolicy.target(PathsPolicy.directory(game, "files"), "resources/shared-a.txt", true);
        Path b = PathsPolicy.target(PathsPolicy.directory(game, "files"), "kubejs/assets/shared-b.txt", true);
        Files.writeString(a, "identical deduplicated payload");
        Files.writeString(b, "identical deduplicated payload");

        var cfg = PublisherConfig.load(game);
        var id = identity();
        var published = PackPublisher.publish(game, cfg, id);
        assertEquals(2, published.manifest().entries().size());
        assertEquals(published.manifest().entries().get(0).sha256(), published.manifest().entries().get(1).sha256());
        assertEquals(published.manifest(), PackPublisher.restore(game, cfg, id).manifest());
    }
}
