package com.packrelay.installer;

import com.packrelay.client.HelperJarBuilder;
import com.packrelay.core.*;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import java.io.IOException;
import java.lang.reflect.Method;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.Instant;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.TimeUnit;
import java.util.jar.JarFile;
import static org.junit.jupiter.api.Assertions.*;

class ApplyMainTest {
    @TempDir Path game;

    private InstallTransaction prepareRemoval() throws IOException {
        Path target = PathsPolicy.target(game, "mods/example.jar", true);
        Files.writeString(target, "existing file");
        var removal = new Manifest.Entry(Manifest.Action.REMOVE_MOD, "mods/example.jar", "example.jar", "", 0, "", "");
        var manifest = new Manifest("fixture", "Fixture", "", List.of(removal));
        return InstallTransaction.prepare(game, "a".repeat(64), DeliveryPlan.review(game, manifest));
    }

    private void runAfterParentExit(InstallTransaction tx) throws Exception {
        long exitedPid = Long.MAX_VALUE;
        assertTrue(ProcessHandle.of(exitedPid).isEmpty());
        ApplyMain.main(new String[]{game.toString(), tx.id(), Long.toString(exitedPid), Instant.EPOCH.toString()});
    }

    @Test
    void lateHelperCannotApplyWithoutClientAcknowledgement() throws Exception {
        var tx = prepareRemoval();
        IOException error = assertThrows(IOException.class, () -> runAfterParentExit(tx));
        assertEquals("Minecraft did not confirm installer startup", error.getMessage());
        assertEquals("existing file", Files.readString(game.resolve("mods/example.jar")));
        assertFalse(Files.exists(tx.directory(game).resolve("complete.txt")));
        Path failed = tx.directory(game).resolve("failed.txt");
        assertTrue(Files.isRegularFile(failed, LinkOption.NOFOLLOW_LINKS));
        assertTrue(Files.readString(failed).contains("Minecraft did not confirm installer startup"));
    }

    @Test
    void writesHelperReadyBeforeValidatingDownloadsAndWritesFailedOnBadDownload() throws Exception {
        Path target = PathsPolicy.target(game, "mods/example.jar", true);
        Files.writeString(target, "original");
        byte[] payload = "replacement".getBytes(StandardCharsets.UTF_8);
        var entry = new Manifest.Entry(Manifest.Action.DELIVER, "mods/example.jar", "example.jar", "",
                payload.length, Manifest.hash(payload), Manifest.hash512(payload));
        var manifest = new Manifest("fixture", "Fixture", "", List.of(entry));
        var tx = InstallTransaction.prepare(game, "a".repeat(64), DeliveryPlan.review(game, manifest));
        Files.createFile(tx.directory(game).resolve("helper-approved.txt"));

        IOException error = assertThrows(IOException.class, () -> runAfterParentExit(tx));
        assertTrue(error.getMessage().contains("Incomplete or damaged download"));
        assertTrue(Files.isRegularFile(tx.directory(game).resolve("helper-ready.txt"), LinkOption.NOFOLLOW_LINKS));
        assertTrue(Files.isRegularFile(tx.directory(game).resolve("failed.txt"), LinkOption.NOFOLLOW_LINKS));
        assertEquals("original", Files.readString(target));
        assertFalse(Files.exists(tx.directory(game).resolve("complete.txt")));
    }

    @Test
    void helperJarSelfHealsCorruptCopyAndPackagesAllCoreAndInstallerClasses() throws Exception {
        Path helper = HelperJarBuilder.buildOrVerify(game);
        String expectedHash = Manifest.hash(helper);
        Files.writeString(helper, "corrupted helper bytes");
        assertNotEquals(expectedHash, Manifest.hash(helper));

        Path repaired = HelperJarBuilder.buildOrVerify(game);
        assertEquals(helper, repaired);
        assertEquals(expectedHash, Manifest.hash(repaired));

        Path classesRoot = Path.of(ApplyMain.class.getProtectionDomain().getCodeSource().getLocation().toURI());
        Set<String> expectedEntries = new TreeSet<>();
        try (var walk = Files.walk(classesRoot)) {
            for (Path file : walk.toList()) {
                if (!Files.isRegularFile(file) || !file.toString().endsWith(".class")) {
                    continue;
                }
                String rel = classesRoot.relativize(file).toString().replace('\\', '/');
                if (rel.startsWith("com/packrelay/core/") || rel.startsWith("com/packrelay/installer/")) {
                    expectedEntries.add(rel);
                }
            }
        }
        assertFalse(expectedEntries.isEmpty(), "Compiled main classes must be discoverable");
        Set<String> actualEntries = new TreeSet<>();
        try (var jar = new JarFile(repaired.toFile())) {
            jar.entries().asIterator().forEachRemaining(e -> actualEntries.add(e.getName()));
        }
        assertEquals(expectedEntries, actualEntries, "HelperJarBuilder must include every compiled class under core/ and installer/");
    }

    @Test
    void isolatedPlatformClassLoaderExecutesHelperJarWithZeroExternalDependencies() throws Exception {
        Path target = PathsPolicy.target(game, "mods/replace.jar", true);
        Files.writeString(target, "before");
        byte[] after = "after-isolated".getBytes(StandardCharsets.UTF_8);
        var entry = new Manifest.Entry(Manifest.Action.DELIVER, "mods/replace.jar", "replace.jar", "1.0",
                after.length, Manifest.hash(after), Manifest.hash512(after));
        var manifest = new Manifest("isolated", "Isolated Pack", "", List.of(entry));
        var tx = InstallTransaction.prepare(game, "b".repeat(64), DeliveryPlan.review(game, manifest));
        Files.write(tx.staged(game, 0), after);
        Files.createFile(tx.directory(game).resolve("helper-approved.txt"));

        Path helper = HelperJarBuilder.buildOrVerify(game);
        // Platform ClassLoader has ONLY JDK modules: zero Minecraft, Fabric, Gson, or SLF4J classes.
        try (URLClassLoader isolated = new URLClassLoader(new URL[]{helper.toUri().toURL()}, ClassLoader.getPlatformClassLoader())) {
            assertThrows(ClassNotFoundException.class, () -> isolated.loadClass("com.google.gson.JsonParser"));
            assertThrows(ClassNotFoundException.class, () -> isolated.loadClass("org.slf4j.Logger"));
            assertThrows(ClassNotFoundException.class, () -> isolated.loadClass("com.packrelay.security.ServerIdentity"));

            Class<?> applyMain = isolated.loadClass("com.packrelay.installer.ApplyMain");
            Method main = applyMain.getMethod("main", String[].class);
            String[] cliArgs = {game.toString(), tx.id(), Long.toString(Long.MAX_VALUE), Instant.EPOCH.toString()};
            main.invoke(null, (Object) cliArgs);
        }

        assertEquals("after-isolated", Files.readString(target));
        assertEquals("before", Files.readString(game.resolve("packrelay/backups/" + tx.id() + "/mods/replace.jar")));
        assertTrue(Files.isRegularFile(tx.directory(game).resolve("complete.txt"), LinkOption.NOFOLLOW_LINKS));
    }

    @Test
    void isolatedPlatformClassLoaderExecutesRecoverRollbackWithZeroExternalDeps() throws Exception {
        Path target = PathsPolicy.target(game, "mods/recover.jar", true);
        Files.writeString(target, "original-before-crash");
        byte[] replacement = "new-content".getBytes(StandardCharsets.UTF_8);
        var entry = new Manifest.Entry(Manifest.Action.DELIVER, "mods/recover.jar", "recover.jar", "1.0",
                replacement.length, Manifest.hash(replacement), Manifest.hash512(replacement));
        var manifest = new Manifest("rec", "Recover Pack", "", List.of(entry));
        var tx = InstallTransaction.prepare(game, "c".repeat(64), DeliveryPlan.review(game, manifest));
        Files.write(tx.staged(game, 0), replacement);

        // Simulate partial crash: move original to backup, put replacement in target, write journal.bin without complete.txt
        Path backup = PathsPolicy.target(PathsPolicy.directory(game, "backups", tx.id()), "mods/recover.jar", true);
        Files.move(target, backup);
        Files.move(tx.staged(game, 0), target);
        java.io.ByteArrayOutputStream journalBuf = new java.io.ByteArrayOutputStream();
        try (var out = new java.io.DataOutputStream(journalBuf)) {
            out.writeInt(1);
            out.writeInt(1);
            out.writeInt(0);
            out.writeBoolean(true);
            out.writeLong(tx.plan().items().get(0).originalSize());
            out.writeUTF(tx.plan().items().get(0).originalHash());
        }
        PathsPolicy.writeAtomic(tx.directory(game).resolve("journal.bin"), journalBuf.toByteArray());

        Path helper = HelperJarBuilder.buildOrVerify(game);
        try (URLClassLoader isolated = new URLClassLoader(new URL[]{helper.toUri().toURL()}, ClassLoader.getPlatformClassLoader())) {
            Class<?> applyMain = isolated.loadClass("com.packrelay.installer.ApplyMain");
            Method main = applyMain.getMethod("main", String[].class);
            String[] cliArgs = {game.toString(), tx.id(), "--recover"};
            main.invoke(null, (Object) cliArgs);
        }

        assertEquals("original-before-crash", Files.readString(target));
        assertFalse(Files.exists(tx.directory(game).resolve("journal.bin"), LinkOption.NOFOLLOW_LINKS));
        assertTrue(Files.isRegularFile(tx.staged(game, 0), LinkOption.NOFOLLOW_LINKS));
    }

    @Test
    void acknowledgedHelperAppliesAfterParentExit() throws Exception {
        var tx = prepareRemoval();
        Files.createFile(tx.directory(game).resolve("helper-approved.txt"));
        Path helper = HelperJarBuilder.buildOrVerify(game);
        Path java = Path.of(System.getProperty("java.home"), "bin", "java");
        if (!Files.exists(java)) {
            java = java.resolveSibling("java.exe");
        }
        Path log = game.resolve("helper-test.log");
        Process child = new ProcessBuilder(java.toString(), "-cp", helper.toString(), ApplyMain.class.getName(),
                game.toString(), tx.id(), Long.toString(Long.MAX_VALUE), Instant.EPOCH.toString())
                .redirectErrorStream(true).redirectOutput(log.toFile()).start();
        try {
            assertTrue(child.waitFor(15, TimeUnit.SECONDS), "Installer did not exit");
            assertEquals(0, child.exitValue(), () -> "See " + log);
        } finally {
            if (child.isAlive()) {
                child.destroyForcibly();
            }
        }
        assertFalse(Files.exists(game.resolve("mods/example.jar")));
        assertTrue(Files.isRegularFile(tx.directory(game).resolve("complete.txt")));
    }

    @Test
    void lockContentionDoesNotWriteFailedIntoActiveTransaction() throws Exception {
        var tx = prepareRemoval();
        Path helper = HelperJarBuilder.buildOrVerify(game);
        Path javaBin = Path.of(System.getProperty("java.home"), "bin", "java");
        if (!Files.exists(javaBin)) {
            javaBin = javaBin.resolveSibling("java.exe");
        }
        Path lockPath = PathsPolicy.internal(game, "install.lock");
        Path log = game.resolve("helper-lock-test.log");
        try (var channel = FileChannel.open(lockPath, StandardOpenOption.CREATE, StandardOpenOption.WRITE);
             var lock = channel.tryLock()) {
            assertNotNull(lock);
            Process child = new ProcessBuilder(javaBin.toString(), "-cp", helper.toString(), ApplyMain.class.getName(),
                    game.toString(), tx.id(), Long.toString(Long.MAX_VALUE), Instant.EPOCH.toString())
                    .redirectErrorStream(true).redirectOutput(log.toFile()).start();
            try {
                assertTrue(child.waitFor(15, TimeUnit.SECONDS), "Installer did not exit under lock contention");
                assertNotEquals(0, child.exitValue(), "Installer must fail when another installer holds install.lock");
            } finally {
                if (child.isAlive()) {
                    child.destroyForcibly();
                }
            }
        }
        assertTrue(Files.readString(log).contains("Another PackRelay installer is running"),
                () -> "Unexpected lock contention output: " + log);
        assertFalse(Files.exists(tx.directory(game).resolve("failed.txt"), LinkOption.NOFOLLOW_LINKS));
        assertFalse(Files.exists(tx.directory(game).resolve("helper-ready.txt"), LinkOption.NOFOLLOW_LINKS));
    }
}
