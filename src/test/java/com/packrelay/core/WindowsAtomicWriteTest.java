package com.packrelay.core;

import com.packrelay.security.ServerIdentity;
import com.packrelay.server.PackPublisher;
import com.packrelay.server.PublisherConfig;
import com.sun.nio.file.ExtendedOpenOption;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import java.nio.channels.FileChannel;
import java.nio.file.AccessDeniedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.List;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.*;

@EnabledOnOs(OS.WINDOWS)
class WindowsAtomicWriteTest {
    @TempDir Path directory;

    @Test
    void replacesJournalAfterTransientLockReleases() throws Exception {
        Path journal = directory.resolve("journal.bin");
        Files.writeString(journal, "old");
        var worker = Executors.newSingleThreadExecutor();
        try {
            Future<?> update;
            try (var lock = FileChannel.open(journal, StandardOpenOption.READ, ExtendedOpenOption.NOSHARE_DELETE)) {
                update = worker.submit(() -> {
                    PathsPolicy.writeAtomic(journal, "new".getBytes(UTF_8));
                    return null;
                });
                assertThrows(TimeoutException.class, () -> update.get(350, TimeUnit.MILLISECONDS));
                assertEquals("old", Files.readString(journal));
            }
            update.get(4, TimeUnit.SECONDS);
            assertEquals("new", Files.readString(journal));
        } finally {
            worker.shutdownNow();
        }
    }

    @Test
    void approvedJarReplacementWaitsForTransientSharingLock() throws Exception {
        Path jar = PathsPolicy.target(directory, "mods/sample.jar", true);
        Files.writeString(jar, "original");
        byte[] replacement = "replacement".getBytes(UTF_8);
        var entry = new Manifest.Entry(Manifest.Action.DELIVER, "mods/sample.jar", "sample.jar", "",
                replacement.length, Manifest.hash(replacement), Manifest.hash512(replacement));
        var manifest = new Manifest("fixture", "Fixture", "", List.of(entry));
        var transaction = InstallTransaction.prepare(directory, "a".repeat(64), DeliveryPlan.review(directory, manifest));
        Files.write(transaction.staged(directory, 0), replacement);
        var worker = Executors.newSingleThreadExecutor();
        try {
            Future<?> update;
            try (var lock = FileChannel.open(jar, StandardOpenOption.READ, ExtendedOpenOption.NOSHARE_DELETE)) {
                update = worker.submit(() -> {
                    transaction.apply(directory);
                    return null;
                });
                assertThrows(TimeoutException.class, () -> update.get(350, TimeUnit.MILLISECONDS));
                assertEquals("original", Files.readString(jar));
            }
            update.get(4, TimeUnit.SECONDS);
            assertArrayEquals(replacement, Files.readAllBytes(jar));
            assertEquals("original", Files.readString(directory.resolve("packrelay/backups")
                    .resolve(transaction.id()).resolve("mods/sample.jar")));
        } finally {
            worker.shutdownNow();
        }
    }

    @Test
    void persistentLockKeepsOriginalAndCleansTemporaryFile() throws Exception {
        Path journal = directory.resolve("journal.bin");
        Files.writeString(journal, "old");
        try (var lock = FileChannel.open(journal, StandardOpenOption.READ, ExtendedOpenOption.NOSHARE_DELETE)) {
            assertThrows(AccessDeniedException.class, () -> PathsPolicy.writeAtomic(journal, "new".getBytes(UTF_8)));
        }
        assertEquals("old", Files.readString(journal));
        try (var files = Files.list(directory)) {
            assertEquals(1, files.count());
        }
    }

    @Test
    void rejectsWindowsNtfsDirectoryJunctionInTargetAndGameRoot() throws Exception {
        Path outside = directory.resolveSibling(directory.getFileName() + "-junction-outside");
        Path junction = directory.resolve("resources");
        Path gameJunction = directory.resolveSibling(directory.getFileName() + "-game-junction");
        Files.createDirectories(outside);
        try {
            Process p1 = new ProcessBuilder("cmd", "/c", "mklink", "/J", junction.toString(), outside.toString())
                    .redirectErrorStream(true).start();
            assertTrue(p1.waitFor(10, TimeUnit.SECONDS) && p1.exitValue() == 0, "mklink /J failed for target junction");
            Process p2 = new ProcessBuilder("cmd", "/c", "mklink", "/J", gameJunction.toString(), outside.toString())
                    .redirectErrorStream(true).start();
            assertTrue(p2.waitFor(10, TimeUnit.SECONDS) && p2.exitValue() == 0, "mklink /J failed for gameRoot junction");

            assertTrue(PathsPolicy.isLinked(junction));
            assertTrue(PathsPolicy.isLinked(gameJunction));
            assertThrows(java.io.IOException.class, () -> PathsPolicy.target(directory, "resources/escape.txt", true));
            assertThrows(java.io.IOException.class, () -> PathsPolicy.gameRoot(gameJunction));
        } finally {
            Files.deleteIfExists(junction);
            Files.deleteIfExists(gameJunction);
            Files.deleteIfExists(outside);
        }
    }

    @Test
    void publisherRejectsNtfsDirectoryJunctionWithoutDescending() throws Exception {
        Path outside = directory.resolveSibling(directory.getFileName() + "-pub-junction-outside");
        Path resourcesDir = PathsPolicy.directory(directory, "files", "resources");
        Path junction = resourcesDir.resolve("linked_dir");
        Files.createDirectories(outside);
        Files.writeString(outside.resolve("secret.txt"), "do not publish");
        try {
            Process p = new ProcessBuilder("cmd", "/c", "mklink", "/J", junction.toString(), outside.toString())
                    .redirectErrorStream(true).start();
            assertTrue(p.waitFor(10, TimeUnit.SECONDS) && p.exitValue() == 0, "mklink /J failed for publisher junction");

            var id = ServerIdentity.loadOrCreateServerKey(directory);
            var cfg = PublisherConfig.load(directory);
            var error = assertThrows(java.io.IOException.class, () -> PackPublisher.publish(directory, cfg, id));
            assertTrue(error.getMessage().contains("Linked files cannot be published"),
                    () -> "Unexpected message: " + error.getMessage());
        } finally {
            Files.deleteIfExists(junction);
            Files.deleteIfExists(outside.resolve("secret.txt"));
            Files.deleteIfExists(outside);
        }
    }
}
