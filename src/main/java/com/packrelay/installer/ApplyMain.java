package com.packrelay.installer;

import com.packrelay.core.InstallTransaction;
import com.packrelay.core.PackRelayConstants;
import com.packrelay.core.PathsPolicy;
import java.io.IOException;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.Instant;
import java.util.concurrent.TimeUnit;

/** Standalone post-exit installer JVM: pure JDK 17, never executes server commands. */
public final class ApplyMain {
    private ApplyMain() {}

    public static void main(String[] args) throws Exception {
        if (args.length < 3 || args.length > 4) {
            throw new IllegalArgumentException(
                    "Expected game directory, transaction id, parent PID and start instant (or --recover)");
        }
        Path game = PathsPolicy.gameRoot(Path.of(args[0]));
        InstallTransaction tx = InstallTransaction.read(game, args[1]);
        boolean recover = args[2].equals("--recover");
        Path txDir = tx.directory(game);
        boolean lockAcquired = false;
        try {
            Path lockPath = PathsPolicy.internal(game, "install.lock");
            try (FileChannel channel = FileChannel.open(lockPath, StandardOpenOption.CREATE, StandardOpenOption.WRITE);
                 FileLock lock = channel.tryLock()) {
                if (lock == null) {
                    throw new IOException("Another PackRelay installer is running");
                }
                lockAcquired = true;
                if (recover) {
                    tx.rollback(game);
                    return;
                }
                if (args.length != 4) {
                    throw new IllegalArgumentException("Missing parent start instant");
                }
                long pid = Long.parseLong(args[2]);
                Instant started = Instant.parse(args[3]);
                if (pid <= 0 || pid == ProcessHandle.current().pid()) {
                    throw new IllegalArgumentException("Invalid parent PID");
                }
                ProcessHandle parent = ProcessHandle.of(pid).orElse(null);
                if (parent != null && parent.info().startInstant().filter(started::equals).isEmpty()) {
                    throw new IOException("Parent process identity changed");
                }
                Path ready = txDir.resolve("helper-ready.txt");
                if (Files.exists(ready, LinkOption.NOFOLLOW_LINKS)) {
                    throw new IOException("Installer handshake marker already exists");
                }
                // Write handshake marker BEFORE waiting/hashing so large packs never exceed client startup timeout.
                Files.writeString(ready, "Waiting for Minecraft to close.\n", StandardOpenOption.CREATE_NEW);
                if (parent != null) {
                    parent.onExit().get(10, TimeUnit.MINUTES);
                }
                if (!Files.isRegularFile(txDir.resolve("helper-approved.txt"), LinkOption.NOFOLLOW_LINKS)) {
                    throw new IOException("Minecraft did not confirm installer startup");
                }
                // Verify target filesystem has usable space for journal/state metadata before mutating files.
                PathsPolicy.requireUsableSpace(game, PackRelayConstants.DISK_SPACE_SAFETY_MARGIN);
                tx.apply(game);
            }
        } catch (Exception e) {
            if (lockAcquired) {
                try {
                    if (!Files.exists(txDir.resolve("complete.txt"), LinkOption.NOFOLLOW_LINKS)) {
                        PathsPolicy.writeAtomic(
                                txDir.resolve("failed.txt"),
                                ("Install stopped: " + e.getMessage() + "\nBackups: "
                                        + PackRelayConstants.DATA_DIR + "/backups/" + tx.id() + "\n")
                                        .getBytes(StandardCharsets.UTF_8));
                    }
                } catch (IOException writeFailure) {
                    e.addSuppressed(writeFailure);
                }
            }
            throw e;
        }
    }
}
