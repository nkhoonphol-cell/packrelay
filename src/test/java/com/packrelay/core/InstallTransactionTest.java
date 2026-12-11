package com.packrelay.core;

import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.List;
import static org.junit.jupiter.api.Assertions.*;

class InstallTransactionTest {
    @TempDir Path game;
    private final String scope = "a".repeat(64);

    private Manifest.Entry delivery(String path, String text) {
        byte[] bytes = text.getBytes(StandardCharsets.UTF_8);
        return new Manifest.Entry(Manifest.Action.DELIVER, path, path, "", bytes.length,
                Manifest.hash(bytes), Manifest.hash512(bytes));
    }

    private Manifest.Entry removal(String path) {
        return new Manifest.Entry(Manifest.Action.REMOVE_MOD, path, path, "", 0, "", "");
    }

    private void put(String path, String value) throws Exception {
        Path p = PathsPolicy.target(game, path, true);
        Files.writeString(p, value);
    }

    private InstallTransaction prepare(List<Manifest.Entry> files) throws Exception {
        Manifest m = new Manifest("p", "Test", "", files);
        return InstallTransaction.prepare(game, scope, DeliveryPlan.review(game, m));
    }

    private void download(InstallTransaction tx, String path, String value) throws Exception {
        for (int i = 0; i < tx.plan().items().size(); i++) {
            if (tx.plan().items().get(i).entry().path().equals(path)) {
                Files.writeString(tx.staged(game, i), value);
            }
        }
    }

    @Test
    void reviewDoesNotScanOrHashUnrelatedFiles() throws Exception {
        Files.createDirectories(game.resolve("mods"));
        Files.writeString(game.resolve("mods/unrelated-broken.jar"), "Not a jar");
        var tx = prepare(List.of(delivery("resources/hello.txt", "hi")));
        assertEquals(1, tx.plan().additions());
        assertEquals(1, tx.plan().items().size());
    }

    @Test
    void preparationAndDownloadLeaveActiveFilesUntouched() throws Exception {
        put("mods/same.jar", "old");
        var tx = prepare(List.of(delivery("mods/same.jar", "new")));
        download(tx, "mods/same.jar", "new");
        assertEquals("old", Files.readString(game.resolve("mods/same.jar")));
        assertEquals(tx, InstallTransaction.read(game, tx.id()));
    }

    @Test
    void appliesNewReplacementAndExplicitRemovalWithBackups() throws Exception {
        put("mods/same.jar", "old");
        put("mods/remove.jar", "remove");
        put("mods/unrelated.jar", "keep");
        var tx = prepare(List.of(
                delivery("mods/same.jar", "new"),
                delivery("resources/new.txt", "data"),
                removal("mods/remove.jar")));
        download(tx, "mods/same.jar", "new");
        download(tx, "resources/new.txt", "data");
        tx.apply(game);

        assertEquals("new", Files.readString(game.resolve("mods/same.jar")));
        assertFalse(Files.exists(game.resolve("mods/remove.jar")));
        assertEquals("keep", Files.readString(game.resolve("mods/unrelated.jar")));
        assertEquals("remove", Files.readString(game.resolve("packrelay/backups/" + tx.id() + "/mods/remove.jar")));
        assertEquals("old", Files.readString(game.resolve("packrelay/backups/" + tx.id() + "/mods/same.jar")));
        assertEquals(tx.plan().manifest().revision(), InstallTransaction.acceptedRevision(game, scope));

        tx.apply(game);
        assertEquals("new", Files.readString(game.resolve("mods/same.jar")));
    }

    @Test
    void differentOldVersionFilenameIsNotRemovedAutomatically() throws Exception {
        put("mods/example-1.jar", "old");
        var tx = prepare(List.of(delivery("mods/example-2.jar", "new")));
        download(tx, "mods/example-2.jar", "new");
        tx.apply(game);
        assertEquals("old", Files.readString(game.resolve("mods/example-1.jar")));
        assertEquals("new", Files.readString(game.resolve("mods/example-2.jar")));
    }

    @Test
    void badOrMissingDownloadNeverTouchesOriginal() throws Exception {
        put("mods/a.jar", "old");
        var tx = prepare(List.of(delivery("mods/a.jar", "new")));
        assertThrows(IOException.class, () -> tx.apply(game));
        assertEquals("old", Files.readString(game.resolve("mods/a.jar")));

        download(tx, "mods/a.jar", "bad");
        assertThrows(IOException.class, () -> tx.apply(game));
        assertEquals("old", Files.readString(game.resolve("mods/a.jar")));
    }

    @Test
    void destinationAppearingOrEditedAfterConsentBlocksBeforeAnyMove() throws Exception {
        put("mods/a.jar", "old");
        put("mods/z.jar", "remove");
        var tx = prepare(List.of(delivery("mods/a.jar", "new"), removal("mods/z.jar")));
        download(tx, "mods/a.jar", "new");
        var saved = InstallTransaction.read(game, tx.id());

        put("mods/z.jar", "edited");
        assertEquals("Destination changed after consent: mods/z.jar",
                assertThrows(IOException.class, () -> saved.apply(game)).getMessage());
        assertEquals("old", Files.readString(game.resolve("mods/a.jar")));
        assertEquals("edited", Files.readString(game.resolve("mods/z.jar")));

        put("mods/z.jar", "remove");
        put("mods/a.jar", "mod");
        assertEquals("Destination changed after consent: mods/a.jar",
                assertThrows(IOException.class, () -> saved.apply(game)).getMessage());
        assertEquals("mod", Files.readString(game.resolve("mods/a.jar")));
        assertEquals("remove", Files.readString(game.resolve("mods/z.jar")));
    }

    @Test
    void midInstallFailureRestoresAllOriginalsAndReceipt() throws Exception {
        put("mods/a.jar", "old");
        put("mods/remove.jar", "remove");
        var tx = prepare(List.of(delivery("mods/a.jar", "new"), removal("mods/remove.jar")));
        download(tx, "mods/a.jar", "new");
        assertThrows(IOException.class, () -> tx.apply(game, n -> {
            if (n == 2) throw new IOException("simulated I/O failure");
        }));
        assertEquals("old", Files.readString(game.resolve("mods/a.jar")));
        assertEquals("remove", Files.readString(game.resolve("mods/remove.jar")));
        assertEquals("", InstallTransaction.acceptedRevision(game, scope));
        tx.apply(game);
        assertEquals("new", Files.readString(game.resolve("mods/a.jar")));
    }

    private static final class PowerLoss extends Error {}

    @Test
    void durableJournalRecoversAfterAbruptProcessStop() throws Exception {
        put("mods/a.jar", "old");
        var tx = prepare(List.of(delivery("mods/a.jar", "new"), delivery("resources/new.txt", "data")));
        download(tx, "mods/a.jar", "new");
        download(tx, "resources/new.txt", "data");
        assertThrows(PowerLoss.class, () -> tx.apply(game, n -> {
            if (n == 1) throw new PowerLoss();
        }));
        InstallTransaction.read(game, tx.id()).rollback(game);
        assertEquals("old", Files.readString(game.resolve("mods/a.jar")));
        assertFalse(Files.exists(game.resolve("resources/new.txt")));
        tx.apply(game);
        assertEquals("data", Files.readString(game.resolve("resources/new.txt")));
    }

    @Test
    void legacyPlansCanRollBackButNeedFreshConsentToReplaceOriginals() throws Exception {
        put("mods/a.jar", "old");
        var tx = prepare(List.of(delivery("mods/a.jar", "new")));
        download(tx, "mods/a.jar", "new");
        assertThrows(PowerLoss.class, () -> tx.apply(game, n -> { throw new PowerLoss(); }));

        byte[] manifest = tx.plan().manifest().encode();
        for (int version : new int[]{1, 2}) {
            try (var out = new DataOutputStream(Files.newOutputStream(tx.directory(game).resolve("pending.bin")))) {
                out.writeInt(version);
                out.writeUTF(tx.id());
                out.writeUTF(scope);
                out.writeUTF(tx.previousRevision());
                out.writeInt(manifest.length);
                out.write(manifest);
                out.writeByte(1);
            }
            var legacy = InstallTransaction.read(game, tx.id());
            legacy.rollback(game);
            assertEquals("old", Files.readString(game.resolve("mods/a.jar")));
            assertEquals("Review the server's files again before changing mods/a.jar",
                    assertThrows(IOException.class, () -> legacy.apply(game)).getMessage());
        }
    }

    @Test
    void recoveryRefusesToOverwriteChangedInstalledFile() throws Exception {
        put("mods/a.jar", "old");
        var tx = prepare(List.of(delivery("mods/a.jar", "new")));
        download(tx, "mods/a.jar", "new");
        assertThrows(PowerLoss.class, () -> tx.apply(game, n -> { throw new PowerLoss(); }));
        Files.writeString(game.resolve("mods/a.jar"), "manually changed");
        assertThrows(IOException.class, () -> tx.rollback(game));
        assertEquals("manually changed", Files.readString(game.resolve("mods/a.jar")));
        assertEquals("old", Files.readString(game.resolve("packrelay/backups/" + tx.id() + "/mods/a.jar")));
    }

    @Test
    void noOpEntriesWaitForARealChangeBeforeWritingJournal() throws Exception {
        put("resources/a.txt", "existing");
        var tx = prepare(List.of(removal("mods/missing.jar"), delivery("resources/a.txt", "existing"), delivery("resources/z.txt", "new")));
        download(tx, "resources/z.txt", "new");
        Path journal = tx.directory(game).resolve("journal.bin");
        assertThrows(PowerLoss.class, () -> tx.apply(game, count -> {
            if (count < 3) {
                assertFalse(Files.exists(journal));
            } else {
                assertTrue(Files.exists(journal));
                throw new PowerLoss();
            }
        }));
        tx.rollback(game);
        assertEquals("existing", Files.readString(game.resolve("resources/a.txt")));
        assertFalse(Files.exists(game.resolve("mods/missing.jar")));
        assertFalse(Files.exists(game.resolve("resources/z.txt")));
    }

    @Test
    void cannotRedirectToSymlinkOutsideInstance() throws Exception {
        Path outside = game.resolveSibling(game.getFileName() + "-outside");
        Files.createDirectories(outside);
        try {
            Files.createSymbolicLink(game.resolve("resources"), outside);
        } catch (UnsupportedOperationException | IOException e) {
            Files.deleteIfExists(outside);
            Assumptions.abort("Symbolic link permission unavailable");
        }
        try {
            assertThrows(IOException.class, () -> prepare(List.of(delivery("resources/a.txt", "a"))));
        } finally {
            Files.deleteIfExists(game.resolve("resources"));
            Files.deleteIfExists(outside);
        }
    }

    @Test
    void unchangedFileIsDetectedAndSkippedAndReceiptSelfHeals() throws Exception {
        put("mods/exact.jar", "identical content");
        var tx = prepare(List.of(delivery("mods/exact.jar", "identical content")));
        assertTrue(tx.plan().items().get(0).unchanged());
        assertTrue(tx.plan().downloads().isEmpty());
        assertTrue(tx.plan().nothingToApply());
        var readBack = InstallTransaction.read(game, tx.id());
        assertTrue(readBack.plan().items().get(0).unchanged());
        tx.apply(game);
        assertEquals("identical content", Files.readString(game.resolve("mods/exact.jar")));

        Path state = InstallTransaction.stateFile(game, scope);
        Files.write(state, new byte[]{(byte) 0xFF, (byte) 0xFE, 0x00, (byte) 0x80});
        assertEquals("", InstallTransaction.acceptedRevision(game, scope));
        assertFalse(Files.exists(state, LinkOption.NOFOLLOW_LINKS));
    }

    @Test
    void hiddenRemovalAndRollbackDoNotCreateEmptyDirsAndJournalIsDeletedAfterComplete() throws Exception {
        var hiddenTx = prepare(List.of(removal("mods/missing.jar")));
        hiddenTx.apply(game);
        assertFalse(Files.exists(game.resolve("mods"), LinkOption.NOFOLLOW_LINKS));
        assertTrue(Files.isRegularFile(hiddenTx.directory(game).resolve("complete.txt"), LinkOption.NOFOLLOW_LINKS));
        assertFalse(Files.exists(hiddenTx.directory(game).resolve("journal.bin"), LinkOption.NOFOLLOW_LINKS));

        put("mods/a.jar", "old");
        var tx = prepare(List.of(delivery("mods/a.jar", "new"), delivery("resources/nested/sub/untouched.txt", "data")));
        download(tx, "mods/a.jar", "new");
        download(tx, "resources/nested/sub/untouched.txt", "data");
        assertThrows(PowerLoss.class, () -> tx.apply(game, count -> {
            if (count == 1) throw new PowerLoss();
        }));
        tx.rollback(game);
        assertEquals("old", Files.readString(game.resolve("mods/a.jar")));
        assertFalse(Files.exists(game.resolve("resources"), LinkOption.NOFOLLOW_LINKS));
        assertFalse(Files.exists(tx.directory(game).resolve("journal.bin"), LinkOption.NOFOLLOW_LINKS));
    }

    @Test
    void emptyManifestWritesJournalAndRollsBackOnReceiptFailure() throws Exception {
        String prevRev = "b".repeat(64);
        Path state = InstallTransaction.stateFile(game, scope);
        PathsPolicy.writeAtomic(state, prevRev.getBytes(StandardCharsets.US_ASCII));
        var tx = prepare(List.of());
        Files.delete(state);
        Files.createDirectories(state.resolve("blocker"));
        Path journal = tx.directory(game).resolve("journal.bin");

        assertThrows(IOException.class, () -> tx.apply(game));
        assertTrue(Files.isRegularFile(journal, LinkOption.NOFOLLOW_LINKS));

        Files.delete(state.resolve("blocker"));
        Files.delete(state);
        tx.rollback(game);
        assertEquals(prevRev, InstallTransaction.acceptedRevision(game, scope));
        assertFalse(Files.exists(journal, LinkOption.NOFOLLOW_LINKS));

        tx.apply(game);
        assertEquals(tx.plan().manifest().revision(), InstallTransaction.acceptedRevision(game, scope));
        assertFalse(Files.exists(journal, LinkOption.NOFOLLOW_LINKS));
    }

    @Test
    void idempotentApplyCleansStaleJournalAndRollbackHandlesCorruptBackupsDir() throws Exception {
        var tx = prepare(List.of(delivery("resources/c.txt", "hello")));
        download(tx, "resources/c.txt", "hello");
        tx.apply(game);
        Path journal = tx.directory(game).resolve("journal.bin");
        Files.writeString(journal, "stale");
        tx.apply(game);
        assertFalse(Files.exists(journal, LinkOption.NOFOLLOW_LINKS));
        assertThrows(IOException.class, () -> tx.rollback(game));

        var tx2 = prepare(List.of(delivery("resources/added.txt", "hello")));
        download(tx2, "resources/added.txt", "hello");
        assertThrows(PowerLoss.class, () -> tx2.apply(game, count -> { throw new PowerLoss(); }));
        Path backups = game.resolve("packrelay/backups");
        Files.writeString(backups, "not a directory");
        tx2.rollback(game);
        assertFalse(Files.exists(game.resolve("resources/added.txt"), LinkOption.NOFOLLOW_LINKS));
        assertTrue(Files.isRegularFile(tx2.staged(game, 0), LinkOption.NOFOLLOW_LINKS));
    }
}
