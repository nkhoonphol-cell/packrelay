package com.packrelay.core;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.UUID;

/** Applies consented file changes after Minecraft exits with single-write WAL and backups. Pure JDK 17. */
public record InstallTransaction(String id, String scope, DeliveryPlan plan, String previousRevision) {
    private record Intent(int index, boolean existed, long oldSize, String oldHash) {}

    public InstallTransaction {
        if (id == null || !id.matches("[0-9a-f-]{36}") || scope == null || !scope.matches("[0-9a-f]{64}")) {
            throw new IllegalArgumentException("Invalid transaction identity");
        }
        if (previousRevision == null || (!previousRevision.isEmpty() && !previousRevision.matches("[0-9a-f]{64}"))) {
            throw new IllegalArgumentException("Invalid previous revision");
        }
        if (plan.items().size() != plan.manifest().entries().size()) {
            throw new IllegalArgumentException("Invalid approved instructions");
        }
        for (int i = 0; i < plan.items().size(); i++) {
            if (!plan.items().get(i).entry().equals(plan.manifest().entries().get(i))) {
                throw new IllegalArgumentException("Approval does not match manifest");
            }
        }
    }

    public Path directory(Path game) throws IOException {
        return PathsPolicy.directory(game, "staging", id);
    }

    public Path staged(Path game, int index) throws IOException {
        return PathsPolicy.internal(game, "staging", id, index + ".download");
    }

    private Path backup(Path game, String relative) throws IOException {
        return PathsPolicy.target(PathsPolicy.directory(game, "backups", id), relative, true);
    }

    private Path existingBackup(Path game, String relative) throws IOException {
        Path root = PathsPolicy.gameRoot(game);
        Path dataDir = root.resolve(PackRelayConstants.DATA_DIR);
        if (PathsPolicy.isLinked(dataDir)) {
            throw new IOException("Refusing linked backup directory");
        }
        if (!Files.isDirectory(dataDir, LinkOption.NOFOLLOW_LINKS)) {
            return null;
        }
        Path backups = dataDir.resolve("backups");
        if (PathsPolicy.isLinked(backups)) {
            throw new IOException("Refusing linked backup directory");
        }
        if (!Files.isDirectory(backups, LinkOption.NOFOLLOW_LINKS)) {
            return null;
        }
        Path txBackups = backups.resolve(id);
        if (PathsPolicy.isLinked(txBackups)) {
            throw new IOException("Refusing linked backup directory");
        }
        if (!Files.isDirectory(txBackups, LinkOption.NOFOLLOW_LINKS)) {
            return null;
        }
        return PathsPolicy.target(txBackups, relative, false);
    }

    public static Path stateFile(Path game, String scope) throws IOException {
        if (scope == null || !scope.matches("[0-9a-f]{64}")) {
            throw new IOException("Invalid server scope");
        }
        return PathsPolicy.internal(game, "state", scope + ".txt");
    }

    public static String acceptedRevision(Path game, String scope) throws IOException {
        Path file = stateFile(game, scope);
        if (!Files.exists(file, LinkOption.NOFOLLOW_LINKS)) {
            return "";
        }
        if (!Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS)) {
            throw new IOException("Invalid accepted revision");
        }
        long size = Files.size(file);
        if (size == 64) {
            String value = new String(Files.readAllBytes(file), StandardCharsets.US_ASCII);
            if (value.matches("[0-9a-f]{64}")) {
                return value;
            }
        }
        // Self-heal corrupt, truncated, or oversized receipt files so clients can re-review cleanly.
        Files.deleteIfExists(file);
        return "";
    }

    public static InstallTransaction prepare(Path game, String scope, DeliveryPlan plan) throws IOException {
        InstallTransaction tx = new InstallTransaction(UUID.randomUUID().toString(), scope, plan, acceptedRevision(game, scope));
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        DataOutputStream out = new DataOutputStream(bytes);
        out.writeInt(3);
        out.writeUTF(tx.id());
        out.writeUTF(scope);
        out.writeUTF(tx.previousRevision());
        byte[] manifest = plan.manifest().encode();
        out.writeInt(manifest.length);
        out.write(manifest);
        for (DeliveryPlan.Item item : plan.items()) {
            out.writeByte(item.unchanged() ? 2 : (item.existed() ? 1 : 0));
            if (item.existed() && !item.unchanged()) {
                requireOriginalFingerprint(item);
                out.writeLong(item.originalSize());
                out.writeUTF(item.originalHash());
            }
        }
        PathsPolicy.writeAtomic(tx.directory(game).resolve("pending.bin"), bytes.toByteArray());
        return tx;
    }

    public static InstallTransaction read(Path game, String id) throws IOException {
        if (id == null || !id.matches("[0-9a-f-]{36}")) {
            throw new IOException("Invalid transaction id");
        }
        Path file = PathsPolicy.internal(game, "staging", id, "pending.bin");
        if (Files.size(file) > Manifest.MAX_MANIFEST + 1024 + Manifest.MAX_ENTRIES * (1 + Long.BYTES + 2 + 64)) {
            throw new IOException("Invalid install plan size");
        }
        try (DataInputStream in = new DataInputStream(Files.newInputStream(file))) {
            int version = in.readInt();
            if (version < 1 || version > 3 || !id.equals(in.readUTF())) {
                throw new IOException("Invalid install plan");
            }
            String scope = in.readUTF();
            String previous = in.readUTF();
            int size = in.readInt();
            if (size < 0 || size > Manifest.MAX_MANIFEST) {
                throw new IOException("Invalid manifest size");
            }
            byte[] bytes = in.readNBytes(size);
            if (bytes.length != size) {
                throw new EOFException("Truncated install plan");
            }
            Manifest m = Manifest.decode(bytes);
            List<DeliveryPlan.Item> items = new ArrayList<>(m.entries().size());
            for (Manifest.Entry e : m.entries()) {
                if (version == 1) {
                    items.add(new DeliveryPlan.Item(e, in.readBoolean()));
                    continue;
                }
                int state = in.readUnsignedByte();
                if (state > 2) {
                    throw new IOException("Invalid install plan item state");
                }
                if (version == 3 && state == 1) {
                    DeliveryPlan.Item item = new DeliveryPlan.Item(e, true, false, in.readLong(), in.readUTF());
                    requireOriginalFingerprint(item);
                    items.add(item);
                } else {
                    items.add(new DeliveryPlan.Item(e, state != 0, state == 2));
                }
            }
            if (in.read() != -1) {
                throw new IOException("Trailing install plan data");
            }
            return new InstallTransaction(id, scope, new DeliveryPlan(m, items), previous);
        } catch (IllegalArgumentException e) {
            throw new IOException("Invalid install plan", e);
        }
    }

    public void validateDownloads(Path game) throws IOException {
        for (int i = 0; i < plan.items().size(); i++) {
            DeliveryPlan.Item item = plan.items().get(i);
            Manifest.Entry e = item.entry();
            if (item.unchanged() || e.action() != Manifest.Action.DELIVER
                    || matchesBoth(staged(game, i), e.size(), e.sha256(), e.sha512())) {
                continue;
            }
            throw new IOException("Incomplete or damaged download: " + e.path());
        }
    }

    public void apply(Path game) throws IOException {
        apply(game, i -> {});
    }

    interface Checkpoint {
        void applied(int count) throws IOException;
    }

    void apply(Path game, Checkpoint checkpoint) throws IOException {
        Path dir = directory(game);
        Path complete = dir.resolve("complete.txt");
        if (PathsPolicy.isLinked(complete)) {
            throw new IOException("Refusing linked completion marker");
        }
        Path journalFile = dir.resolve("journal.bin");
        if (Files.exists(complete, LinkOption.NOFOLLOW_LINKS)) {
            try {
                Files.deleteIfExists(journalFile);
            } catch (IOException ignored) {}
            return;
        }
        if (Files.exists(journalFile, LinkOption.NOFOLLOW_LINKS)) {
            rollback(game);
        }
        validateDownloads(game);
        // Pre-check all approved non-unchanged destinations before moving the first original.
        for (DeliveryPlan.Item item : plan.items()) {
            if (item.unchanged()) {
                continue;
            }
            requireReviewedTarget(PathsPolicy.target(game, item.entry().path(), false), item);
        }
        List<Intent> allIntents = new ArrayList<>(plan.items().size());
        for (int i = 0; i < plan.items().size(); i++) {
            DeliveryPlan.Item item = plan.items().get(i);
            allIntents.add(new Intent(i, item.existed(), item.existed() ? item.originalSize() : 0, item.originalHash()));
        }
        boolean journalWritten = false;
        try {
            for (int i = 0; i < plan.items().size(); i++) {
                DeliveryPlan.Item item = plan.items().get(i);
                Manifest.Entry e = item.entry();
                // Persist the complete WAL once right before the first non-hidden mutation.
                if (!item.hidden()) {
                    Path target = PathsPolicy.target(game, e.path(), true);
                    requireReviewedTarget(target, item);
                    if (!journalWritten) {
                        writeJournal(game, allIntents);
                        journalWritten = true;
                    }
                    if (item.existed()) {
                        PathsPolicy.moveNew(target, backup(game, e.path()));
                    }
                    if (e.action() == Manifest.Action.DELIVER) {
                        PathsPolicy.moveNew(staged(game, i), target);
                    }
                }
                checkpoint.applied(i + 1);
            }
            // A transaction with only no-ops (or zero entries) still needs recovery for its receipt.
            if (!journalWritten) {
                writeJournal(game, allIntents);
            }
            PathsPolicy.writeAtomic(stateFile(game, scope), plan.manifest().revision().getBytes(StandardCharsets.US_ASCII));
            PathsPolicy.writeAtomic(complete,
                    ("Applied. Reopen Minecraft with your normal launcher. Originals are retained in "
                            + PackRelayConstants.DATA_DIR + "/backups.\n").getBytes(StandardCharsets.UTF_8));
        } catch (IOException | RuntimeException e) {
            try {
                rollback(game);
            } catch (IOException recovery) {
                e.addSuppressed(recovery);
            }
            throw e;
        }
        try {
            Files.deleteIfExists(journalFile);
        } catch (IOException ignored) {}
    }

    private static void requireOriginalFingerprint(DeliveryPlan.Item item) throws IOException {
        if (item.originalSize() < 0) {
            throw new IOException("Review the server's files again before changing " + item.entry().path());
        }
    }

    private static void requireReviewedTarget(Path target, DeliveryPlan.Item item) throws IOException {
        if (item.existed()) {
            requireOriginalFingerprint(item);
            if (matches(target, item.originalSize(), item.originalHash())) {
                return;
            }
        } else if (Files.notExists(target, LinkOption.NOFOLLOW_LINKS)) {
            return;
        }
        throw new IOException("Destination changed after consent: " + item.entry().path());
    }

    private void writeJournal(Path game, List<Intent> intents) throws IOException {
        ByteArrayOutputStream b = new ByteArrayOutputStream();
        DataOutputStream out = new DataOutputStream(b);
        out.writeInt(1);
        out.writeInt(intents.size());
        for (Intent i : intents) {
            out.writeInt(i.index());
            out.writeBoolean(i.existed());
            out.writeLong(i.oldSize());
            out.writeUTF(i.oldHash());
        }
        PathsPolicy.writeAtomic(directory(game).resolve("journal.bin"), b.toByteArray());
    }

    public void rollback(Path game) throws IOException {
        Path dir = directory(game);
        if (Files.exists(dir.resolve("complete.txt"), LinkOption.NOFOLLOW_LINKS)) {
            throw new IOException("Completed installs require explicit manual restore from backups");
        }
        Path file = dir.resolve("journal.bin");
        if (!Files.exists(file, LinkOption.NOFOLLOW_LINKS)) {
            return;
        }
        if (PathsPolicy.isLinked(file) || !Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS) || Files.size(file) > Manifest.MAX_MANIFEST) {
            throw new IOException("Invalid recovery journal");
        }
        List<Intent> intents = new ArrayList<>();
        try (DataInputStream in = new DataInputStream(Files.newInputStream(file))) {
            if (in.readInt() != 1) {
                throw new IOException("Unsupported recovery journal");
            }
            int n = in.readInt();
            if (n < 0 || n > plan.items().size()) {
                throw new IOException("Invalid recovery count");
            }
            for (int i = 0; i < n; i++) {
                Intent intent = new Intent(in.readInt(), in.readBoolean(), in.readLong(), in.readUTF());
                if (intent.index() != i || intent.existed() != plan.items().get(i).existed() || intent.oldSize() < 0
                        || (intent.existed() && !intent.oldHash().matches("[0-9a-f]{64}"))) {
                    throw new IOException("Invalid recovery instruction");
                }
                intents.add(intent);
            }
            if (in.read() != -1) {
                throw new IOException("Trailing recovery data");
            }
        }
        Collections.reverse(intents);
        for (Intent intent : intents) {
            DeliveryPlan.Item item = plan.items().get(intent.index());
            if (item.hidden()) {
                continue;
            }
            Manifest.Entry e = item.entry();
            Path target = PathsPolicy.target(game, e.path(), false);
            Path backup = existingBackup(game, e.path());
            Path staged = staged(game, intent.index());
            if (backup != null && Files.exists(backup, LinkOption.NOFOLLOW_LINKS)) {
                if (!matches(backup, intent.oldSize(), intent.oldHash())) {
                    throw new IOException("Backup changed: " + e.path());
                }
                if (Files.exists(target, LinkOption.NOFOLLOW_LINKS)) {
                    if (e.action() != Manifest.Action.DELIVER
                            || !matches(target, e.size(), e.sha256())
                            || Files.exists(staged, LinkOption.NOFOLLOW_LINKS)) {
                        throw new IOException("Refusing to overwrite a changed file during recovery: " + e.path());
                    }
                    PathsPolicy.moveNew(target, staged);
                }
                PathsPolicy.moveNew(backup, PathsPolicy.target(game, e.path(), true));
            } else if (!intent.existed() && e.action() == Manifest.Action.DELIVER && Files.exists(target, LinkOption.NOFOLLOW_LINKS)) {
                if (!matches(target, e.size(), e.sha256()) || Files.exists(staged, LinkOption.NOFOLLOW_LINKS)) {
                    throw new IOException("New destination changed during recovery: " + e.path());
                }
                PathsPolicy.moveNew(target, staged);
            } else if (intent.existed() && !matches(target, intent.oldSize(), intent.oldHash())) {
                throw new IOException("Missing original and backup: " + e.path());
            }
        }
        if (previousRevision.isEmpty()) {
            Files.deleteIfExists(stateFile(game, scope));
        } else {
            PathsPolicy.writeAtomic(stateFile(game, scope), previousRevision.getBytes(StandardCharsets.US_ASCII));
        }
        Files.delete(file);
    }

    public static boolean matches(Path path, long size, String sha256) throws IOException {
        return !PathsPolicy.isLinked(path)
                && Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS)
                && Files.size(path) == size
                && Manifest.hash(path).equals(sha256);
    }

    public static boolean matchesBoth(Path path, long size, String sha256, String sha512) throws IOException {
        if (PathsPolicy.isLinked(path) || !Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS) || Files.size(path) != size) {
            return false;
        }
        Manifest.Digests digests = Manifest.hashBoth(path);
        return digests.sha256().equals(sha256) && digests.sha512().equals(sha512);
    }
}
