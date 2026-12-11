package com.packrelay.core;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.*;

/** Canonical binary delivery manifest carrying dual SHA-256 + SHA-512 integrity hashes. Pure JDK 17. */
public record Manifest(String packId, String name, String releaseNotes, List<Entry> entries) {
    public static final int PROTOCOL = PackRelayConstants.PROTOCOL_VERSION;
    public static final int MAX_ENTRIES = PackRelayConstants.MAX_ENTRIES;
    public static final int MAX_MANIFEST = PackRelayConstants.MAX_MANIFEST;
    public static final int CHUNK_BYTES = PackRelayConstants.CHUNK_BYTES;
    public static final long MAX_FILE = PackRelayConstants.MAX_FILE;
    public static final long MAX_TOTAL = PackRelayConstants.MAX_TOTAL;

    public enum Action { DELIVER, REMOVE_MOD }

    public record Digests(String sha256, String sha512) {}

    public record Entry(Action action, String path, String name, String version, long size, String sha256, String sha512) {
        public Entry {
            Objects.requireNonNull(action);
            path = PathsPolicy.validate(path);
            name = label(name, 120, false);
            version = label(version, 100, true);
            if (sha256 == null || sha512 == null) {
                throw new IllegalArgumentException("Missing hash field");
            }
            if (action == Action.REMOVE_MOD) {
                if (!path.startsWith("mods/") || size != 0 || !sha256.isEmpty() || !sha512.isEmpty()) {
                    throw new IllegalArgumentException("Invalid named mod removal");
                }
            } else if (size < 0 || size > MAX_FILE
                    || !sha256.matches("[0-9a-f]{64}")
                    || !sha512.matches("[0-9a-f]{128}")) {
                throw new IllegalArgumentException("Invalid delivery file");
            }
        }
    }

    public Manifest {
        if (packId == null || !packId.matches("[a-zA-Z0-9_-]{1,64}")) {
            throw new IllegalArgumentException("Invalid pack id");
        }
        name = label(name, 80, false);
        releaseNotes = label(releaseNotes, 1200, true);
        if (entries == null || entries.size() > MAX_ENTRIES) {
            throw new IllegalArgumentException("Too many files");
        }
        entries = entries.stream().sorted(Comparator.comparing(Entry::path)).toList();
        Set<String> paths = new HashSet<>();
        long total = 0;
        for (Entry e : entries) {
            if (!paths.add(e.path().toLowerCase(Locale.ROOT))) {
                throw new IllegalArgumentException("Conflicting file path: " + e.path());
            }
            total = Math.addExact(total, e.size());
            if (total > MAX_TOTAL) {
                throw new IllegalArgumentException("Delivery exceeds 2 GiB");
            }
        }
    }

    public byte[] encode() {
        try {
            ByteArrayOutputStream bytes = new ByteArrayOutputStream();
            DataOutputStream out = new DataOutputStream(bytes);
            out.writeInt(PROTOCOL);
            out.writeUTF(packId);
            out.writeUTF(name);
            out.writeUTF(releaseNotes);
            out.writeInt(entries.size());
            for (Entry e : entries) {
                writeEntry(out, e);
            }
            out.flush();
            if (bytes.size() > MAX_MANIFEST) {
                throw new IllegalArgumentException("Manifest exceeds limit");
            }
            return bytes.toByteArray();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    public static Manifest decode(byte[] bytes) throws IOException {
        if (bytes == null || bytes.length > MAX_MANIFEST) {
            throw new IOException("Manifest exceeds limit");
        }
        try (DataInputStream in = new DataInputStream(new ByteArrayInputStream(bytes))) {
            if (in.readInt() != PROTOCOL) {
                throw new IOException("Incompatible PackRelay protocol");
            }
            String id = in.readUTF();
            String name = in.readUTF();
            String notes = in.readUTF();
            int n = in.readInt();
            if (n < 0 || n > MAX_ENTRIES) {
                throw new IOException("Invalid file count");
            }
            List<Entry> entries = new ArrayList<>(n);
            for (int i = 0; i < n; i++) {
                entries.add(readEntry(in));
            }
            if (in.read() != -1) {
                throw new IOException("Trailing manifest data");
            }
            return new Manifest(id, name, notes, entries);
        } catch (IllegalArgumentException | NullPointerException | ArithmeticException e) {
            throw new IOException("Invalid manifest", e);
        }
    }

    public static void writeEntry(DataOutput out, Entry e) throws IOException {
        out.writeByte(e.action().ordinal());
        out.writeUTF(e.path());
        out.writeUTF(e.name());
        out.writeUTF(e.version());
        out.writeLong(e.size());
        out.writeUTF(e.sha256());
        out.writeUTF(e.sha512());
    }

    public static Entry readEntry(DataInput in) throws IOException {
        int kind = in.readUnsignedByte();
        if (kind >= Action.values().length) {
            throw new IOException("Unknown file action");
        }
        return new Entry(
                Action.values()[kind],
                in.readUTF(),
                in.readUTF(),
                in.readUTF(),
                in.readLong(),
                in.readUTF(),
                in.readUTF()
        );
    }

    public long bytes() {
        return entries.stream().mapToLong(Entry::size).sum();
    }

    public String revision() {
        return hash(encode());
    }

    public static String scope(String address, String id) {
        return hash((address.toLowerCase(Locale.ROOT) + "\n" + id).getBytes(StandardCharsets.UTF_8));
    }

    public static String label(String s, int max, boolean empty) {
        if (s == null || (!empty && s.isBlank()) || s.length() > max
                || s.chars().anyMatch(c -> Character.isISOControl(c) || c == '\u00a7')) {
            throw new IllegalArgumentException("Invalid display text");
        }
        return s;
    }

    public static MessageDigest digest() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new AssertionError(e);
        }
    }

    public static MessageDigest digest512() {
        try {
            return MessageDigest.getInstance("SHA-512");
        } catch (NoSuchAlgorithmException e) {
            throw new AssertionError(e);
        }
    }

    public static String hash(byte[] bytes) {
        return HexFormat.of().formatHex(digest().digest(bytes));
    }

    public static String hash512(byte[] bytes) {
        return HexFormat.of().formatHex(digest512().digest(bytes));
    }

    public static String hash(Path file) throws IOException {
        MessageDigest d = digest();
        byte[] buffer = new byte[64 * 1024];
        try (InputStream in = Files.newInputStream(file)) {
            int n;
            while ((n = in.read(buffer)) != -1) {
                d.update(buffer, 0, n);
            }
        }
        return HexFormat.of().formatHex(d.digest());
    }

    public static Digests hashBoth(Path file) throws IOException {
        MessageDigest d256 = digest();
        MessageDigest d512 = digest512();
        byte[] buffer = new byte[64 * 1024];
        try (InputStream in = Files.newInputStream(file)) {
            int n;
            while ((n = in.read(buffer)) != -1) {
                d256.update(buffer, 0, n);
                d512.update(buffer, 0, n);
            }
        }
        HexFormat hex = HexFormat.of();
        return new Digests(hex.formatHex(d256.digest()), hex.formatHex(d512.digest()));
    }
}
