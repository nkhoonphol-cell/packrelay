package com.packrelay.core;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.*;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.Locale;
import java.util.Set;
import java.util.UUID;

/** Strict path sandboxing, link/junction guards, disk-space checks, and atomic moves. Pure JDK 17. */
public final class PathsPolicy {
    public static final Set<String> ROOTS = Set.of("mods", "resourcepacks", "resources", "shaderpacks", "kubejs");

    private PathsPolicy() {}

    public static String validate(String value) {
        if (value == null || value.length() > 240 || value.indexOf('\\') >= 0) {
            throw new IllegalArgumentException("Invalid file path");
        }
        String[] parts = value.split("/", -1);
        if (parts.length < 2 || !ROOTS.contains(parts[0])) {
            throw new IllegalArgumentException("File is outside the delivery folders");
        }
        for (String part : parts) {
            if (part.isBlank() || part.startsWith(".") || part.endsWith(".") || part.endsWith(" ") || part.length() > 180
                    || part.chars().anyMatch(c -> Character.isISOControl(c) || c == '\u00a7' || "\\:*?\"<>|".indexOf(c) >= 0)) {
                throw new IllegalArgumentException("Unsafe file path");
            }
            String stem = part.split("\\.", 2)[0].stripTrailing().toUpperCase(Locale.ROOT);
            if (stem.matches("CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9]")) {
                throw new IllegalArgumentException("Reserved file path");
            }
        }
        if (parts[0].equals("mods") && (parts.length != 2 || !parts[1].toLowerCase(Locale.ROOT).endsWith(".jar"))) {
            throw new IllegalArgumentException("Only top-level JAR files belong in mods");
        }
        return value;
    }

    /** Returns true for POSIX symlinks and Windows NTFS Directory Junctions / reparse points. */
    public static boolean isLinked(Path path) throws IOException {
        if (Files.isSymbolicLink(path)) {
            return true;
        }
        try {
            BasicFileAttributes attrs = Files.readAttributes(path, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
            return attrs.isSymbolicLink() || attrs.isOther();
        } catch (NoSuchFileException e) {
            return false;
        }
    }

    public static Path gameRoot(Path game) throws IOException {
        if (isLinked(game)) {
            throw new IOException("Refusing a linked game directory");
        }
        return game.toRealPath();
    }

    public static Path target(Path game, String relative, boolean createParents) throws IOException {
        try {
            validate(relative);
        } catch (IllegalArgumentException e) {
            throw new IOException(e.getMessage(), e);
        }
        return resolve(gameRoot(game), relative.split("/"), createParents);
    }

    public static Path internal(Path game, String... parts) throws IOException {
        String[] all = new String[parts.length + 1];
        all[0] = PackRelayConstants.DATA_DIR;
        for (int i = 0; i < parts.length; i++) {
            if (parts[i] == null || !parts[i].matches("[a-zA-Z0-9_.-]+") || parts[i].equals(".") || parts[i].equals("..")) {
                throw new IOException("Invalid internal path");
            }
            all[i + 1] = parts[i];
        }
        return resolve(gameRoot(game), all, true);
    }

    public static Path directory(Path game, String... parts) throws IOException {
        Path path = internal(game, parts);
        if (!Files.exists(path, LinkOption.NOFOLLOW_LINKS)) {
            Files.createDirectory(path);
        }
        if (!Files.isDirectory(path, LinkOption.NOFOLLOW_LINKS) || isLinked(path)) {
            throw new IOException("Not an internal directory");
        }
        return path;
    }

    /** Pre-checks usable disk space on the nearest existing ancestor FileStore. */
    public static void requireUsableSpace(Path path, long requiredBytes) throws IOException {
        if (requiredBytes <= 0) {
            return;
        }
        Path probe = path.toAbsolutePath().normalize();
        while (probe != null && !Files.exists(probe, LinkOption.NOFOLLOW_LINKS)) {
            probe = probe.getParent();
        }
        if (probe == null) {
            return;
        }
        long usable;
        try {
            usable = Files.getFileStore(probe).getUsableSpace();
        } catch (UnsupportedOperationException ignored) {
            return;
        }
        if (usable < requiredBytes) {
            throw new IOException("Not enough free disk space (" + formatBytes(usable)
                    + " available, need at least " + formatBytes(requiredBytes) + ")");
        }
    }

    private static String formatBytes(long bytes) {
        if (bytes >= 1024L * 1024 * 1024) {
            return String.format(Locale.ROOT, "%.2f GiB", bytes / (1024.0 * 1024 * 1024));
        }
        if (bytes >= 1024L * 1024) {
            return String.format(Locale.ROOT, "%.1f MiB", bytes / (1024.0 * 1024));
        }
        if (bytes >= 1024L) {
            return String.format(Locale.ROOT, "%.1f KiB", bytes / 1024.0);
        }
        return bytes + " B";
    }

    private static Path resolve(Path root, String[] parts, boolean createParents) throws IOException {
        Path p = root;
        for (int i = 0; i < parts.length; i++) {
            p = p.resolve(parts[i]);
            if (isLinked(p)) {
                throw new IOException("Refusing symbolic links or junctions: " + parts[i]);
            }
            if (i < parts.length - 1) {
                if (!Files.exists(p, LinkOption.NOFOLLOW_LINKS)) {
                    if (!createParents) {
                        return root.resolve(String.join("/", parts));
                    }
                    Files.createDirectory(p);
                }
                if (!Files.isDirectory(p, LinkOption.NOFOLLOW_LINKS)) {
                    throw new IOException("Parent path is not a directory: " + parts[i]);
                }
                if (!p.toRealPath().startsWith(root)) {
                    throw new IOException("Path leaves game directory");
                }
            } else if (Files.exists(p, LinkOption.NOFOLLOW_LINKS) && !p.toRealPath().startsWith(root)) {
                throw new IOException("Path leaves game directory");
            }
        }
        return p;
    }

    public static void writeAtomic(Path file, byte[] data) throws IOException {
        if (isLinked(file)) {
            throw new IOException("Refusing linked metadata");
        }
        Path temp = file.resolveSibling(file.getFileName() + "." + UUID.randomUUID() + ".tmp");
        try {
            try (FileChannel out = FileChannel.open(temp, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE)) {
                ByteBuffer bytes = ByteBuffer.wrap(data);
                while (bytes.hasRemaining()) {
                    out.write(bytes);
                }
                out.force(true);
            }
            moveReplace(temp, file);
        } finally {
            Files.deleteIfExists(temp);
        }
    }

    public static void moveReplace(Path from, Path to) throws IOException {
        if (isLinked(from) || isLinked(to)) {
            throw new IOException("Refusing linked destination");
        }
        for (long delay = 50; ; delay *= 2) {
            try {
                try {
                    Files.move(from, to, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
                } catch (AtomicMoveNotSupportedException e) {
                    Files.move(from, to, StandardCopyOption.REPLACE_EXISTING);
                }
                return;
            } catch (FileSystemException e) {
                waitForWindowsMove(to, delay, e);
            }
        }
    }

    public static void moveNew(Path from, Path to) throws IOException {
        for (long delay = 50; ; delay *= 2) {
            if (isLinked(from) || Files.exists(to, LinkOption.NOFOLLOW_LINKS)) {
                throw new IOException("Destination already exists");
            }
            try {
                // Do not replace an unrelated destination that appears while retrying.
                Files.move(from, to);
                return;
            } catch (FileSystemException e) {
                waitForWindowsMove(from, delay, e);
            }
        }
    }

    private static void waitForWindowsMove(Path path, long delay, FileSystemException error) throws FileSystemException {
        // Windows sharing violations can be reported as a plain FileSystemException.
        if (!"\\".equals(path.getFileSystem().getSeparator()) || delay > 800
                || (error.getClass() != FileSystemException.class && !(error instanceof AccessDeniedException))) {
            throw error;
        }
        try {
            Thread.sleep(delay);
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            error.addSuppressed(interrupted);
            throw error;
        }
    }
}
