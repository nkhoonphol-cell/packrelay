package com.packrelay.client;

import com.packrelay.core.Manifest;
import com.packrelay.core.PathsPolicy;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.List;
import java.util.jar.JarEntry;
import java.util.jar.JarOutputStream;

/** Builds and self-heals the deterministic, pure-JDK 17 post-exit helper JAR (packrelay/helper/apply-<sha256>.jar). */
public final class HelperJarBuilder {
    static final List<String> HELPER_CLASSES = List.of(
            "core/PackRelayConstants",
            "core/PathsPolicy",
            "core/Manifest",
            "core/Manifest$Action",
            "core/Manifest$Digests",
            "core/Manifest$Entry",
            "core/DeliveryPlan",
            "core/DeliveryPlan$Item",
            "core/InstallTransaction",
            "core/InstallTransaction$Intent",
            "core/InstallTransaction$Checkpoint",
            "installer/ApplyMain"
    );

    private HelperJarBuilder() {}

    public static Path buildOrVerify(Path game) throws IOException {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        try (JarOutputStream jar = new JarOutputStream(bytes)) {
            for (String name : HELPER_CLASSES) {
                String resource = "com/packrelay/" + name + ".class";
                try (InputStream in = HelperJarBuilder.class.getClassLoader().getResourceAsStream(resource)) {
                    if (in == null) {
                        throw new IOException("Missing installer class: " + name);
                    }
                    JarEntry entry = new JarEntry(resource);
                    entry.setTime(0);
                    jar.putNextEntry(entry);
                    in.transferTo(jar);
                    jar.closeEntry();
                }
            }
        }
        byte[] data = bytes.toByteArray();
        String expectedHash = Manifest.hash(data);
        Path path = PathsPolicy.internal(game, "helper", "apply-" + expectedHash + ".jar");
        if (PathsPolicy.isLinked(path)
                || (Files.exists(path, LinkOption.NOFOLLOW_LINKS) && !Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS))) {
            throw new IOException("Invalid local installer path");
        }
        if (!Files.exists(path, LinkOption.NOFOLLOW_LINKS) || !Manifest.hash(path).equals(expectedHash)) {
            PathsPolicy.writeAtomic(path, data);
        }
        return path;
    }
}
