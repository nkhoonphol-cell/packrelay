package com.packrelay.core;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import static org.junit.jupiter.api.Assertions.*;

class ManifestTest {
    private Manifest.Entry file(String path) {
        byte[] data = new byte[]{1, 2, 3};
        return new Manifest.Entry(
                Manifest.Action.DELIVER, path, "Example", "1",
                data.length, Manifest.hash(data), Manifest.hash512(data));
    }

    @Test
    void manifestRoundTripAndStableOrderingWithDualHashes() throws Exception {
        Manifest a = new Manifest("pack", "Test pack", "Release one", List.of(file("mods/b.jar"), file("mods/a.jar")));
        Manifest b = new Manifest("pack", "Test pack", "Release one", List.of(file("mods/a.jar"), file("mods/b.jar")));
        assertEquals(a, Manifest.decode(a.encode()));
        assertEquals(a.revision(), b.revision());
        assertEquals(128, a.entries().get(0).sha512().length());
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "../mods/a.jar", "mods/../a.jar", "mods/a.jar:stream", "C:/mods/a.jar", "mods\\a.jar",
            "mods/CON.jar", "mods/CON .jar", "resources/NUL   .txt", "resources/COM1 .cfg",
            "resources/LPT9  .png", "mods/a.jar ", "mods/.hidden.jar", "mods/sub/a.jar",
            "config/server.properties", "mods/a.txt", "resources//a.png", "resources/x./a.png", "resources/NUL.png"
    })
    void rejectsUnsafeOrOutOfScopePath(String path) {
        assertThrows(IllegalArgumentException.class, () -> file(path));
    }

    @Test
    void rejectsCaseFoldCollisions() {
        assertThrows(IllegalArgumentException.class,
                () -> new Manifest("p", "P", "", List.of(file("mods/a.jar"), file("mods/A.jar"))));
    }

    @Test
    void allowsValidKubeJsScriptPath() {
        assertDoesNotThrow(() -> file("kubejs/client_scripts/custom_tooltips.js"));
    }

    @Test
    void cannotDeliverAndRemoveSamePath() {
        var remove = new Manifest.Entry(Manifest.Action.REMOVE_MOD, "mods/a.jar", "Old", "", 0, "", "");
        assertThrows(IllegalArgumentException.class, () -> new Manifest("p", "P", "", List.of(file("mods/a.jar"), remove)));
    }

    @Test
    void removalsOnlyAllowNamedModsWithoutHashes() {
        assertThrows(IllegalArgumentException.class,
                () -> new Manifest.Entry(Manifest.Action.REMOVE_MOD, "resourcepacks/a.zip", "A", "", 0, "", ""));
        assertThrows(IllegalArgumentException.class,
                () -> new Manifest.Entry(Manifest.Action.REMOVE_MOD, "mods/a.jar", "A", "", 3, Manifest.hash(new byte[3]), Manifest.hash512(new byte[3])));
        assertThrows(IllegalArgumentException.class,
                () -> new Manifest.Entry(Manifest.Action.REMOVE_MOD, "mods/a.jar", "A", "", 0, "", "a".repeat(128)));
    }

    @Test
    void rejectsInvalidSha512OnDeliverEntry() {
        assertThrows(IllegalArgumentException.class,
                () -> new Manifest.Entry(Manifest.Action.DELIVER, "mods/a.jar", "A", "1", 3, "a".repeat(64), "short"));
    }

    @Test
    void rejectsFormattingAndControlCharacters() {
        assertThrows(IllegalArgumentException.class, () -> new Manifest("p", "Bad\u00a7cName", "", List.of()));
        assertThrows(IllegalArgumentException.class, () -> file("resources/a\nb.txt"));
    }

    @Test
    void rejectsTrailingAndTruncatedWireData() throws Exception {
        byte[] good = new Manifest("p", "P", "", List.of(file("mods/a.jar"))).encode();
        assertThrows(IOException.class, () -> Manifest.decode(Arrays.copyOf(good, good.length - 1)));
        assertThrows(IOException.class, () -> Manifest.decode(Arrays.copyOf(good, good.length + 1)));
    }

    @Test
    void rejectsUnknownProtocol() throws Exception {
        byte[] b = new Manifest("p", "P", "", List.of()).encode();
        b[3] = 99;
        assertThrows(IOException.class, () -> Manifest.decode(b));
    }

    @Test
    void boundsTotalDeliveryBeforeAllocatingPayloads() {
        List<Manifest.Entry> list = new ArrayList<>();
        for (int i = 0; i < 9; i++) {
            list.add(new Manifest.Entry(Manifest.Action.DELIVER, "resourcepacks/" + i + ".zip", "Pack", "",
                    Manifest.MAX_FILE, "a".repeat(64), "b".repeat(128)));
        }
        assertThrows(IllegalArgumentException.class, () -> new Manifest("p", "P", "", list));
    }

    @Test
    void receiptScopeSeparatesServers() {
        assertNotEquals(Manifest.scope("one:25565", "p"), Manifest.scope("two:25565", "p"));
        assertEquals(Manifest.scope("ONE:25565", "p"), Manifest.scope("one:25565", "p"));
    }

    @Test
    void reportsAccurateErrorWhenParentIsNotADirectory(@TempDir Path game) throws Exception {
        Files.writeString(game.resolve("resources"), "not a directory");
        IOException error = assertThrows(IOException.class, () -> PathsPolicy.target(game, "resources/file.txt", true));
        assertTrue(error.getMessage().contains("Parent path is not a directory"), () -> "Unexpected message: " + error.getMessage());
    }

    @Test
    void diskSpacePreCheckRejectsImpossiblyLargeRequirement(@TempDir Path game) {
        IOException err = assertThrows(IOException.class, () -> PathsPolicy.requireUsableSpace(game, Long.MAX_VALUE));
        assertTrue(err.getMessage().contains("Not enough free disk space"));
        assertDoesNotThrow(() -> PathsPolicy.requireUsableSpace(game, 1024));
    }
}
