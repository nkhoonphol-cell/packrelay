package com.packrelay;

import com.packrelay.mixin.ClientLoginAccessor;
import com.packrelay.mixin.LoginDisconnectMixin;
import com.packrelay.mixin.LoginTimeoutMixin;
import com.packrelay.mixin.ServerLoginAccessor;
import com.packrelay.net.Wire;
import net.fabricmc.fabric.api.event.Event;
import net.fabricmc.fabric.api.event.EventFactory;
import org.junit.jupiter.api.Test;
import org.objectweb.asm.AnnotationVisitor;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import static org.junit.jupiter.api.Assertions.*;

/**
 * Verifies deterministic Fabric event phase ordering and SpongePowered Mixin priorities
 * so competing mods (AutoReconnect, FancyMenu, PacketFixer, login-check mods) cannot cut in front of PackRelay.
 */
class ModPriorityAndOrderingTest {

    @FunctionalInterface
    interface OrderedHook {
        void run(List<String> trace);
    }

    private static Event<OrderedHook> newEvent() {
        return EventFactory.createArrayBacked(OrderedHook.class, listeners -> trace -> {
            for (OrderedHook listener : listeners) {
                listener.run(trace);
            }
        });
    }

    @Test
    void earlyPhaseAlwaysRunsBeforeDefaultPhaseRegardlessOfModLoadOrder() {
        // Case A: competing mod initializes FIRST on DEFAULT_PHASE, PackRelay initializes SECOND
        Event<OrderedHook> otherFirst = newEvent();
        otherFirst.register(trace -> trace.add("other-mod-first"));
        Wire.registerEarly(otherFirst, trace -> trace.add("packrelay-early"));
        otherFirst.register(trace -> trace.add("other-mod-second"));

        List<String> traceA = new ArrayList<>();
        otherFirst.invoker().run(traceA);
        assertEquals(List.of("packrelay-early", "other-mod-first", "other-mod-second"), traceA);

        // Case B: PackRelay initializes FIRST, competing mods initialize AFTER
        Event<OrderedHook> packRelayFirst = newEvent();
        Wire.registerEarly(packRelayFirst, trace -> trace.add("packrelay-early"));
        packRelayFirst.register(trace -> trace.add("other-mod-a"));
        packRelayFirst.register(trace -> trace.add("other-mod-b"));

        List<String> traceB = new ArrayList<>();
        packRelayFirst.invoker().run(traceB);
        assertEquals(List.of("packrelay-early", "other-mod-a", "other-mod-b"), traceB);
    }

    @Test
    void latePhaseAlwaysRunsAfterDefaultPhaseRegardlessOfModLoadOrder() {
        // Case A: PackRelay registers LATE before other mods register on DEFAULT_PHASE
        Event<OrderedHook> packRelayFirst = newEvent();
        Wire.registerLate(packRelayFirst, trace -> trace.add("packrelay-late"));
        packRelayFirst.register(trace -> trace.add("other-mod-a"));
        packRelayFirst.register(trace -> trace.add("other-mod-b"));

        List<String> traceA = new ArrayList<>();
        packRelayFirst.invoker().run(traceA);
        assertEquals(List.of("other-mod-a", "other-mod-b", "packrelay-late"), traceA);

        // Case B: competing mod registers FIRST, PackRelay registers LATE afterwards
        Event<OrderedHook> otherFirst = newEvent();
        otherFirst.register(trace -> trace.add("other-mod-first"));
        Wire.registerLate(otherFirst, trace -> trace.add("packrelay-late"));

        List<String> traceB = new ArrayList<>();
        otherFirst.invoker().run(traceB);
        assertEquals(List.of("other-mod-first", "packrelay-late"), traceB);
    }

    @Test
    void mixinsDeclareEarlyPriorityAndAvoidModifyConstantConflicts() throws Exception {
        assertEquals(500, readMixinPriority(LoginTimeoutMixin.class),
                "LoginTimeoutMixin must run before default-priority (1000) login timeout hooks");
        assertEquals(500, readMixinPriority(LoginDisconnectMixin.class),
                "LoginDisconnectMixin must run before default-priority (1000) AutoReconnect / disconnect screen mods");

        // Ensure zero @ModifyConstant injectors in compiled bytecode across all mixins (avoids PacketFixer conflicts).
        for (Class<?> mixinClass : List.of(
                LoginTimeoutMixin.class,
                LoginDisconnectMixin.class,
                ServerLoginAccessor.class,
                ClientLoginAccessor.class)) {
            assertFalse(hasModifyConstant(mixinClass),
                    "Mixin " + mixinClass.getSimpleName() + " must not use @ModifyConstant");
        }

        // Verify packrelay.mixins.json declares all 4 mixins and defaultRequire=1.
        try (InputStream in = getClass().getClassLoader().getResourceAsStream("packrelay.mixins.json")) {
            assertNotNull(in, "packrelay.mixins.json must exist on classpath");
            String json = new String(in.readAllBytes(), StandardCharsets.UTF_8);
            assertTrue(json.contains("\"LoginTimeoutMixin\""));
            assertTrue(json.contains("\"ServerLoginAccessor\""));
            assertTrue(json.contains("\"ClientLoginAccessor\""));
            assertTrue(json.contains("\"LoginDisconnectMixin\""));
            assertTrue(json.contains("\"defaultRequire\": 1"));
        }
    }

    private static int readMixinPriority(Class<?> mixinClass) throws Exception {
        String resource = mixinClass.getName().replace('.', '/') + ".class";
        AtomicInteger priority = new AtomicInteger(1000);
        AtomicBoolean sawMixin = new AtomicBoolean(false);
        try (InputStream in = mixinClass.getClassLoader().getResourceAsStream(resource)) {
            assertNotNull(in, "Missing compiled bytecode for " + resource);
            new ClassReader(in).accept(new ClassVisitor(Opcodes.ASM9) {
                @Override
                public AnnotationVisitor visitAnnotation(String descriptor, boolean visible) {
                    if ("Lorg/spongepowered/asm/mixin/Mixin;".equals(descriptor)) {
                        sawMixin.set(true);
                        return new AnnotationVisitor(Opcodes.ASM9) {
                            @Override
                            public void visit(String name, Object value) {
                                if ("priority".equals(name) && value instanceof Integer p) {
                                    priority.set(p);
                                }
                            }
                        };
                    }
                    return null;
                }
            }, ClassReader.SKIP_CODE | ClassReader.SKIP_DEBUG | ClassReader.SKIP_FRAMES);
        }
        assertTrue(sawMixin.get(), "Expected @Mixin annotation in bytecode of " + mixinClass.getSimpleName());
        return priority.get();
    }

    private static boolean hasModifyConstant(Class<?> mixinClass) throws Exception {
        String resource = mixinClass.getName().replace('.', '/') + ".class";
        AtomicBoolean found = new AtomicBoolean(false);
        try (InputStream in = mixinClass.getClassLoader().getResourceAsStream(resource)) {
            assertNotNull(in, "Missing compiled bytecode for " + resource);
            new ClassReader(in).accept(new ClassVisitor(Opcodes.ASM9) {
                @Override
                public MethodVisitor visitMethod(int access, String name, String descriptor, String signature, String[] exceptions) {
                    return new MethodVisitor(Opcodes.ASM9) {
                        @Override
                        public AnnotationVisitor visitAnnotation(String desc, boolean visible) {
                            if ("Lorg/spongepowered/asm/mixin/injection/ModifyConstant;".equals(desc)) {
                                found.set(true);
                            }
                            return null;
                        }
                    };
                }
            }, ClassReader.SKIP_CODE | ClassReader.SKIP_DEBUG | ClassReader.SKIP_FRAMES);
        }
        return found.get();
    }

    @Test
    void pendingQueryIsSafeBeforeModInitialization() {
        assertFalse(PackRelay.pending(new Object()));
    }

    @Test
    void compiledBytecodeAndExpandedMetadataMatchTargetVersion() throws Exception {
        // Java 17 = classfile major 61 (<=1.20.4), Java 21 = classfile major 65 (>=1.20.5)
        //? if >=1.20.5 {
        /*int expectedMajor = 65;
        String expectedCompat = "\"JAVA_21\"";
        String expectedJavaDep = "\">=21\"";*/
        //?} else {
        int expectedMajor = 61;
        String expectedCompat = "\"JAVA_17\"";
        String expectedJavaDep = "\">=17\"";
        //?}

        for (Class<?> cls : List.of(PackRelay.class, com.packrelay.installer.ApplyMain.class)) {
            String resource = cls.getName().replace('.', '/') + ".class";
            try (InputStream in = cls.getClassLoader().getResourceAsStream(resource)) {
                assertNotNull(in, "Missing compiled bytecode for " + resource);
                byte[] header = in.readNBytes(8);
                assertEquals(8, header.length);
                int major = ((header[6] & 0xFF) << 8) | (header[7] & 0xFF);
                assertEquals(expectedMajor, major, "Unexpected classfile major version for " + cls.getName());
            }
        }

        try (InputStream in = getClass().getClassLoader().getResourceAsStream("fabric.mod.json")) {
            assertNotNull(in, "fabric.mod.json must exist on classpath");
            String modJson = new String(in.readAllBytes(), StandardCharsets.UTF_8);
            assertFalse(modJson.contains("${"), "Unexpanded placeholder in fabric.mod.json: " + modJson);
            assertTrue(modJson.contains(expectedJavaDep), "Expected Java dep " + expectedJavaDep + " in fabric.mod.json");
            assertFalse(modJson.contains("\"breaks\""), "fabric.mod.json must not declare external mod breaks");
        }

        assertEquals(java.util.Set.of("packrelay"), com.packrelay.server.PublisherConfig.BUILTIN_EXCLUDED_IDS);
        assertFalse(com.packrelay.security.ModrinthVerifier.DEFAULT_USER_AGENT.contains("1.20.1"));
        assertTrue(com.packrelay.security.ModrinthVerifier.DEFAULT_USER_AGENT.contains("github.com/nkhoonphol-cell/packrelay"));
        var customVerifier = com.packrelay.security.ModrinthVerifier.createDefault("IsZaelye/PackRelay/1.0.0+1.21.1 (https://github.com/nkhoonphol-cell/packrelay)");
        assertEquals("IsZaelye/PackRelay/1.0.0+1.21.1 (https://github.com/nkhoonphol-cell/packrelay)", customVerifier.userAgent());

        try (InputStream in = getClass().getClassLoader().getResourceAsStream("packrelay.mixins.json")) {
            assertNotNull(in, "packrelay.mixins.json must exist on classpath");
            String mixinJson = new String(in.readAllBytes(), StandardCharsets.UTF_8);
            assertFalse(mixinJson.contains("${"), "Unexpanded placeholder in packrelay.mixins.json: " + mixinJson);
            assertTrue(mixinJson.contains(expectedCompat), "Expected compatibilityLevel " + expectedCompat);
        }
    }
}
