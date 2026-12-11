package com.packrelay.client;

import com.packrelay.client.ui.DeliveryFilter;
import com.packrelay.client.ui.DeliveryFilter.Category;
import com.packrelay.core.DeliveryPlan;
import com.packrelay.core.Manifest;
import org.junit.jupiter.api.Test;
import java.util.ArrayList;
import java.util.List;
import static org.junit.jupiter.api.Assertions.*;

class DeliveryFilterTest {
    private DeliveryPlan plan() {
        var entries = List.of(
                new Manifest.Entry(Manifest.Action.DELIVER, "mods/beta.jar", "Beta", "2.5", 1, "a".repeat(64), "1".repeat(128)),
                new Manifest.Entry(Manifest.Action.DELIVER, "resourcepacks/fall.zip", "Fall Colors", "1.0", 1, "b".repeat(64), "2".repeat(128)),
                new Manifest.Entry(Manifest.Action.REMOVE_MOD, "mods/old.jar", "Old mod", "", 0, "", ""),
                new Manifest.Entry(Manifest.Action.DELIVER, "resources/help.txt", "Help", "", 1, "c".repeat(64), "3".repeat(128)),
                new Manifest.Entry(Manifest.Action.DELIVER, "kubejs/client_scripts/custom.js", "custom.js", "", 1, "d".repeat(64), "4".repeat(128)));
        Manifest m = new Manifest("p", "Test", "", entries);
        return new DeliveryPlan(m, m.entries().stream().map(e -> new DeliveryPlan.Item(e, e.path().startsWith("mods/"))).toList());
    }

    @Test
    void categoriesAndSearchFilterAccurately() {
        assertEquals(5, DeliveryFilter.count(plan(), Category.ALL));
        assertEquals(2, DeliveryFilter.count(plan(), Category.MODS));
        assertEquals(1, DeliveryFilter.count(plan(), Category.KUBEJS));
        assertEquals("Beta", DeliveryFilter.select(plan(), Category.ALL, "  BETA ").get(0).entry().name());
        assertEquals(1, DeliveryFilter.select(plan(), Category.ALL, "2.5").size());
        assertEquals(1, DeliveryFilter.select(plan(), Category.ALL, "resourcepacks/fall").size());
        assertEquals("mods/old.jar", DeliveryFilter.select(plan(), Category.ALL, "remove").get(0).entry().path());
        assertTrue(DeliveryFilter.select(plan(), Category.MODS, "Fall").isEmpty());
        assertEquals(1, DeliveryFilter.select(plan(), Category.PACKS, "Fall").size());
        assertTrue(DeliveryFilter.select(plan(), Category.SHADERS, "").isEmpty());
    }

    @Test
    void handlesLargeOfferedListAndExcludesHiddenItems() {
        List<Manifest.Entry> entries = new ArrayList<>();
        for (int i = 0; i < 1500; i++) {
            entries.add(new Manifest.Entry(Manifest.Action.DELIVER, "mods/mod-" + i + ".jar", "Mod " + i, "1", 1, "a".repeat(64), "b".repeat(128)));
        }
        Manifest m = new Manifest("p", "Large", "", entries);
        DeliveryPlan p = new DeliveryPlan(m, m.entries().stream().map(e -> new DeliveryPlan.Item(e, false)).toList());
        assertEquals(1500, DeliveryFilter.select(p, Category.MODS, "").size());
        assertEquals(1, DeliveryFilter.select(p, Category.MODS, "mods/mod-1499.jar").size());

        var e1 = new Manifest.Entry(Manifest.Action.DELIVER, "mods/unchanged.jar", "Unchanged", "1.0", 1, "a".repeat(64), "1".repeat(128));
        var e2 = new Manifest.Entry(Manifest.Action.REMOVE_MOD, "mods/already_gone.jar", "Gone", "", 0, "", "");
        var e3 = new Manifest.Entry(Manifest.Action.DELIVER, "mods/new.jar", "New", "1.0", 1, "b".repeat(64), "2".repeat(128));
        Manifest m2 = new Manifest("p", "FilterTest", "", List.of(e1, e2, e3));
        DeliveryPlan p2 = new DeliveryPlan(m2, List.of(
                new DeliveryPlan.Item(e1, true, true),
                new DeliveryPlan.Item(e2, false, false),
                new DeliveryPlan.Item(e3, false, false)));
        assertEquals(1, DeliveryFilter.count(p2, Category.MODS));
        assertEquals("mods/new.jar", DeliveryFilter.select(p2, Category.MODS, "").get(0).entry().path());
    }
}
