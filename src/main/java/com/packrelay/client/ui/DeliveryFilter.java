package com.packrelay.client.ui;

import com.packrelay.core.DeliveryPlan;
import com.packrelay.core.Manifest;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;

/** Groups and filters offered instructions only; never reads client filesystem contents. */
public final class DeliveryFilter {
    public enum Category {
        ALL("All files", ""),
        MODS("Mods", "mods/"),
        PACKS("Packs", "resourcepacks/"),
        RESOURCES("Resources", "resources/"),
        SHADERS("Shaders", "shaderpacks/"),
        KUBEJS("KubeJS", "kubejs/");

        public final String label;
        public final String prefix;

        Category(String label, String prefix) {
            this.label = label;
            this.prefix = prefix;
        }
    }

    private DeliveryFilter() {}

    public static List<DeliveryPlan.Item> select(DeliveryPlan plan, Category category, String search) {
        String needle = search == null ? "" : search.strip().toLowerCase(Locale.ROOT);
        return plan.items().stream()
                .filter(i -> !i.hidden())
                .filter(i -> i.entry().path().startsWith(category.prefix))
                .filter(i -> {
                    Manifest.Entry e = i.entry();
                    String action = e.action() == Manifest.Action.REMOVE_MOD ? "remove" : i.existed() ? "replace" : "new";
                    return (e.name() + " " + e.path() + " " + e.version() + " " + action)
                            .toLowerCase(Locale.ROOT)
                            .contains(needle);
                })
                .sorted(Comparator.comparing((DeliveryPlan.Item i) -> i.entry().path().split("/", 2)[0])
                        .thenComparing(i -> i.entry().name(), String.CASE_INSENSITIVE_ORDER)
                        .thenComparing(i -> i.entry().path()))
                .toList();
    }

    public static long count(DeliveryPlan plan, Category category) {
        return plan.items().stream()
                .filter(i -> !i.hidden())
                .filter(i -> i.entry().path().startsWith(category.prefix))
                .count();
    }
}
