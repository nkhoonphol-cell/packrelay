package com.packrelay.core;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

/** Inspects only the exact instructed paths for consent; never enumerates local mods. Pure JDK 17. */
public record DeliveryPlan(Manifest manifest, List<Item> items) {
    public record Item(Manifest.Entry entry, boolean existed, boolean unchanged, long originalSize, String originalHash) {
        public Item {
            if (unchanged && (!existed || entry.action() != Manifest.Action.DELIVER)) {
                throw new IllegalArgumentException("Only an existing delivered file can be unchanged");
            }
            if (originalSize < -1 || (originalSize == -1 ? !originalHash.isEmpty() : !existed || !originalHash.matches("[0-9a-f]{64}"))) {
                throw new IllegalArgumentException("Invalid original file fingerprint");
            }
        }

        public Item(Manifest.Entry entry, boolean existed, boolean unchanged) {
            this(entry, existed, unchanged, unchanged ? entry.size() : -1, unchanged ? entry.sha256() : "");
        }

        public Item(Manifest.Entry entry, boolean existed) {
            this(entry, existed, false);
        }

        /** Nothing to do for this entry: identical file already present, or a removal target already gone. */
        public boolean hidden() {
            return this.unchanged || (this.entry.action() == Manifest.Action.REMOVE_MOD && !this.existed);
        }

        /** True when this entry targets executable Java mods or KubeJS scripts. */
        public boolean isExecutableTarget() {
            String path = entry.path();
            return path.startsWith("mods/") || path.startsWith("kubejs/");
        }
    }

    public DeliveryPlan {
        items = List.copyOf(items);
    }

    /** Cheap sanity check for an existing receipt, limited strictly to exact offered paths. */
    public static boolean targetsMatchReceipt(Path game, Manifest manifest) throws IOException {
        for (Manifest.Entry entry : manifest.entries()) {
            Path target = PathsPolicy.target(game, entry.path(), false);
            if (entry.action() == Manifest.Action.REMOVE_MOD) {
                if (Files.exists(target, LinkOption.NOFOLLOW_LINKS)) {
                    return false;
                }
            } else if (!Files.isRegularFile(target, LinkOption.NOFOLLOW_LINKS) || Files.size(target) != entry.size()) {
                return false;
            }
        }
        return true;
    }

    public static DeliveryPlan review(Path game, Manifest manifest) throws IOException {
        List<Item> items = new ArrayList<>(manifest.entries().size());
        for (Manifest.Entry entry : manifest.entries()) {
            Path target = PathsPolicy.target(game, entry.path(), false);
            boolean exists = Files.exists(target, LinkOption.NOFOLLOW_LINKS);
            if (exists && !Files.isRegularFile(target, LinkOption.NOFOLLOW_LINKS)) {
                throw new IOException("Destination is not a regular file: " + entry.path());
            }
            long originalSize = exists ? Files.size(target) : -1;
            String originalHash = exists ? Manifest.hash(target) : "";
            boolean unchanged = entry.action() == Manifest.Action.DELIVER
                    && originalSize == entry.size()
                    && originalHash.equals(entry.sha256());
            items.add(new Item(entry, exists, unchanged, originalSize, originalHash));
        }
        return new DeliveryPlan(manifest, items);
    }

    public long replacements() {
        return items.stream().filter(i -> i.existed() && !i.unchanged() && i.entry().action() == Manifest.Action.DELIVER).count();
    }

    public long unchanged() {
        return items.stream().filter(Item::unchanged).count();
    }

    public long downloadBytes() {
        return downloads().stream().mapToLong(Manifest.Entry::size).sum();
    }

    public static long bytesToDownload(Manifest manifest, DeliveryPlan plan) {
        return plan != null ? plan.downloadBytes() : (manifest != null ? manifest.bytes() : 0L);
    }

    public boolean nothingToApply() {
        return downloads().isEmpty() && removals() == 0L;
    }

    public boolean hasExecutableEntries() {
        return items.stream().anyMatch(i -> !i.hidden() && i.isExecutableTarget());
    }

    public long removals() {
        return items.stream().filter(i -> i.existed() && i.entry().action() == Manifest.Action.REMOVE_MOD).count();
    }

    public long additions() {
        return items.stream().filter(i -> !i.existed() && i.entry().action() == Manifest.Action.DELIVER).count();
    }

    public List<Manifest.Entry> downloads() {
        return items.stream()
                .filter(i -> !i.unchanged() && i.entry().action() == Manifest.Action.DELIVER)
                .map(Item::entry)
                .toList();
    }
}
