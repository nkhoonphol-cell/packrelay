package com.packrelay.client;

import com.packrelay.client.ui.DeliveryScreen;
import com.packrelay.core.DeliveryPlan;
import com.packrelay.core.Manifest;
import com.packrelay.security.ModrinthVerifier;
import com.packrelay.security.ServerIdentity;
import org.junit.jupiter.api.Test;
import java.net.URI;
import java.util.List;
import java.util.Map;
import static org.junit.jupiter.api.Assertions.*;

class DeliveryScreenLayoutTest {
    @Test
    void compactAndStandardLayoutsMaintainPositiveScissorAndNonOverlappingBounds() {
        int[][] viewports = {
                {320, 180}, // 1280x720 @ guiScale:4
                {320, 204},
                {427, 240},
                {480, 270},
                {550, 350},
                {854, 480}
        };
        for (int[] vp : viewports) {
            int w = vp[0], h = vp[1];
            DeliveryScreen.Layout layout = DeliveryScreen.computeLayout(w, h);
            assertEquals(h <= 240, layout.compact(), "compact mismatch at " + w + "x" + h);
            assertTrue(layout.rows() >= 1, "rows < 1 at " + w + "x" + h);
            assertTrue(layout.listBottom() - layout.rowTop() >= layout.rowHeight(),
                    "scissor too small at " + w + "x" + h + ": " + (layout.listBottom() - layout.rowTop()));
            assertTrue(layout.tabY() + layout.tabHeight() <= layout.rowTop(), "tabs overlap rows at " + w + "x" + h);
            assertTrue(layout.listBottom() <= layout.bodyBottom(), "list overflows body at " + w + "x" + h);
            assertTrue(layout.bodyBottom() <= layout.progressY(), "body overlaps progress bar at " + w + "x" + h);
            assertTrue(layout.progressY() + layout.progressHeight() <= layout.consentY(), "progress overlaps consent at " + w + "x" + h);
            assertTrue(layout.consentY() + 20 <= layout.buttonY(), "consent overlaps buttons at " + w + "x" + h);
            assertTrue(layout.buttonY() + layout.buttonHeight() <= h, "buttons overflow bottom at " + w + "x" + h);
            assertTrue(layout.cancelWidth() + layout.strictWidth() + layout.mainWidth() + 12 <= layout.panelWidth(),
                    "buttons overlap horizontally at " + w + "x" + h);
        }
    }

    @Test
    void trustBadgesWarningBannersAndApprovalGatesWorkCorrectly() {
        var modEntry = new Manifest.Entry(Manifest.Action.DELIVER, "mods/a.jar", "Mod A", "1.0", 2048, "a".repeat(64), "b".repeat(128));
        var dataEntry = new Manifest.Entry(Manifest.Action.DELIVER, "resourcepacks/p.zip", "Pack", "1.0", 1024, "c".repeat(64), "d".repeat(128));
        var removeEntry = new Manifest.Entry(Manifest.Action.REMOVE_MOD, "mods/old.jar", "Old Mod", "", 0, "", "");

        var verified = ModrinthVerifier.VerificationResult.verified("p1", "v1", URI.create("https://cdn.modrinth.com/data/a.jar"));
        var unverified = ModrinthVerifier.VerificationResult.unverified("Not found on Modrinth");
        var data = ModrinthVerifier.VerificationResult.data();

        assertEquals("[VERIFIED]", DeliveryScreen.trustBadgeText(verified, modEntry));
        assertEquals("[UNVERIFIED CODE]", DeliveryScreen.trustBadgeText(unverified, modEntry));
        assertEquals("[DATA]", DeliveryScreen.trustBadgeText(data, dataEntry));
        assertEquals("[REMOVE]", DeliveryScreen.trustBadgeText(null, removeEntry));

        // REMOVE_MOD tooltip displays originalSize rather than 0 B
        var removeItem = new DeliveryPlan.Item(removeEntry, true, false, 1536, "a".repeat(64));
        String removeTip = DeliveryScreen.tooltipDetail(removeItem, null);
        assertTrue(removeTip.contains("1.5 KiB"));
        assertFalse(removeTip.contains("0 B"));

        // Warning banners: MITM > Strict Blocked > ACE Warning
        Manifest m = new Manifest("pack", "Server", "", List.of(modEntry));
        DeliveryPlan plan = new DeliveryPlan(m, List.of(new DeliveryPlan.Item(modEntry, false)));
        var matched = new ServerIdentity.TrustCheck(ServerIdentity.TrustStatus.MATCHED, "a:25565", "AA:BB", "AA:BB");
        var mismatch = new ServerIdentity.TrustCheck(ServerIdentity.TrustStatus.MISMATCH, "a:25565", "CC:DD", "AA:BB");

        assertTrue(DeliveryScreen.warningBannerText(mismatch, plan, false).contains("MITM WARNING"));
        assertTrue(DeliveryScreen.warningBannerText(matched, plan, true).contains("STRICT MODE"));
        assertTrue(DeliveryScreen.warningBannerText(matched, plan, false).contains("SECURITY WARNING"));

        // Approval gate enforces retrust on MISMATCH and blocks when Strict Mode active on unverified code
        assertFalse(DeliveryScreen.canApprove(DeliverySession.Phase.REVIEW, true, false, mismatch, false));
        assertTrue(DeliveryScreen.canApprove(DeliverySession.Phase.REVIEW, true, true, mismatch, false));
        assertFalse(DeliveryScreen.canApprove(DeliverySession.Phase.REVIEW, true, true, matched, true));
        assertTrue(DeliveryScreen.canApprove(DeliverySession.Phase.REVIEW, true, false, matched, false));

        // Compact header always retains Ed25519 fingerprint even when warning banner occupies line 2
        assertTrue(DeliveryScreen.compactTopRightText("play.example.org", mismatch).startsWith("CHANGED "));
        assertTrue(DeliveryScreen.compactTopRightText("play.example.org", matched).startsWith("KEY "));
        assertTrue(DeliveryScreen.consentLabel(true).length() < DeliveryScreen.consentLabel(false).length());
        assertTrue(DeliveryScreen.retrustLabel(true).length() < DeliveryScreen.retrustLabel(false).length());

        // nothingToApply review notice must not falsely claim a restart is required
        DeliveryPlan emptyPlan = new DeliveryPlan(new Manifest("p", "S", "", List.of()), List.of());
        assertTrue(DeliveryScreen.reviewNoticeLine(emptyPlan, false).contains("join immediately"));
        assertTrue(DeliveryScreen.reviewNoticeLine(plan, false).contains("restart is required"));
    }

    @Test
    void hoveredIndexIgnoresBlankPaddingBelowRenderedRows() {
        DeliveryScreen.Layout layout = DeliveryScreen.computeLayout(320, 180);
        assertEquals(2, layout.rows());
        int x = layout.left() + 20;
        assertEquals(0, DeliveryScreen.hoveredIndex(layout, 0, 5, x, layout.rowTop() + 5));
        assertEquals(1, DeliveryScreen.hoveredIndex(layout, 0, 5, x, layout.rowTop() + layout.rowHeight() + 5));
        int blankY = layout.rowTop() + layout.rows() * layout.rowHeight() + 2;
        assertTrue(blankY < layout.listBottom(), "Expected non-empty blank strip below rendered rows at 320x180");
        assertEquals(-1, DeliveryScreen.hoveredIndex(layout, 0, 5, x, blankY));
    }

    @Test
    void downloadHintIncludesCompletedCountAndCurrentFile() {
        var e1 = new Manifest.Entry(Manifest.Action.DELIVER, "mods/a.jar", "Mod A", "1.0", 1024, "a".repeat(64), "1".repeat(128));
        var e2 = new Manifest.Entry(Manifest.Action.DELIVER, "mods/b.jar", "Mod B", "1.0", 2048, "b".repeat(64), "2".repeat(128));
        Manifest manifest = new Manifest("pack", "Example Pack", "Notes", List.of(e1, e2));
        DeliveryPlan plan = new DeliveryPlan(manifest, List.of(
                new DeliveryPlan.Item(e1, false),
                new DeliveryPlan.Item(e2, false)));
        DeliveryScreen.View view = new DeliveryScreen.View() {
            @Override public DeliverySession.Phase phase() { return DeliverySession.Phase.DOWNLOADING; }
            @Override public Manifest manifest() { return manifest; }
            @Override public DeliveryPlan plan() { return plan; }
            @Override public String server() { return "play.example.org:25565"; }
            @Override public long received() { return 1024; }
            @Override public int completed() { return 1; }
            @Override public String currentFile() { return "Mod B (Modrinth CDN)"; }
            @Override public String message() { return ""; }
            @Override public ServerIdentity.TrustCheck trustCheck() { return null; }
            @Override public Map<String, ModrinthVerifier.VerificationResult> verificationResults() { return Map.of(); }
            @Override public boolean strictMode() { return false; }
            @Override public boolean hasUnverifiedCode() { return false; }
            @Override public void toggleStrictMode() {}
            @Override public void accept(boolean changesConfirmed, boolean retrustConfirmed) {}
            @Override public void applyAndExit() {}
            @Override public void leave() {}
        };
        String hint = DeliveryScreen.downloadHint(view, manifest, plan);
        assertTrue(hint.contains("1/2 files"));
        assertTrue(hint.contains("Mod B (Modrinth CDN)"));
        assertTrue(hint.contains("1.0 KiB") && hint.contains("3.0 KiB"));
    }
}
