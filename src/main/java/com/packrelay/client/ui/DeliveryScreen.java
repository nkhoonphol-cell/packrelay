package com.packrelay.client.ui;

import com.packrelay.client.DeliverySession.Phase;
import com.packrelay.client.ui.DeliveryFilter.Category;
import com.packrelay.core.DeliveryPlan;
import com.packrelay.core.Manifest;
import com.packrelay.security.ModrinthVerifier;
import com.packrelay.security.ServerIdentity;
import net.minecraft.client.gui.DrawContext;
import net.minecraft.client.gui.screen.Screen;
import net.minecraft.client.gui.widget.CheckboxWidget;
import net.minecraft.client.gui.widget.TextFieldWidget;
import net.minecraft.text.Text;
import net.minecraft.util.Formatting;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import static com.packrelay.client.ui.DeliveryColors.*;

/**
 * Grouped, virtualized PackRelay consent screen with Ed25519 TOFU fingerprint,
 * MITM key-change warning, ACE warning, Modrinth trust badges, and Strict Mode toggle.
 */
public final class DeliveryScreen extends Screen {
    public interface View {
        Phase phase();
        Manifest manifest();
        DeliveryPlan plan();
        String server();
        long received();
        int completed();
        String currentFile();
        String message();
        ServerIdentity.TrustCheck trustCheck();
        Map<String, ModrinthVerifier.VerificationResult> verificationResults();
        boolean strictMode();
        boolean hasUnverifiedCode();
        void toggleStrictMode();
        void accept(boolean changesConfirmed, boolean retrustConfirmed);
        void applyAndExit();
        void leave();
    }

    public record Layout(
            boolean compact,
            boolean showSearch,
            int left,
            int panelWidth,
            int bodyTop,
            int bodyBottom,
            int tabY,
            int tabHeight,
            int rowTop,
            int listBottom,
            int rowHeight,
            int rows,
            int progressY,
            int progressHeight,
            int consentY,
            int hintY,
            int buttonY,
            int buttonHeight,
            int cancelWidth,
            int strictWidth,
            int mainWidth
    ) {}

    public static Layout computeLayout(int width, int height) {
        boolean compact = height <= 240;
        boolean showSearch = height >= 300;
        int panelWidth = Math.min(700, Math.max(240, width - (compact ? 16 : 32)));
        int left = Math.max(4, (width - panelWidth) / 2);
        int bodyTop = compact ? 29 : (showSearch ? 66 : 62);
        int bodyBottom = compact ? Math.max(bodyTop + 44, height - 54) : Math.max(bodyTop + 48, height - 98);
        int tabY = bodyTop + (showSearch ? 28 : 2);
        int tabHeight = compact ? 18 : 24;
        int rowTop = tabY + tabHeight + 2;
        int listBottom = Math.max(rowTop + 1, bodyBottom - (compact ? 12 : 14));
        int rowHeight = compact ? 22 : 30;
        int rows = Math.max(1, (listBottom - rowTop) / rowHeight);
        int progressY = compact ? height - 51 : height - 94;
        int progressHeight = compact ? 3 : 4;
        int consentY = compact ? height - 46 : height - 76;
        int hintY = compact ? height - 41 : height - 74;
        int buttonHeight = compact ? 20 : 28;
        int buttonY = compact ? height - 24 : height - 44;
        int cancelWidth = compact ? Math.min(82, panelWidth / 4) : 104;
        int strictWidth = compact ? Math.min(74, panelWidth / 4) : 96;
        int mainWidth = Math.min(210, Math.max(96, panelWidth - cancelWidth - strictWidth - 12));
        return new Layout(
                compact, showSearch, left, panelWidth, bodyTop, bodyBottom, tabY, tabHeight,
                rowTop, listBottom, rowHeight, rows, progressY, progressHeight,
                consentY, hintY, buttonY, buttonHeight, cancelWidth, strictWidth, mainWidth
        );
    }

    public static int hoveredIndex(Layout layout, int scroll, int visibleSize, double mouseX, double mouseY) {
        if (mouseX < layout.left() + 5 || mouseX >= layout.left() + layout.panelWidth() - 10
                || mouseY < layout.rowTop() || mouseY >= layout.listBottom()) {
            return -1;
        }
        int row = (int) ((mouseY - layout.rowTop()) / layout.rowHeight());
        if (row < 0 || row >= layout.rows()) {
            return -1;
        }
        int index = scroll + row;
        return index >= 0 && index < visibleSize ? index : -1;
    }

    public static String trustBadgeText(ModrinthVerifier.VerificationResult result, Manifest.Entry entry) {
        if (entry.action() == Manifest.Action.REMOVE_MOD) {
            return "[REMOVE]";
        }
        if (result == null) {
            String path = entry.path();
            if (path.startsWith("mods/") || path.startsWith("kubejs/")) {
                return "[UNVERIFIED CODE]";
            }
            return "[DATA]";
        }
        return switch (result.tier()) {
            case VERIFIED_MOD -> "[VERIFIED]";
            case DATA -> "[DATA]";
            case UNVERIFIED_CODE -> "[UNVERIFIED CODE]";
        };
    }

    public static String consentLabel(boolean compact) {
        return compact ? "Approve changes" : "I approve these changes";
    }

    public static String retrustLabel(boolean compact) {
        return compact ? "Trust new key" : "I trust this new server key";
    }

    public static String compactTopRightText(String server, ServerIdentity.TrustCheck trust) {
        if (trust != null && !trust.presentedFingerprint().isBlank()) {
            String fp = trust.presentedFingerprint();
            String shortFp = fp.length() > 14 ? fp.substring(0, 14) : fp;
            String tag = switch (trust.status()) {
                case MATCHED -> "KEY ";
                case FIRST_SEEN -> "NEW ";
                case MISMATCH -> "CHANGED ";
            };
            return tag + shortFp;
        }
        return server != null ? server : "";
    }

    public static String reviewNoticeLine(DeliveryPlan plan, boolean compact) {
        if (plan != null && plan.nothingToApply()) {
            return compact ? "No changes; joins immediately." : "No file changes needed; you will join immediately.";
        }
        return compact ? "Restart required; backups kept." : "A Minecraft restart is required.";
    }

    public static String warningBannerText(ServerIdentity.TrustCheck trust, DeliveryPlan plan, boolean strictBlocked) {
        if (trust != null && trust.status() == ServerIdentity.TrustStatus.MISMATCH) {
            return "MITM WARNING: Server Ed25519 key CHANGED! Verify fingerprint before continuing.";
        }
        if (strictBlocked) {
            return "STRICT MODE: Unverified mods or KubeJS scripts are blocked from installing.";
        }
        if (plan != null && plan.hasExecutableEntries()) {
            return "SECURITY WARNING: Offered mods/KubeJS execute native code on your PC. Only trust verified servers.";
        }
        return "";
    }

    public static boolean canApprove(
            Phase phase,
            boolean changesConfirmed,
            boolean retrustConfirmed,
            ServerIdentity.TrustCheck trust,
            boolean strictBlocked
    ) {
        if (phase == Phase.READY) {
            return true;
        }
        if (phase != Phase.REVIEW || !changesConfirmed || strictBlocked) {
            return false;
        }
        boolean mismatch = trust != null && trust.status() == ServerIdentity.TrustStatus.MISMATCH;
        return !mismatch || retrustConfirmed;
    }

    public static String tooltipDetail(DeliveryPlan.Item item, ModrinthVerifier.VerificationResult verification) {
        Manifest.Entry e = item.entry();
        long displaySize = (e.action() == Manifest.Action.REMOVE_MOD && item.originalSize() >= 0)
                ? item.originalSize()
                : e.size();
        String badge = trustBadgeText(verification, e);
        String reason = (verification != null && !verification.reason().isBlank()) ? "  |  " + verification.reason() : "";
        return e.path() + (e.version().isBlank() ? "" : "  |  " + e.version()) + "  |  " + size(displaySize) + "  |  " + badge + reason;
    }

    public static String downloadHint(View view, Manifest m, DeliveryPlan p) {
        long totalBytes = m == null ? 0 : DeliveryPlan.bytesToDownload(m, p);
        int totalFiles = p != null ? p.downloads().size() : 0;
        String progress = totalFiles > 0
                ? view.completed() + "/" + totalFiles + " files  |  " + size(view.received()) + " / " + size(totalBytes)
                : size(view.received()) + " / " + size(totalBytes) + " received";
        String current = view.currentFile();
        return (current != null && !current.isBlank()) ? progress + "  |  " + current : progress;
    }

    private final View view;
    private ActionButton approve;
    private ActionButton cancel;
    private ActionButton strictToggle;
    private CheckboxWidget consent;
    private CheckboxWidget retrustConsent;
    private final List<ActionButton> categories = new ArrayList<>();
    private TextFieldWidget search;
    private boolean confirmed;
    private boolean retrustConfirmed;
    private boolean draggingScroll;
    private Layout layout;
    private int scroll;
    private Category category = Category.ALL;
    private Category cachedCategory;
    private String cachedQuery = "";
    private DeliveryPlan cachedPlan;
    private List<DeliveryPlan.Item> visible = List.of();

    public DeliveryScreen(View view) {
        super(Text.literal("PackRelay"));
        this.view = view;
    }

    public boolean isFor(View candidate) {
        return this.view == candidate;
    }

    @Override
    protected void init() {
        String query = search == null ? "" : search.getText();
        cachedPlan = null;
        layout = computeLayout(width, height);
        search = addDrawableChild(new TextFieldWidget(
                textRenderer, layout.left() + 12, layout.bodyTop() + 7, layout.panelWidth() - 26, 14,
                Text.literal("Search delivery files")));
        search.setDrawsBackground(true);
        search.setEditableColor(TEXT);
        search.setMaxLength(120);
        search.setPlaceholder(Text.literal("Search files...").styled(s -> s.withColor(MUTED_TEXT)));
        search.setText(layout.showSearch() ? query : "");
        search.setChangedListener(s -> scroll = 0);

        categories.clear();
        int tabWidth = (layout.panelWidth() - 12) / Category.values().length;
        for (Category c : Category.values()) {
            ActionButton b = new ActionButton(
                    layout.left() + 6 + c.ordinal() * tabWidth,
                    layout.tabY(),
                    Math.max(10, tabWidth - 3),
                    layout.tabHeight(),
                    Text.literal(c.label + "|0"),
                    ActionButton.Style.CATEGORY,
                    button -> {
                        category = c;
                        scroll = 0;
                    });
            categories.add(addDrawableChild(b));
        }

        int retrustWidth = Math.max(80, layout.panelWidth() - layout.mainWidth() - 8);
        //? if >=1.20.3 {
        /*retrustConsent = addDrawableChild(CheckboxWidget.builder(retrustText(retrustWidth - 24), textRenderer)
                .pos(layout.left(), layout.consentY())
                .checked(retrustConfirmed)
                .callback((box, checked) -> retrustConfirmed = checked)
                .build());

        consent = addDrawableChild(CheckboxWidget.builder(consentText(layout.mainWidth() - 24), textRenderer)
                .pos(layout.left() + layout.panelWidth() - layout.mainWidth(), layout.consentY())
                .checked(confirmed)
                .callback((box, checked) -> confirmed = checked)
                .build());*/
        //?} else {
        retrustConsent = addDrawableChild(new CheckboxWidget(
                layout.left(), layout.consentY(), retrustWidth, 20,
                retrustText(retrustWidth - 24), retrustConfirmed) {
            @Override
            public void onPress() {
                super.onPress();
                retrustConfirmed = isChecked();
                setMessage(retrustText(getWidth() - 24));
            }
        });

        consent = addDrawableChild(new CheckboxWidget(
                layout.left() + layout.panelWidth() - layout.mainWidth(), layout.consentY(), layout.mainWidth(), 20,
                consentText(layout.mainWidth() - 24), confirmed) {
            @Override
            public void onPress() {
                super.onPress();
                confirmed = isChecked();
                setMessage(consentText(getWidth() - 24));
            }
        });
        //?}

        cancel = addDrawableChild(new ActionButton(
                layout.left(), layout.buttonY(), layout.cancelWidth(), layout.buttonHeight(),
                Text.literal("Leave server"), ActionButton.Style.SECONDARY, b -> view.leave()));

        strictToggle = addDrawableChild(new ActionButton(
                layout.left() + layout.cancelWidth() + 6, layout.buttonY(), layout.strictWidth(), layout.buttonHeight(),
                Text.literal(strictLabel()), view.strictMode() ? ActionButton.Style.TOGGLE_ON : ActionButton.Style.TOGGLE_OFF,
                b -> view.toggleStrictMode()));

        approve = addDrawableChild(new ActionButton(
                layout.left() + layout.panelWidth() - layout.mainWidth(), layout.buttonY(), layout.mainWidth(), layout.buttonHeight(),
                Text.literal("Download files"), ActionButton.Style.PRIMARY, b -> {
                    if (view.phase() == Phase.REVIEW) {
                        view.accept(confirmed, retrustConfirmed);
                    } else if (view.phase() == Phase.READY) {
                        view.applyAndExit();
                    }
                }));
    }

    private String strictLabel() {
        return view.strictMode() ? "Strict: ON" : "Strict: OFF";
    }

    private Text consentText(int maxWidth) {
        return Text.literal(textRenderer.trimToWidth(consentLabel(layout != null && layout.compact()), Math.max(0, maxWidth)))
                .formatted(confirmed ? Formatting.RED : Formatting.GRAY);
    }

    private Text retrustText(int maxWidth) {
        return Text.literal(textRenderer.trimToWidth(retrustLabel(layout != null && layout.compact()), Math.max(0, maxWidth)))
                .formatted(retrustConfirmed ? Formatting.RED : Formatting.YELLOW);
    }

    private void filter(DeliveryPlan p) {
        if (p == null) {
            return;
        }
        if (p != cachedPlan || category != cachedCategory || !search.getText().equals(cachedQuery)) {
            cachedPlan = p;
            cachedCategory = category;
            cachedQuery = search.getText();
            visible = DeliveryFilter.select(p, category, cachedQuery);
            for (Category c : Category.values()) {
                categories.get(c.ordinal()).setMessage(Text.literal(c.label + "|" + DeliveryFilter.count(p, c)));
            }
        }
        scroll = Math.max(0, Math.min(scroll, Math.max(0, visible.size() - layout.rows())));
    }

    //? if >=1.20.2 {
    /*@Override
    public void renderBackground(DrawContext d, int mouseX, int mouseY, float delta) {
        // Rendered once at the top of render() before our custom panel so super.render() only draws widgets on top.
    }*/
    //?}

    @Override
    public void render(DrawContext d, int mouseX, int mouseY, float delta) {
        //? if >=1.20.2 {
        /*super.renderBackground(d, mouseX, mouseY, delta);*/
        //?} else {
        renderBackground(d);
        //?}
        int left = layout.left();
        int panelWidth = layout.panelWidth();
        int bodyTop = layout.bodyTop();
        int bodyBottom = layout.bodyBottom();
        int rowTop = layout.rowTop();
        int listBottom = layout.listBottom();
        int rowHeight = layout.rowHeight();
        int rows = layout.rows();

        Phase phase = view.phase();
        Manifest m = view.manifest();
        DeliveryPlan p = view.plan();
        ServerIdentity.TrustCheck trust = view.trustCheck();
        Map<String, ModrinthVerifier.VerificationResult> verifications = view.verificationResults();
        boolean strictBlocked = view.strictMode() && view.hasUnverifiedCode();
        boolean mismatch = trust != null && trust.status() == ServerIdentity.TrustStatus.MISMATCH;
        filter(p);

        String packTitle = (m != null && !m.name().isBlank()) ? "PackRelay - " + m.name() : "PackRelay";
        String endpoint = fit(view.server(), Math.max(70, panelWidth / 3));
        int endpointWidth = textRenderer.getWidth(endpoint);
        String heading = switch (phase) {
            case PREPARING -> "Verifying server offer...";
            case REVIEW -> "Update required to join";
            case DOWNLOADING -> "Downloading files...";
            case READY -> "Download complete";
            case APPLYING -> "Closing Minecraft...";
            case JOINING -> "Joining server...";
            case ERROR -> "Update failed";
            case CANCELLED -> "Update cancelled";
        };

        String keyLine = formatKeyHeader(trust);
        String banner = warningBannerText(trust, p, strictBlocked);

        if (layout.compact()) {
            String topRight = fit(compactTopRightText(view.server(), trust), Math.max(88, panelWidth / 2));
            int topRightWidth = textRenderer.getWidth(topRight);
            int topRightColor = mismatch ? DANGER : (trust != null && trust.status() == ServerIdentity.TrustStatus.MATCHED ? VERIFIED : MUTED_TEXT);
            d.drawText(textRenderer, fit(packTitle, Math.max(60, panelWidth - topRightWidth - 8)), left, 4, TEXT, false);
            d.drawText(textRenderer, topRight, left + panelWidth - topRightWidth, 4, topRightColor, false);
            if (!banner.isEmpty()) {
                ActionButton.box(d, left, 14, panelWidth, 12, DANGER_SURFACE);
                d.drawText(textRenderer, fit(banner, panelWidth - 6), left + 3, 16, DANGER, false);
            } else {
                d.drawText(textRenderer, fit(heading + (keyLine.isEmpty() ? "" : " | " + keyLine), panelWidth), left, 16, TEXT, false);
            }
        } else {
            d.drawText(textRenderer, fit(packTitle, Math.max(80, panelWidth - endpointWidth - 16)), left, 8, TEXT, false);
            d.drawText(textRenderer, endpoint, left + panelWidth - endpointWidth, 8, MUTED_TEXT, false);
            String subLine = !keyLine.isEmpty()
                    ? keyLine
                    : ((m != null && !m.releaseNotes().isBlank()) ? m.releaseNotes() : "Review files, approve, then download.");
            int keyColor = mismatch ? DANGER : (trust != null && trust.status() == ServerIdentity.TrustStatus.MATCHED ? VERIFIED : SECONDARY_TEXT);
            d.drawText(textRenderer, fit(subLine, panelWidth), left, 20, keyColor, false);

            if (!banner.isEmpty()) {
                ActionButton.box(d, left, 32, panelWidth, 13, DANGER_SURFACE);
                d.drawText(textRenderer, fit(banner, panelWidth - 8), left + 4, 34, DANGER, false);
            } else if (m != null && !m.releaseNotes().isBlank()) {
                d.drawText(textRenderer, fit(m.releaseNotes(), panelWidth), left, 34, MUTED_TEXT, false);
            }

            int headingY = 49;
            d.drawText(textRenderer, fit(heading, panelWidth), left, headingY, TEXT, false);
            if (p != null) {
                int available = panelWidth - textRenderer.getWidth(heading) - 16;
                if (available >= 80) {
                    String counts = fit(p.additions() + " new / " + p.replacements() + " replace / " + p.removals() + " remove", available);
                    d.drawText(textRenderer, counts, left + panelWidth - textRenderer.getWidth(counts), headingY, SECONDARY_TEXT, false);
                }
            }
        }

        ActionButton.box(d, left, bodyTop, panelWidth, bodyBottom - bodyTop, BORDER);
        ActionButton.box(d, left + 1, bodyTop + 1, panelWidth - 2, bodyBottom - bodyTop - 2, SURFACE);
        boolean listing = p != null && phase != Phase.ERROR;
        search.visible = listing && layout.showSearch();
        for (ActionButton b : categories) {
            b.visible = listing;
        }
        for (Category c : Category.values()) {
            categories.get(c.ordinal()).setChosen(c == category);
        }

        if (listing) {
            if (layout.showSearch()) {
                d.fill(left + 8, bodyTop + 23, left + panelWidth - 8, bodyTop + 24, BORDER);
            }
            d.enableScissor(left + 5, rowTop, left + panelWidth - 11, listBottom);
            for (int row = 0; row < rows && row + scroll < visible.size(); row++) {
                DeliveryPlan.Item item = visible.get(row + scroll);
                Manifest.Entry e = item.entry();
                ModrinthVerifier.VerificationResult ver = verifications == null ? null : verifications.get(e.path());
                int y = rowTop + row * rowHeight;
                if (row % 2 == 0) {
                    d.fill(left + 5, y, left + panelWidth - 11, y + rowHeight - 2, SURFACE_ALT);
                }
                boolean remove = e.action() == Manifest.Action.REMOVE_MOD;
                int accent = remove ? DANGER : item.existed() ? WARNING : ACCENT;
                int tint = remove ? DANGER_SURFACE : item.existed() ? WARNING_SURFACE : SELECTED;
                String tag = remove ? "REMOVE" : item.existed() ? "REPLACE" : "NEW";
                int tagY = layout.compact() ? y + 2 : y + 4;
                int nameY = layout.compact() ? y + 2 : y + 3;
                int pathY = layout.compact() ? y + 12 : y + 16;

                ActionButton.box(d, left + 10, tagY, 49, layout.compact() ? 11 : 13, tint);
                d.drawText(textRenderer, tag, left + 14, layout.compact() ? y + 3 : y + 7, accent, false);

                String badge = trustBadgeText(ver, e);
                int badgeColor = badge.equals("[VERIFIED]") ? VERIFIED : (badge.equals("[DATA]") ? DATA_BADGE : DANGER);
                int badgeBg = badge.equals("[VERIFIED]") ? VERIFIED_SURFACE : (badge.equals("[DATA]") ? DATA_SURFACE : DANGER_SURFACE);
                int badgeWidth = textRenderer.getWidth(badge) + 8;
                int badgeX = left + panelWidth - 16 - badgeWidth;
                if (badgeX > left + 120) {
                    ActionButton.box(d, badgeX, tagY, badgeWidth, layout.compact() ? 11 : 13, badgeBg);
                    d.drawText(textRenderer, badge, badgeX + 4, layout.compact() ? y + 3 : y + 7, badgeColor, false);
                }
                int textMaxWidth = Math.max(40, (badgeX > left + 120 ? badgeX : left + panelWidth - 16) - (left + 72));
                String label = e.name() + (e.version().isBlank() ? "" : "  " + e.version());
                d.drawText(textRenderer, fit(label, textMaxWidth), left + 65, nameY, TEXT, false);
                d.drawText(textRenderer, fit(e.path(), textMaxWidth), left + 65, pathY, MUTED_TEXT, false);
            }
            d.disableScissor();
            if (visible.isEmpty()) {
                d.drawText(textRenderer, "No matching files.", left + 12, rowTop + 5, MUTED_TEXT, false);
            }
            String range = (visible.isEmpty() ? "0 files"
                    : (scroll + 1) + "-" + Math.min(visible.size(), scroll + rows) + " / " + visible.size() + " files")
                    + (m == null ? "" : " | " + size(DeliveryPlan.bytesToDownload(m, p)));
            d.drawText(textRenderer, fit(range, panelWidth - 25), left + 12, bodyBottom - 10, MUTED_TEXT, false);
            if (visible.size() > rows) {
                int track = Math.max(1, listBottom - 1 - rowTop);
                int thumb = Math.min(track, Math.max(10, track * rows / visible.size()));
                int sy = rowTop + (track - thumb) * scroll / Math.max(1, visible.size() - rows);
                d.fill(left + panelWidth - 8, rowTop, left + panelWidth - 5, rowTop + track, SURFACE_ALT);
                d.fill(left + panelWidth - 8, sy, left + panelWidth - 5, sy + thumb, CONTROL_BORDER);
            }
        } else {
            int y = bodyTop + 10;
            String message = phase == Phase.ERROR ? view.message()
                    : (view.currentFile() != null && !view.currentFile().isBlank() ? view.currentFile() : "Reading the server's signed offer...");
            for (var line : textRenderer.wrapLines(Text.literal(message), Math.max(40, panelWidth - 24))) {
                d.drawText(textRenderer, line, left + 12, y, phase == Phase.ERROR ? DANGER : SECONDARY_TEXT, false);
                y += 11;
                if (y > bodyBottom - 12) {
                    break;
                }
            }
        }

        if (phase == Phase.DOWNLOADING && m != null) {
            long totalBytes = DeliveryPlan.bytesToDownload(m, p);
            double fraction = totalBytes == 0 ? 1 : Math.min(1, (double) view.received() / totalBytes);
            ActionButton.box(d, left, layout.progressY(), panelWidth, layout.progressHeight(), DISABLED_FILL);
            ActionButton.box(d, left, layout.progressY(), (int) (panelWidth * fraction), layout.progressHeight(), ACCENT);
        }

        consent.visible = phase == Phase.REVIEW;
        retrustConsent.visible = phase == Phase.REVIEW && mismatch;
        approve.visible = phase != Phase.ERROR && phase != Phase.CANCELLED;
        strictToggle.visible = phase == Phase.REVIEW;
        strictToggle.setMessage(Text.literal(strictLabel()));
        strictToggle.setStyle(view.strictMode() ? ActionButton.Style.TOGGLE_ON : ActionButton.Style.TOGGLE_OFF);

        if (consent.visible && !retrustConsent.visible) {
            int noticeWidth = panelWidth - approve.getWidth() - 12;
            boolean noChanges = p != null && p.nothingToApply();
            int noticeColor = noChanges ? VERIFIED : DANGER;
            if (layout.compact()) {
                d.drawText(textRenderer, fit(reviewNoticeLine(p, true), noticeWidth),
                        left, layout.consentY() + 6, noticeColor, false);
            } else {
                d.drawText(textRenderer, fit(reviewNoticeLine(p, false), noticeWidth),
                        left, layout.consentY() + 1, noticeColor, false);
                if (!noChanges) {
                    d.drawText(textRenderer, fit("Originals will be backed up in packrelay/backups.", noticeWidth),
                            left, layout.consentY() + 12, MUTED_TEXT, false);
                }
            }
        }

        approve.active = canApprove(phase, confirmed, retrustConfirmed, trust, strictBlocked);
        approve.setMessage(Text.literal(
                phase == Phase.READY ? "Close Minecraft & apply"
                        : phase == Phase.DOWNLOADING ? "Downloading..."
                        : phase == Phase.APPLYING ? "Closing Minecraft..."
                        : phase == Phase.REVIEW
                                ? (strictBlocked ? "Blocked (Strict)"
                                        : (m != null && DeliveryPlan.bytesToDownload(m, p) == 0 ? "Confirm changes" : "Download files"))
                        : "Preparing..."));
        cancel.active = phase != Phase.APPLYING && phase != Phase.JOINING;
        cancel.setMessage(Text.literal(phase == Phase.ERROR ? "Back to servers" : "Leave server"));

        if (!consent.visible) {
            String hint = phase == Phase.READY
                    ? "Close Minecraft to apply, then reopen it to join. Originals are backed up."
                    : phase == Phase.DOWNLOADING ? downloadHint(view, m, p)
                    : (phase == Phase.PREPARING && view.currentFile() != null && !view.currentFile().isBlank()
                            ? view.currentFile() : "Only the listed files will change.");
            d.drawText(textRenderer, fit(hint, panelWidth), left, layout.hintY(), MUTED_TEXT, false);
        }

        super.render(d, mouseX, mouseY, delta);
        if (listing) {
            int i = hoveredIndex(layout, scroll, visible.size(), mouseX, mouseY);
            if (i >= 0) {
                DeliveryPlan.Item hovered = visible.get(i);
                ModrinthVerifier.VerificationResult ver = verifications == null ? null : verifications.get(hovered.entry().path());
                String detail = tooltipDetail(hovered, ver);
                d.drawOrderedTooltip(textRenderer, textRenderer.wrapLines(Text.literal(detail), Math.min(300, width - 40)), mouseX, mouseY);
            }
        }
    }

    private static String formatKeyHeader(ServerIdentity.TrustCheck trust) {
        if (trust == null) {
            return "";
        }
        return switch (trust.status()) {
            case MATCHED -> "Ed25519 [TRUSTED] " + trust.presentedFingerprint();
            case FIRST_SEEN -> "Ed25519 [NEW KEY] " + trust.presentedFingerprint();
            case MISMATCH -> "Ed25519 [KEY CHANGED!] New: " + trust.presentedFingerprint() + " (Was: " + trust.pinnedFingerprint() + ")";
        };
    }

    private String fit(String s, int max) {
        return textRenderer.getWidth(s) <= max ? s : textRenderer.trimToWidth(s, Math.max(0, max - 10)) + "...";
    }

    public static String size(long bytes) {
        if (bytes >= 1024L * 1024 * 1024) {
            return String.format(Locale.ROOT, "%.2f GiB", bytes / (1024.0 * 1024 * 1024));
        }
        if (bytes >= 1024L * 1024) {
            return String.format(Locale.ROOT, "%.1f MiB", bytes / (1024.0 * 1024));
        }
        if (bytes >= 1024) {
            return String.format(Locale.ROOT, "%.1f KiB", bytes / 1024.0);
        }
        return bytes + " B";
    }

    private void scrollTo(double y) {
        int range = Math.max(1, layout.listBottom() - 1 - layout.rowTop());
        scroll = (int) Math.round(Math.max(0, Math.min(1, (y - layout.rowTop()) / range))
                * Math.max(0, visible.size() - layout.rows()));
    }

    //? if >=1.20.2 {
    /*@Override
    public boolean mouseScrolled(double x, double y, double horizontalAmount, double verticalAmount) {
        if (x >= layout.left() && x < layout.left() + layout.panelWidth() && y >= layout.rowTop() && y < layout.bodyBottom()) {
            scroll -= (int) Math.signum(verticalAmount) * 3;
            return true;
        }
        return super.mouseScrolled(x, y, horizontalAmount, verticalAmount);
    }*/
    //?} else {
    @Override
    public boolean mouseScrolled(double x, double y, double amount) {
        if (x >= layout.left() && x < layout.left() + layout.panelWidth() && y >= layout.rowTop() && y < layout.bodyBottom()) {
            scroll -= (int) Math.signum(amount) * 3;
            return true;
        }
        return super.mouseScrolled(x, y, amount);
    }
    //?}

    @Override
    public boolean mouseClicked(double x, double y, int button) {
        if (button == 0 && visible.size() > layout.rows()
                && x >= layout.left() + layout.panelWidth() - 11 && x < layout.left() + layout.panelWidth()
                && y >= layout.rowTop() && y < layout.listBottom()) {
            draggingScroll = true;
            scrollTo(y);
            return true;
        }
        return super.mouseClicked(x, y, button);
    }

    @Override
    public boolean mouseDragged(double x, double y, int button, double dx, double dy) {
        if (draggingScroll) {
            scrollTo(y);
            return true;
        }
        return super.mouseDragged(x, y, button, dx, dy);
    }

    @Override
    public boolean mouseReleased(double x, double y, int button) {
        boolean was = draggingScroll;
        draggingScroll = false;
        return was || super.mouseReleased(x, y, button);
    }

    @Override
    public void tick() {
        //? if <=1.20.1 {
        if (search != null) {
            search.tick();
        }
        //?}
    }

    @Override
    public boolean shouldCloseOnEsc() {
        return false;
    }

    @Override
    public void close() {
        view.leave();
    }

    @Override
    public boolean shouldPause() {
        return false;
    }
}
