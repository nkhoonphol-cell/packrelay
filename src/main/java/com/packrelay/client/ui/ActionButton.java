package com.packrelay.client.ui;

import net.minecraft.client.font.TextRenderer;
import net.minecraft.client.gui.DrawContext;
import net.minecraft.client.gui.widget.ButtonWidget;
import net.minecraft.text.Text;
import net.minecraft.util.Formatting;

/** Native Minecraft button widget with semantic label tinting for PackRelay actions and category tabs. */
public final class ActionButton extends ButtonWidget {
    private static final int HOVER_GREEN = 0x48d948;

    public enum Style {
        PRIMARY,
        SECONDARY,
        CATEGORY,
        TOGGLE_ON,
        TOGGLE_OFF
    }

    private Style style;
    private boolean chosen;

    public ActionButton(int x, int y, int width, int height, Text message, Style style, PressAction action) {
        super(x, y, width, height, message, action, DEFAULT_NARRATION_SUPPLIER);
        this.style = style;
    }

    public void setChosen(boolean chosen) {
        this.chosen = chosen;
    }

    public void setStyle(Style style) {
        this.style = style;
    }

    @Override
    public void drawMessage(DrawContext d, TextRenderer font, int color) {
        int x = getX();
        int y = getY();
        int w = getWidth();
        String text = getMessage().getString();
        int ink = color;
        if (active) {
            int tone = switch (style) {
                case PRIMARY -> isHovered() ? HOVER_GREEN : Formatting.WHITE.getColorValue();
                case CATEGORY -> chosen ? Formatting.AQUA.getColorValue() : Formatting.WHITE.getColorValue();
                case TOGGLE_ON -> 0x42be65;
                case TOGGLE_OFF -> 0xf1c21b;
                case SECONDARY -> Formatting.WHITE.getColorValue();
            };
            ink = (color & 0xff000000) | tone;
        }
        if (style == Style.CATEGORY) {
            String[] parts = text.split("\\|", 2);
            if (getHeight() < 24) {
                String combined = (chosen ? "[" + parts[0] + "]" : parts[0]) + (parts.length > 1 ? " " + parts[1] : "");
                String label = font.trimToWidth(combined, Math.max(0, w - 4));
                d.drawText(font, label, x + (w - font.getWidth(label)) / 2, y + (getHeight() - 8) / 2, ink, true);
            } else {
                String label = font.trimToWidth(chosen ? "[" + parts[0] + "]" : parts[0], w - 8);
                d.drawText(font, label, x + (w - font.getWidth(label)) / 2, y + 4, ink, true);
                if (parts.length > 1) {
                    d.drawText(font, parts[1], x + (w - font.getWidth(parts[1])) / 2, y + 15, ink, true);
                }
            }
        } else {
            super.drawMessage(d, font, ink);
        }
    }

    public static void box(DrawContext d, int x, int y, int w, int h, int color) {
        if (w <= 0 || h <= 0) {
            return;
        }
        d.fill(x, y, x + w, y + h, color);
    }
}
