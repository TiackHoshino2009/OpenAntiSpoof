package com.gigazelensky.antispoof.gui;

import java.util.function.Consumer;
import org.bukkit.event.inventory.InventoryClickEvent;
import org.bukkit.inventory.ItemStack;

/**
 * Clickable slot entry in a BaseGui menu (reconstructed from lIIIlIIIlIlIIlI).
 */
public final class GuiItem {
    private final ItemStack icon;
    private final Consumer<InventoryClickEvent> clickHandler;

    public GuiItem(ItemStack icon) {
        this(icon, null);
    }

    public GuiItem(ItemStack icon, Consumer<InventoryClickEvent> clickHandler) {
        this.icon = icon;
        this.clickHandler = clickHandler;
    }

    public ItemStack getIcon() {
        return icon;
    }

    public void handleClick(InventoryClickEvent event) {
        if (clickHandler != null) {
            clickHandler.accept(event);
        }
    }
}
