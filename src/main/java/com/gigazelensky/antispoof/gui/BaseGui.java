package com.gigazelensky.antispoof.gui;

import com.gigazelensky.antispoof.core.AntiSpoofPlugin;
import com.gigazelensky.antispoof.util.TextUtil;
import java.util.HashMap;
import java.util.Map;
import org.bukkit.Bukkit;
import org.bukkit.Material;
import org.bukkit.entity.Player;
import org.bukkit.event.inventory.InventoryClickEvent;
import org.bukkit.inventory.Inventory;
import org.bukkit.inventory.InventoryHolder;
import org.jetbrains.annotations.NotNull;

/**
 * Base InventoryHolder menu for all AntiSpoof management screens (reconstructed from lIlIIlIlIIlIlll).
 */
public abstract class BaseGui implements InventoryHolder {
    protected final AntiSpoofPlugin plugin;
    protected final Player viewer;
    protected final Map<Integer, GuiItem> items = new HashMap<>();
    protected Inventory inventory;

    protected BaseGui(AntiSpoofPlugin plugin, Player viewer) {
        this.plugin = plugin;
        this.viewer = viewer;
    }

    public abstract String getPermission();

    public abstract String getTitle();

    public abstract int getSize();

    protected abstract void populate();

    public void open() {
        if (viewer == null || !viewer.isOnline()) {
            return;
        }
        String perm = getPermission();
        if (perm != null && !perm.isBlank() && !viewer.hasPermission(perm) && !viewer.hasPermission("antispoof.admin")) {
            viewer.sendMessage(TextUtil.toComponent("&cYou don't have permission to access this section."));
            return;
        }
        this.inventory = Bukkit.createInventory(this, getSize(), TextUtil.toComponent(getTitle()));
        refresh();
        viewer.openInventory(inventory);
    }

    public void refresh() {
        if (inventory == null) {
            return;
        }
        inventory.clear();
        items.clear();
        populate();
        for (Map.Entry<Integer, GuiItem> e : items.entrySet()) {
            int slot = e.getKey();
            if (slot >= 0 && slot < inventory.getSize()) {
                inventory.setItem(slot, e.getValue().getIcon());
            }
        }
    }

    protected void setItem(int slot, GuiItem item) {
        if (slot >= 0 && slot < getSize() && item != null) {
            items.put(slot, item);
        }
    }

    protected void fillEmpty(Material glass) {
        GuiItem filler = new GuiItem(new ItemBuilder(glass).name(" ").build());
        for (int i = 0; i < getSize(); i++) {
            items.putIfAbsent(i, filler);
        }
    }

    public void handleClick(InventoryClickEvent event) {
        event.setCancelled(true);
        GuiItem item = items.get(event.getRawSlot());
        if (item != null) {
            item.handleClick(event);
        }
    }

    @Override
    public @NotNull Inventory getInventory() {
        return inventory;
    }
}
