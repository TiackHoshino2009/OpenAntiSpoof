package com.gigazelensky.antispoof.gui;

import com.gigazelensky.antispoof.core.AntiSpoofPlugin;
import org.bukkit.Bukkit;
import org.bukkit.Material;
import org.bukkit.entity.Player;

/**
 * AntiSpoof Main Management Menu (reconstructed from IlIIIIIlIlIIIIl, DRM traps removed).
 */
public final class MainMenuGui extends BaseGui {
    public MainMenuGui(AntiSpoofPlugin plugin, Player viewer) {
        super(plugin, viewer);
    }

    @Override
    public String getPermission() {
        return "antispoof.gui";
    }

    @Override
    public String getTitle() {
        return "&#23C7FD&lAntiSpoof &8- Main Menu";
    }

    @Override
    public int getSize() {
        return 27;
    }

    @Override
    protected void populate() {
        setItem(10, new GuiItem(
            new ItemBuilder(Material.PLAYER_HEAD)
                .name("&#46A6FA&lOnline Players")
                .lore(
                    "&7Inspect online players, client brands,",
                    "&7channels, detected mods, OS, and proxy RTT.",
                    "",
                    "&7Online: &f" + Bukkit.getOnlinePlayers().size(),
                    "&eClick to browse players"
                )
                .build(),
            e -> new PlayerListGui(plugin, viewer, 0).open()
        ));

        setItem(12, new GuiItem(
            new ItemBuilder(Material.COMPARATOR)
                .name("&#AF42F3&lConfiguration")
                .lore(
                    "&7Toggle detection checks, client spoof",
                    "&7rules, and OS/proxy verification live.",
                    "",
                    "&eClick to open configuration"
                )
                .build(),
            e -> new ConfigGui(plugin, viewer).open()
        ));

        setItem(14, new GuiItem(
            new ItemBuilder(Material.NAME_TAG)
                .name("&#6985F8&lClient Brands")
                .lore(
                    "&7Manage configured client brand rules",
                    "&7and channel requirements.",
                    "",
                    "&7Rules loaded: &f" + plugin.getConfigManager().getBrandRules().size(),
                    "&eClick to open brands"
                )
                .build(),
            e -> new ClientBrandsGui(plugin, viewer, 0).open()
        ));

        setItem(16, new GuiItem(
            new ItemBuilder(Material.BOOK)
                .name("&#F38F42&lFlag Leaderboard & Logs")
                .lore(
                    "&7Review historical flag counts and",
                    "&7recent per-player log snapshots.",
                    "",
                    "&eClick to open logs"
                )
                .build(),
            e -> new LogSnapshotGui(plugin, viewer).open()
        ));

        setItem(22, new GuiItem(
            new ItemBuilder(Material.BARRIER).name("&cClose Menu").build(),
            e -> viewer.closeInventory()
        ));

        fillEmpty(Material.GRAY_STAINED_GLASS_PANE);
    }
}
