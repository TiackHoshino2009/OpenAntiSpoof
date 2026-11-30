package com.gigazelensky.antispoof.gui;

import com.gigazelensky.antispoof.core.AntiSpoofPlugin;
import com.gigazelensky.antispoof.data.TimeRange;
import java.util.Map;
import java.util.UUID;
import org.bukkit.Bukkit;
import org.bukkit.Material;
import org.bukkit.OfflinePlayer;
import org.bukkit.entity.Player;

/**
 * Historical flag leaderboard & log browser GUI (reconstructed from llllllIIIlIIIII).
 */
public final class LogSnapshotGui extends BaseGui {
    public LogSnapshotGui(AntiSpoofPlugin plugin, Player viewer) {
        super(plugin, viewer);
    }

    @Override
    public String getPermission() {
        return "antispoof.gui.logs";
    }

    @Override
    public String getTitle() {
        return "&#A853F3&lLog Snapshot";
    }

    @Override
    public int getSize() {
        return 36;
    }

    @Override
    protected void populate() {
        Map<UUID, Integer> board = plugin.getLogReaderParser().getFlagLeaderboard(TimeRange.ALL);
        int slot = 0;
        for (Map.Entry<UUID, Integer> e : board.entrySet()) {
            if (slot >= 27) break;
            OfflinePlayer op = Bukkit.getOfflinePlayer(e.getKey());
            String name = op.getName() != null ? op.getName() : e.getKey().toString();
            setItem(slot++, new GuiItem(
                new ItemBuilder(Material.PAPER)
                    .name("&f" + name)
                    .lore(
                        "&7UUID: &8" + e.getKey(),
                        "&7Total Flags: &c" + e.getValue()
                    )
                    .build()
            ));
        }

        setItem(31, new GuiItem(
            new ItemBuilder(Material.ARROW).name("&eBack to Main Menu").build(),
            e -> new MainMenuGui(plugin, viewer).open()
        ));
        fillEmpty(Material.GRAY_STAINED_GLASS_PANE);
    }
}
