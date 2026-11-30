package com.gigazelensky.antispoof.gui;

import com.gigazelensky.antispoof.core.AntiSpoofPlugin;
import com.gigazelensky.antispoof.data.PlayerProfile;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import org.bukkit.Bukkit;
import org.bukkit.Material;
import org.bukkit.entity.Player;

/**
 * Paginated online player browser leading into PlayerInfoGui.
 */
public final class PlayerListGui extends BaseGui {
    private static final int PAGE_SIZE = 36;
    private final int page;

    public PlayerListGui(AntiSpoofPlugin plugin, Player viewer, int page) {
        super(plugin, viewer);
        this.page = Math.max(0, page);
    }

    @Override
    public String getPermission() {
        return "antispoof.gui.playerinfo";
    }

    @Override
    public String getTitle() {
        int totalPages = Math.max(1, (int) Math.ceil((double) Bukkit.getOnlinePlayers().size() / PAGE_SIZE));
        return "&#46A6FAOnline Players &8(&f" + (page + 1) + "&8/&7" + totalPages + "&8)";
    }

    @Override
    public int getSize() {
        return 45;
    }

    @Override
    protected void populate() {
        List<Player> players = new ArrayList<>(Bukkit.getOnlinePlayers());
        players.sort(Comparator.comparing(Player::getName, String.CASE_INSENSITIVE_ORDER));
        int start = page * PAGE_SIZE;
        int end = Math.min(players.size(), start + PAGE_SIZE);
        int slot = 0;
        for (int i = start; i < end; i++) {
            Player target = players.get(i);
            PlayerProfile prof = plugin.getPlayerProfiles().get(target.getUniqueId());
            String brand = plugin.getPlayerBrand(target);
            int flags = prof == null ? 0 : prof.getViolations().size();
            setItem(slot++, new GuiItem(
                new ItemBuilder(Material.PLAYER_HEAD)
                    .skullOwner(target)
                    .name("&b" + target.getName())
                    .lore(
                        "&7Brand: &f" + (brand == null ? "Unknown" : brand),
                        "&7Flags: " + (flags > 0 ? "&c" + flags : "&a0"),
                        "",
                        "&eClick to inspect player"
                    )
                    .build(),
                e -> new PlayerInfoGui(plugin, viewer, target).open()
            ));
        }

        if (page > 0) {
            setItem(36, new GuiItem(new ItemBuilder(Material.ARROW).name("&ePrevious Page").build(), e -> new PlayerListGui(plugin, viewer, page - 1).open()));
        }
        setItem(40, new GuiItem(new ItemBuilder(Material.ARROW).name("&eBack to Main Menu").build(), e -> new MainMenuGui(plugin, viewer).open()));
        if (end < players.size()) {
            setItem(44, new GuiItem(new ItemBuilder(Material.ARROW).name("&eNext Page").build(), e -> new PlayerListGui(plugin, viewer, page + 1).open()));
        }
        fillEmpty(Material.GRAY_STAINED_GLASS_PANE);
    }
}
