package com.gigazelensky.antispoof.gui;

import com.gigazelensky.antispoof.config.ConfigManager;
import com.gigazelensky.antispoof.config.ConfigToggleWriter;
import com.gigazelensky.antispoof.core.AntiSpoofPlugin;
import com.gigazelensky.antispoof.util.TextUtil;
import org.bukkit.Material;
import org.bukkit.entity.Player;

/**
 * Live configuration toggle GUI (reconstructed from llIIlllllIIlllI).
 */
public final class ConfigGui extends BaseGui {
    public ConfigGui(AntiSpoofPlugin plugin, Player viewer) {
        super(plugin, viewer);
    }

    @Override
    public String getPermission() {
        return "antispoof.gui.config";
    }

    @Override
    public String getTitle() {
        return "&#AF42F3&lConfiguration";
    }

    @Override
    public int getSize() {
        return 36;
    }

    @Override
    protected void populate() {
        ConfigManager cfg = plugin.getConfigManager();

        addToggle(10, Material.GRASS_BLOCK, "&bVanilla Spoof Check", "vanillaspoof-check.enabled", cfg.getVanillaSpoofRule().isEnabled());
        addToggle(11, Material.PAPER, "&bNo Brand Check", "no-brand-check.enabled", cfg.getNoBrandRule().isEnabled());
        addToggle(12, Material.IRON_BARS, "&bBlocked Channels", "blocked-channels.enabled", cfg.getBlockedChannelRule().isEnabled());
        addToggle(13, Material.OAK_SIGN, "&bTranslatable Key Probes", "translatable-keys.enabled", cfg.isTranslatableEnabled());
        addToggle(14, Material.COMPASS, "&bProxy Detection", "proxy-detection.enabled", cfg.isProxyDetectionEnabled());
        addToggle(15, Material.REDSTONE_TORCH, "&bOS Detection", "os-detection.enabled", cfg.isOsDetectionEnabled());
        addToggle(16, Material.SPYGLASS, "&bTCP SYN Sniffer", "os-detection.use-tcp-sniffer", cfg.isOsUseTcpSniffer());

        addToggle(19, Material.ENDER_EYE, "&dLunar Client Checks", "lunar.enabled", cfg.isLunarEnabled());
        addToggle(20, Material.FEATHER, "&dFeather Client Checks", "feather.enabled", cfg.isFeatherEnabled());
        addToggle(21, Material.GOLD_INGOT, "&dBadlion Client Checks", "badlion.enabled", cfg.isBadlionEnabled());
        addToggle(22, Material.NETHER_STAR, "&dLabyMod Checks", "labymod.enabled", cfg.isLabyModEnabled());
        addToggle(23, Material.SHIELD, "&eSurge Guard", "surge-guard.enabled", cfg.isSurgeGuardEnabled());
        addToggle(24, Material.WRITABLE_BOOK, "&aFile Logging", "logs.enabled", cfg.isLogsEnabled());
        addToggle(25, Material.BELL, "&aConsistent Staff Alerts", "alerts.consistent", cfg.isAlertsConsistent());

        setItem(31, new GuiItem(
            new ItemBuilder(Material.ARROW).name("&eBack to Main Menu").build(),
            e -> new MainMenuGui(plugin, viewer).open()
        ));

        fillEmpty(Material.BLACK_STAINED_GLASS_PANE);
    }

    private void addToggle(int slot, Material mat, String title, String configPath, boolean current) {
        setItem(slot, new GuiItem(
            new ItemBuilder(mat)
                .name(title)
                .lore(
                    "&7Status: " + (current ? "&aENABLED" : "&cDISABLED"),
                    "&7Key: &f" + configPath,
                    "",
                    "&eClick to toggle"
                )
                .glow(current)
                .hideAttributes()
                .build(),
            e -> {
                boolean ok = ConfigToggleWriter.setValue(plugin.getConfigManager().getConfigFile(), configPath, !current, plugin.getLogger());
                if (ok) {
                    plugin.getConfigManager().reload();
                    refresh();
                } else {
                    viewer.sendMessage(TextUtil.toComponent("&cFailed to save configuration. Check console for details."));
                }
            }
        ));
    }
}
