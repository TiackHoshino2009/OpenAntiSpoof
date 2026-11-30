package com.gigazelensky.antispoof.gui;

import com.gigazelensky.antispoof.config.BrandRuleConfig;
import com.gigazelensky.antispoof.config.ConfigToggleWriter;
import com.gigazelensky.antispoof.core.AntiSpoofPlugin;
import com.gigazelensky.antispoof.util.TextUtil;
import java.util.ArrayList;
import java.util.List;
import org.bukkit.Material;
import org.bukkit.entity.Player;

/**
 * Paginated Client Brands management GUI (reconstructed from IlIlIIIllIlllll).
 */
public final class ClientBrandsGui extends BaseGui {
    private static final int PAGE_SIZE = 28;
    private final int page;

    public ClientBrandsGui(AntiSpoofPlugin plugin, Player viewer, int page) {
        super(plugin, viewer);
        this.page = Math.max(0, page);
    }

    @Override
    public String getPermission() {
        return "antispoof.gui.detections";
    }

    @Override
    public String getTitle() {
        List<BrandRuleConfig> rules = new ArrayList<>(plugin.getConfigManager().getBrandRules().values());
        int totalPages = Math.max(1, (int) Math.ceil((double) rules.size() / PAGE_SIZE));
        return "&#6985F8&lClient Brands &8(&f" + (page + 1) + "&8/&7" + totalPages + "&8)";
    }

    @Override
    public int getSize() {
        return 45;
    }

    @Override
    protected void populate() {
        List<BrandRuleConfig> rules = new ArrayList<>(plugin.getConfigManager().getBrandRules().values());
        int start = page * PAGE_SIZE;
        int end = Math.min(rules.size(), start + PAGE_SIZE);
        int slot = 0;
        for (int i = start; i < end; i++) {
            BrandRuleConfig rule = rules.get(i);
            setItem(slot++, new GuiItem(
                new ItemBuilder(rule.isEnabled() ? Material.LIME_DYE : Material.GRAY_DYE)
                    .name("&b" + rule.getId())
                    .lore(
                        "&7Enabled: " + (rule.isEnabled() ? "&aYes" : "&cNo"),
                        "&7Allowed: " + (rule.isAllowed() ? "&aYes" : "&cBlocked"),
                        "&7Matchers: &f" + String.join(", ", rule.getBrandMatchers()),
                        "&7Required Channels: &f" + (rule.getRequiredChannels().isEmpty() ? "None" : String.join(", ", rule.getRequiredChannels())),
                        "",
                        "&eLeft-click to toggle enabled"
                    )
                    .build(),
                e -> {
                    boolean ok = ConfigToggleWriter.setValue(
                        plugin.getConfigManager().getBrandsConfigFile(),
                        "client-brands.brands." + rule.getId() + ".enabled",
                        !rule.isEnabled(),
                        plugin.getLogger()
                    );
                    if (ok) {
                        plugin.getConfigManager().reload();
                        refresh();
                    } else {
                        viewer.sendMessage(TextUtil.toComponent("&cFailed to persist brand toggle changes."));
                    }
                }
            ));
        }

        if (page > 0) {
            setItem(36, new GuiItem(new ItemBuilder(Material.ARROW).name("&ePrevious Page").build(), e -> new ClientBrandsGui(plugin, viewer, page - 1).open()));
        }
        setItem(40, new GuiItem(new ItemBuilder(Material.ARROW).name("&eBack to Main Menu").build(), e -> new MainMenuGui(plugin, viewer).open()));
        if (end < rules.size()) {
            setItem(44, new GuiItem(new ItemBuilder(Material.ARROW).name("&eNext Page").build(), e -> new ClientBrandsGui(plugin, viewer, page + 1).open()));
        }
        fillEmpty(Material.GRAY_STAINED_GLASS_PANE);
    }
}
