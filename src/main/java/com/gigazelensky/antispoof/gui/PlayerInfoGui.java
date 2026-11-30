package com.gigazelensky.antispoof.gui;

import com.gigazelensky.antispoof.core.AntiSpoofPlugin;
import com.gigazelensky.antispoof.data.OsInfo;
import com.gigazelensky.antispoof.data.PlayerProfile;
import com.gigazelensky.antispoof.data.ProxyEvaluation;
import com.gigazelensky.antispoof.probe.ProxyDetectionManager;
import com.gigazelensky.antispoof.util.TextUtil;
import java.util.ArrayList;
import java.util.List;
import org.bukkit.Material;
import org.bukkit.entity.Player;

/**
 * Detailed per-player inspection GUI (reconstructed from IlllllIlIlllIIl).
 */
public final class PlayerInfoGui extends BaseGui {
    private final Player target;

    public PlayerInfoGui(AntiSpoofPlugin plugin, Player viewer, Player target) {
        super(plugin, viewer);
        this.target = target;
    }

    @Override
    public String getPermission() {
        return "antispoof.gui.playerinfo";
    }

    @Override
    public String getTitle() {
        return "&#46A6FAInfo: &f" + (target != null ? target.getName() : "Unknown");
    }

    @Override
    public int getSize() {
        return 27;
    }

    @Override
    protected void populate() {
        if (target == null || !target.isOnline()) {
            viewer.sendMessage(TextUtil.toComponent("&cThat player is no longer online."));
            viewer.closeInventory();
            return;
        }
        PlayerProfile profile = plugin.getPlayerProfiles().get(target.getUniqueId());
        String brand = plugin.getPlayerBrand(target);
        String ver = plugin.getPlayerVersion(target);
        String locale = plugin.getPlayerLocale(target);
        OsInfo os = plugin.getOsInfo(target.getUniqueId());

        setItem(10, new GuiItem(new ItemBuilder(Material.PLAYER_HEAD)
            .skullOwner(target)
            .name("&bClient Identity")
            .lore(
                "&7Player: &f" + target.getName(),
                "&7Brand: &f" + (brand == null ? "Unknown" : brand),
                "&7Version: &f" + (ver == null ? "Unknown" : ver),
                "&7Locale: &f" + (locale == null ? "Unknown" : locale),
                "&7OS: &f" + (os == null ? "Unknown" : os.getOsName()),
                "&7Bedrock: &f" + plugin.isBedrock(target)
            )
            .build()));

        List<String> channelLore = new ArrayList<>();
        if (profile == null || profile.getChannels().isEmpty()) {
            channelLore.add("&7None registered");
        } else {
            int shown = 0;
            for (String ch : profile.getChannels()) {
                if (shown++ >= 8) {
                    channelLore.add("&7... and " + (profile.getChannels().size() - 8) + " more");
                    break;
                }
                channelLore.add("&8- &f" + ch);
            }
        }
        setItem(12, new GuiItem(new ItemBuilder(Material.PAPER).name("&bPlugin Channels").lore(channelLore).build()));

        List<String> modLore = new ArrayList<>();
        if (profile == null || profile.getDetectedMods().isEmpty()) {
            modLore.add("&aNo blocked/flagged mods detected");
        } else {
            for (String m : profile.getDetectedMods()) {
                modLore.add("&c- &f" + m);
            }
        }
        modLore.add("");
        modLore.add("&eClick to re-run mod probes");
        setItem(14, new GuiItem(
            new ItemBuilder(Material.ANVIL).name("&eDetected Mods").lore(modLore).build(),
            e -> {
                plugin.getTranslationProbeManager().runAllModProbes(target, viewer);
                viewer.sendMessage(TextUtil.toComponent("&aRe-running mod probes on &f" + target.getName()));
            }
        ));

        ProxyEvaluation proxyEval = profile != null
            ? plugin.getProxyDetectionManager().evaluate(profile.getProxyState().snapshot(plugin.getConfigManager().getProxySampleWindow()))
            : null;
        setItem(16, new GuiItem(new ItemBuilder(Material.COMPASS)
            .name("&dProxy & Violations")
            .lore(
                "&7Proxy Status: &f" + (proxyEval == null ? "Unknown" : ProxyDetectionManager.formatStatusLabel(proxyEval.status())),
                "&7Threat Level: &e" + (profile == null ? 0 : profile.getThreatLevel()),
                "&7Violations: &c" + (profile == null ? 0 : profile.getViolations().size())
            )
            .build()));

        setItem(22, new GuiItem(
            new ItemBuilder(Material.ARROW).name("&eBack to Players").build(),
            e -> new PlayerListGui(plugin, viewer, 0).open()
        ));

        fillEmpty(Material.GRAY_STAINED_GLASS_PANE);
    }
}
