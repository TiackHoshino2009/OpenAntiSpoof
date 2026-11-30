package com.gigazelensky.antispoof.hook;

import com.gigazelensky.antispoof.core.AntiSpoofPlugin;
import me.clip.placeholderapi.expansion.PlaceholderExpansion;
import org.bukkit.OfflinePlayer;
import org.bukkit.entity.Player;
import org.jetbrains.annotations.NotNull;
import org.jetbrains.annotations.Nullable;

/**
 * PlaceholderAPI expansion exposing %antispoof_*% placeholders (reconstructed from IllllIllIIIlIIl).
 */
public final class AntiSpoofPlaceholderExpansion extends PlaceholderExpansion {
    private final AntiSpoofPlugin plugin;

    public AntiSpoofPlaceholderExpansion(AntiSpoofPlugin plugin) {
        this.plugin = plugin;
    }

    @Override
    public @NotNull String getIdentifier() {
        return "antispoof";
    }

    @Override
    public @NotNull String getAuthor() {
        return "GigaZelensky";
    }

    @Override
    public @NotNull String getVersion() {
        return plugin.getPluginMeta().getVersion();
    }

    @Override
    public boolean persist() {
        return true;
    }

    @Override
    public @Nullable String onRequest(OfflinePlayer player, @NotNull String params) {
        if (player == null) {
            return "";
        }
        Player online = player.getPlayer();
        return PlaceholderFormatter.resolveKey(plugin, online, player.getUniqueId(), params);
    }
}
