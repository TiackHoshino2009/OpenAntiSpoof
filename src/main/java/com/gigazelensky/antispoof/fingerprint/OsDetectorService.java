package com.gigazelensky.antispoof.fingerprint;

import com.gigazelensky.antispoof.config.ConfigManager;
import com.gigazelensky.antispoof.core.AntiSpoofPlugin;
import com.gigazelensky.antispoof.data.OsInfo;
import java.util.Optional;
import org.bukkit.entity.Player;

/**
 * High-level OS detection service combining Bedrock/Floodgate detection and passive TCP SYN fingerprinting.
 */
public final class OsDetectorService {
    private final AntiSpoofPlugin plugin;
    private final ConfigManager config;

    public OsDetectorService(AntiSpoofPlugin plugin, ConfigManager config) {
        this.plugin = plugin;
        this.config = config;
    }

    public boolean isEnabled() {
        return config != null && config.isOsDetectionEnabled();
    }

    public Optional<OsInfo> detectOs(Player player) {
        return detectOs(player, true);
    }

    public Optional<OsInfo> detectOs(Player player, boolean includeBedrock) {
        if (player == null || !isEnabled()) {
            return Optional.empty();
        }
        if (includeBedrock && plugin.isBedrock(player)) {
            OsInfo bedrock = new OsInfo("Bedrock", 1.0, "bedrock");
            plugin.cacheOsInfo(player.getUniqueId(), bedrock);
            return Optional.of(bedrock);
        }
        OsInfo cached = plugin.getOsInfo(player.getUniqueId());
        if (cached != null && !"Unknown".equalsIgnoreCase(cached.getOsName())) {
            return Optional.of(cached);
        }
        OsFingerprintManager fp = plugin.getOsFingerprintManager();
        if (fp != null && player.getAddress() != null) {
            Optional<OsInfo> detected = fp.classify(player.getAddress());
            if (detected.isPresent()) {
                plugin.cacheOsInfo(player.getUniqueId(), detected.get());
                return detected;
            }
        }
        return Optional.ofNullable(cached);
    }
}
