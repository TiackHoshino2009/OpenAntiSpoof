package com.gigazelensky.antispoof.config;

import com.gigazelensky.antispoof.data.AssetCheckType;
import java.util.List;

/**
 * Configuration rule for resource-pack asset/mod detection probes (TEXTURES, FONT, CORRUPTION).
 */
public final class AssetProbeRule {
    private final String id;
    private final boolean enabled;
    private final AssetCheckType checkType;
    private final String targetPath;
    private final String displayName;
    private final boolean punish;
    private final boolean discordAlert;
    private final List<String> punishments;

    public AssetProbeRule(
        String id,
        boolean enabled,
        AssetCheckType checkType,
        String targetPath,
        String displayName,
        boolean punish,
        boolean discordAlert,
        List<String> punishments
    ) {
        this.id = id;
        this.enabled = enabled;
        this.checkType = checkType == null ? AssetCheckType.TEXTURES : checkType;
        this.targetPath = targetPath;
        this.displayName = displayName == null || displayName.isBlank() ? id : displayName;
        this.punish = punish;
        this.discordAlert = discordAlert;
        this.punishments = punishments == null ? List.of() : List.copyOf(punishments);
    }

    public String getId() { return id; }
    public boolean isEnabled() { return enabled; }
    public AssetCheckType getCheckType() { return checkType; }
    public String getTargetPath() { return targetPath; }
    public String getDisplayName() { return displayName; }
    public boolean isPunish() { return punish; }
    public boolean isDiscordAlert() { return discordAlert; }
    public List<String> getPunishments() { return punishments; }
}
