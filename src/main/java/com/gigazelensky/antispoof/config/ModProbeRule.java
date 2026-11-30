package com.gigazelensky.antispoof.config;

import com.gigazelensky.antispoof.data.ProbeKeyType;
import com.gigazelensky.antispoof.data.ProbeMode;
import java.util.List;

/**
 * Configuration rule for a single translation/keybind mod detection probe.
 */
public final class ModProbeRule {
    private final String label;
    private final boolean enabled;
    private final boolean notifyStaff;
    private final boolean discordAlert;
    private final boolean punish;
    private final boolean logOnly;
    private final String alertMessage;
    private final String discordMessage;
    private final List<String> keys;
    private final List<String> punishments;
    private final ProbeKeyType keyType;
    private final ProbeMode probeMode;
    private final boolean requireAllKeys;

    public ModProbeRule(
        String label,
        boolean enabled,
        boolean notifyStaff,
        boolean discordAlert,
        boolean punish,
        boolean logOnly,
        String alertMessage,
        String discordMessage,
        List<String> keys,
        List<String> punishments,
        ProbeKeyType keyType,
        ProbeMode probeMode,
        boolean requireAllKeys
    ) {
        this.label = label;
        this.enabled = enabled;
        this.notifyStaff = notifyStaff;
        this.discordAlert = discordAlert;
        this.punish = punish;
        this.logOnly = logOnly;
        this.alertMessage = alertMessage;
        this.discordMessage = discordMessage;
        this.keys = keys == null ? List.of() : List.copyOf(keys);
        this.punishments = punishments == null ? List.of() : List.copyOf(punishments);
        this.keyType = keyType == null ? ProbeKeyType.TRANSLATE : keyType;
        this.probeMode = probeMode == null ? ProbeMode.SIGN : probeMode;
        this.requireAllKeys = requireAllKeys;
    }

    public String getLabel() { return label; }
    public boolean isEnabled() { return enabled; }
    public boolean isNotifyStaff() { return notifyStaff; }
    public boolean isDiscordAlert() { return discordAlert; }
    public boolean isPunish() { return punish; }
    public boolean isLogOnly() { return logOnly; }
    public String getAlertMessage() { return alertMessage; }
    public String getDiscordMessage() { return discordMessage; }
    public List<String> getKeys() { return keys; }
    public List<String> getPunishments() { return punishments; }
    public ProbeKeyType getKeyType() { return keyType; }
    public ProbeMode getProbeMode() { return probeMode; }
    public boolean isRequireAllKeys() { return requireAllKeys; }
}
