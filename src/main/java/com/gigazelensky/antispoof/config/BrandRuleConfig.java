package com.gigazelensky.antispoof.config;

import java.util.List;

/**
 * Configuration rule for a single client brand entry in brands-and-channels.yml / config.yml.
 */
public final class BrandRuleConfig {
    private final String id;
    private final boolean enabled;
    private final List<String> brandMatchers;
    private final List<String> requiredChannels;
    private final List<String> allowedChannels;
    private final List<String> blockedChannels;
    private final boolean notifyStaff;
    private final boolean discordAlert;
    private final boolean punish;
    private final String alertMessage;
    private final String discordMessage;
    private final List<String> punishments;
    private final boolean allowed;

    public BrandRuleConfig(
        String id,
        boolean enabled,
        List<String> brandMatchers,
        List<String> requiredChannels,
        List<String> allowedChannels,
        List<String> blockedChannels,
        boolean notifyStaff,
        boolean discordAlert,
        boolean punish,
        String alertMessage,
        String discordMessage,
        List<String> punishments,
        boolean allowed
    ) {
        this.id = id;
        this.enabled = enabled;
        this.brandMatchers = brandMatchers == null ? List.of() : List.copyOf(brandMatchers);
        this.requiredChannels = requiredChannels == null ? List.of() : List.copyOf(requiredChannels);
        this.allowedChannels = allowedChannels == null ? List.of() : List.copyOf(allowedChannels);
        this.blockedChannels = blockedChannels == null ? List.of() : List.copyOf(blockedChannels);
        this.notifyStaff = notifyStaff;
        this.discordAlert = discordAlert;
        this.punish = punish;
        this.alertMessage = alertMessage;
        this.discordMessage = discordMessage;
        this.punishments = punishments == null ? List.of() : List.copyOf(punishments);
        this.allowed = allowed;
    }

    public String getId() { return id; }
    public boolean isEnabled() { return enabled; }
    public List<String> getBrandMatchers() { return brandMatchers; }
    public List<String> getRequiredChannels() { return requiredChannels; }
    public List<String> getAllowedChannels() { return allowedChannels; }
    public List<String> getBlockedChannels() { return blockedChannels; }
    public boolean isNotifyStaff() { return notifyStaff; }
    public boolean isDiscordAlert() { return discordAlert; }
    public boolean isPunish() { return punish; }
    public String getAlertMessage() { return alertMessage; }
    public String getDiscordMessage() { return discordMessage; }
    public List<String> getPunishments() { return punishments; }
    public boolean isAllowed() { return allowed; }
}
