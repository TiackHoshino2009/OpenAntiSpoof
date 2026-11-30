package com.gigazelensky.antispoof.config;

import java.util.List;

/**
 * Reusable rule describing an individual check's enablement, alerting, and punishment commands.
 */
public final class PunishmentRule {
    private final boolean enabled;
    private final boolean discordAlert;
    private final boolean punish;
    private final String alertMessage;
    private final String discordMessage;
    private final List<String> commands;

    public PunishmentRule(
        boolean enabled,
        boolean discordAlert,
        boolean punish,
        String alertMessage,
        String discordMessage,
        List<String> commands
    ) {
        this.enabled = enabled;
        this.discordAlert = discordAlert;
        this.punish = punish;
        this.alertMessage = alertMessage;
        this.discordMessage = discordMessage;
        this.commands = commands == null ? List.of() : List.copyOf(commands);
    }

    public boolean isEnabled() { return enabled; }
    public boolean isDiscordAlert() { return discordAlert; }
    public boolean isPunish() { return punish; }
    public String getAlertMessage() { return alertMessage; }
    public String getDiscordMessage() { return discordMessage; }
    public List<String> getCommands() { return commands; }
}
