package com.gigazelensky.antispoof.api.events;

import java.util.Objects;
import org.bukkit.Bukkit;
import org.bukkit.entity.Player;
import org.bukkit.event.Cancellable;
import org.bukkit.event.Event;
import org.bukkit.event.HandlerList;
import org.jetbrains.annotations.NotNull;

public final class AntiSpoofPrePunishmentEvent extends Event implements Cancellable {
    private static final HandlerList HANDLERS = new HandlerList();

    private final Player player;
    private final PunishmentTier punishmentTier;
    private final long threatLevel;
    private boolean cancelled;

    public AntiSpoofPrePunishmentEvent(Player player, PunishmentTier punishmentTier, long threatLevel) {
        super(!Bukkit.isPrimaryThread());
        this.player = Objects.requireNonNull(player, "player");
        this.punishmentTier = Objects.requireNonNull(punishmentTier, "punishmentTier");
        this.threatLevel = Math.max(0L, threatLevel);
    }

    @Override
    public @NotNull HandlerList getHandlers() {
        return HANDLERS;
    }

    public static HandlerList getHandlerList() {
        return HANDLERS;
    }

    public Player getPlayer() {
        return player;
    }

    public PunishmentTier getPunishmentTier() {
        return punishmentTier;
    }

    public long getThreatLevel() {
        return threatLevel;
    }

    @Override
    public boolean isCancelled() {
        return cancelled;
    }

    @Override
    public void setCancelled(boolean cancel) {
        this.cancelled = cancel;
    }
}
