package com.gigazelensky.antispoof.api.events;

import com.gigazelensky.antispoof.api.PlayerSnapshot;
import java.util.Objects;
import java.util.Optional;
import org.bukkit.Bukkit;
import org.bukkit.entity.Player;
import org.bukkit.event.Event;
import org.bukkit.event.HandlerList;
import org.jetbrains.annotations.NotNull;

public final class AntiSpoofViolationEvent extends Event {
    private static final HandlerList HANDLERS = new HandlerList();

    private final Player player;
    private final String violationType;
    private final String reason;
    private final String brand;
    private final PlayerSnapshot snapshot;

    public AntiSpoofViolationEvent(
        Player player,
        String violationType,
        String reason,
        String brand,
        PlayerSnapshot snapshot
    ) {
        super(!Bukkit.isPrimaryThread());
        this.player = Objects.requireNonNull(player, "player");
        this.violationType = Objects.requireNonNull(violationType, "violationType");
        this.reason = Objects.requireNonNull(reason, "reason");
        this.brand = brand;
        this.snapshot = snapshot;
    }

    public Player getPlayer() {
        return player;
    }

    public String getViolationType() {
        return violationType;
    }

    public String getReason() {
        return reason;
    }

    public Optional<String> getBrand() {
        return Optional.ofNullable(brand);
    }

    public Optional<PlayerSnapshot> getSnapshot() {
        return Optional.ofNullable(snapshot);
    }

    @Override
    public @NotNull HandlerList getHandlers() {
        return HANDLERS;
    }

    public static HandlerList getHandlerList() {
        return HANDLERS;
    }
}
