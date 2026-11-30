package com.gigazelensky.antispoof.core;

import java.util.Objects;
import org.bukkit.entity.Player;

public final class ViolationReportedEvent {
    private final Player player;
    private final String violationType;
    private final String reason;
    private final String brand;

    public ViolationReportedEvent(Player player, String violationType, String reason, String brand) {
        this.player = Objects.requireNonNull(player, "player");
        this.violationType = Objects.requireNonNull(violationType, "violationType");
        this.reason = Objects.requireNonNull(reason, "reason");
        this.brand = brand;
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

    public String getBrand() {
        return brand;
    }
}
