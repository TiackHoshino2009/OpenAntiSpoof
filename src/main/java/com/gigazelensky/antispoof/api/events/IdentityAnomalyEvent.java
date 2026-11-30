package com.gigazelensky.antispoof.api.events;

import java.util.Collections;
import java.util.Map;
import java.util.Objects;
import org.bukkit.Bukkit;
import org.bukkit.entity.Player;
import org.bukkit.event.Event;
import org.bukkit.event.HandlerList;
import org.jetbrains.annotations.NotNull;

public final class IdentityAnomalyEvent extends Event {
    private static final HandlerList HANDLERS = new HandlerList();

    private final Player player;
    private final IdentityAnomalyType type;
    private final String description;
    private final Map<String, Object> context;

    public IdentityAnomalyEvent(
        Player player,
        IdentityAnomalyType type,
        String description,
        Map<String, Object> context
    ) {
        super(!Bukkit.isPrimaryThread());
        this.player = player;
        this.type = Objects.requireNonNull(type, "type");
        this.description = Objects.requireNonNull(description, "description");
        this.context = context == null ? Collections.emptyMap() : Collections.unmodifiableMap(context);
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

    public IdentityAnomalyType getType() {
        return type;
    }

    public String getDescription() {
        return description;
    }

    public Map<String, Object> getContext() {
        return context;
    }
}
