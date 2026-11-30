package com.gigazelensky.antispoof.core;

import com.gigazelensky.antispoof.api.events.IdentityAnomalyType;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import org.bukkit.entity.Player;

public final class IdentityAnomalyInternalEvent {
    private final Player player;
    private final IdentityAnomalyType type;
    private final String description;
    private final Map<String, Object> context;

    public IdentityAnomalyInternalEvent(
        Player player,
        IdentityAnomalyType type,
        String description,
        Map<String, Object> context
    ) {
        this.player = Objects.requireNonNull(player, "player");
        this.type = Objects.requireNonNull(type, "type");
        this.description = Objects.requireNonNull(description, "description");
        this.context = context == null || context.isEmpty()
            ? Collections.emptyMap()
            : Collections.unmodifiableMap(new LinkedHashMap<>(context));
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
