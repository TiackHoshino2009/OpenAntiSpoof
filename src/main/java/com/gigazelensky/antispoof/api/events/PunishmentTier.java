package com.gigazelensky.antispoof.api.events;

import java.util.List;
import java.util.Objects;

public record PunishmentTier(
    String violationType,
    List<String> commands,
    String reason,
    String brand,
    String violatedChannel
) {
    public PunishmentTier {
        Objects.requireNonNull(violationType, "violationType");
        commands = commands == null ? List.of() : List.copyOf(commands);
        reason = reason == null ? "" : reason;
    }
}
