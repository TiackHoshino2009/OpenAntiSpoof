package com.gigazelensky.antispoof.api;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

public record PlayerSnapshot(
    UUID uniqueId,
    String name,
    String clientBrand,
    String clientVersion,
    String locale,
    String operatingSystem,
    List<String> channels,
    List<String> filteredChannels,
    List<String> detectedMods,
    List<String> violations,
    ProxySnapshot proxy,
    boolean alreadyPunished,
    Instant joinTime
) {
}
