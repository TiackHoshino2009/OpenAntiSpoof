package com.gigazelensky.antispoof.data;

import java.util.LinkedHashSet;
import java.util.Set;

/**
 * Serializable snapshot of a player's state embedded inside log entries.
 */
public final class PlayerSnapshotData {
    private String brand;
    private String version;
    private String locale;
    private String operatingSystem;
    private boolean bedrock;
    private Set<String> channels = new LinkedHashSet<>();
    private Set<String> detectedMods = new LinkedHashSet<>();
    private Set<String> violations = new LinkedHashSet<>();
    private Set<String> flaggedMods = new LinkedHashSet<>();

    public PlayerSnapshotData() {
    }

    public PlayerSnapshotData(
        String brand,
        String version,
        String locale,
        String operatingSystem,
        boolean bedrock,
        Set<String> channels,
        Set<String> detectedMods,
        Set<String> violations,
        Set<String> flaggedMods
    ) {
        this.brand = brand;
        this.version = version;
        this.locale = locale;
        this.operatingSystem = operatingSystem;
        this.bedrock = bedrock;
        if (channels != null) this.channels.addAll(channels);
        if (detectedMods != null) this.detectedMods.addAll(detectedMods);
        if (violations != null) this.violations.addAll(violations);
        if (flaggedMods != null) this.flaggedMods.addAll(flaggedMods);
    }

    public String getBrand() { return brand; }
    public String getVersion() { return version; }
    public String getLocale() { return locale; }
    public String getOperatingSystem() { return operatingSystem; }
    public boolean isBedrock() { return bedrock; }
    public Set<String> getChannels() { return channels; }
    public Set<String> getDetectedMods() { return detectedMods; }
    public Set<String> getViolations() { return violations; }
    public Set<String> getFlaggedMods() { return flaggedMods; }
}
