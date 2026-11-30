package com.gigazelensky.antispoof.data;

import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Live per-session verification state for a connected player (reconstructed from IlIlIlIIIIIIllI).
 */
public final class PlayerProfile {
    private final UUID uniqueId;
    private final long joinTimeMillis;
    private final ProxyState proxyState = new ProxyState();

    private final Set<String> channels = ConcurrentHashMap.newKeySet();
    private final Set<String> allChannels = ConcurrentHashMap.newKeySet();
    private final Set<String> filteredChannels = ConcurrentHashMap.newKeySet();
    private final Set<String> detectedMods = ConcurrentHashMap.newKeySet();
    private final Set<String> alertedMods = ConcurrentHashMap.newKeySet();
    private final Set<String> alertedKeys = ConcurrentHashMap.newKeySet();
    private final Set<String> alertedCombinations = ConcurrentHashMap.newKeySet();
    private final Set<String> violations = ConcurrentHashMap.newKeySet();
    private final Set<String> sessionViolations = ConcurrentHashMap.newKeySet();
    private final Set<String> lastTranslatedKeys = ConcurrentHashMap.newKeySet();
    private final Set<String> lastMissingKeys = ConcurrentHashMap.newKeySet();
    private final Set<String> flaggedMods = ConcurrentHashMap.newKeySet();
    private final Set<String> clientReportedMods = ConcurrentHashMap.newKeySet();

    private volatile ProbeStatus probeStatus = ProbeStatus.NOT_STARTED;
    private volatile boolean alreadyPunished;
    private volatile boolean initialChannelsRegistered;
    private volatile String virtualHost;
    private volatile long threatLevel;

    public PlayerProfile(UUID uniqueId) {
        this.uniqueId = uniqueId;
        this.joinTimeMillis = System.currentTimeMillis();
    }

    public UUID getUniqueId() { return uniqueId; }
    public long getJoinTimeMillis() { return joinTimeMillis; }
    public ProxyState getProxyState() { return proxyState; }

    public Set<String> getChannels() { return Collections.unmodifiableSet(channels); }
    public Set<String> getAllChannels() { return Collections.unmodifiableSet(allChannels); }
    public Set<String> getFilteredChannels() { return Collections.unmodifiableSet(filteredChannels); }
    public Set<String> getDetectedMods() { return Collections.unmodifiableSet(detectedMods); }
    public Set<String> getAlertedMods() { return Collections.unmodifiableSet(alertedMods); }
    public Set<String> getAlertedKeys() { return Collections.unmodifiableSet(alertedKeys); }
    public Set<String> getAlertedCombinations() { return Collections.unmodifiableSet(alertedCombinations); }
    public Set<String> getViolations() { return Collections.unmodifiableSet(violations); }
    public Set<String> getSessionViolations() { return Collections.unmodifiableSet(sessionViolations); }
    public Set<String> getLastTranslatedKeys() { return Collections.unmodifiableSet(lastTranslatedKeys); }
    public Set<String> getLastMissingKeys() { return Collections.unmodifiableSet(lastMissingKeys); }
    public Set<String> getFlaggedMods() { return Collections.unmodifiableSet(flaggedMods); }
    public Set<String> getClientReportedMods() { return Collections.unmodifiableSet(clientReportedMods); }

    public void addChannel(String channel, boolean filtered) {
        if (channel == null || channel.isBlank()) {
            return;
        }
        allChannels.add(channel);
        channels.add(channel);
        if (filtered) {
            filteredChannels.add(channel);
        }
    }

    public void addDetectedMod(String mod) {
        if (mod != null && !mod.isBlank()) {
            detectedMods.add(mod);
        }
    }

    public void addAlertedMod(String mod) {
        if (mod != null && !mod.isBlank()) {
            alertedMods.add(mod);
            flaggedMods.add(mod);
        }
    }

    public void addAlertedKey(String key) {
        if (key != null && !key.isBlank()) {
            alertedKeys.add(key);
        }
    }

    public void addAlertedCombination(String combo) {
        if (combo != null && !combo.isBlank()) {
            alertedCombinations.add(combo);
        }
    }

    public void addViolation(String reason) {
        if (reason != null && !reason.isBlank()) {
            violations.add(reason);
            sessionViolations.add(reason);
        }
    }

    public void addClientReportedMod(String mod) {
        if (mod != null && !mod.isBlank()) {
            clientReportedMods.add(mod);
        }
    }

    public void setLastProbeKeys(Set<String> translated, Set<String> missing) {
        lastTranslatedKeys.clear();
        if (translated != null) lastTranslatedKeys.addAll(translated);
        lastMissingKeys.clear();
        if (missing != null) lastMissingKeys.addAll(missing);
    }

    public ProbeStatus getProbeStatus() { return probeStatus; }
    public void setProbeStatus(ProbeStatus probeStatus) { this.probeStatus = probeStatus == null ? ProbeStatus.NOT_STARTED : probeStatus; }
    public boolean isAlreadyPunished() { return alreadyPunished; }
    public void setAlreadyPunished(boolean alreadyPunished) { this.alreadyPunished = alreadyPunished; }
    public boolean isInitialChannelsRegistered() { return initialChannelsRegistered; }
    public void setInitialChannelsRegistered(boolean initialChannelsRegistered) { this.initialChannelsRegistered = initialChannelsRegistered; }
    public String getVirtualHost() { return virtualHost; }
    public void setVirtualHost(String virtualHost) { this.virtualHost = virtualHost; }
    public long getThreatLevel() { return threatLevel; }
    public synchronized long addThreatLevel(long delta) {
        this.threatLevel = Math.max(0L, this.threatLevel + delta);
        return this.threatLevel;
    }
    public synchronized void setThreatLevel(long threatLevel) {
        this.threatLevel = Math.max(0L, threatLevel);
    }

    public PlayerSnapshotData toSnapshotData(String brand, String version, String locale, String os, boolean bedrock) {
        return new PlayerSnapshotData(
            brand,
            version,
            locale,
            os,
            bedrock,
            new LinkedHashSet<>(channels),
            new LinkedHashSet<>(detectedMods),
            new LinkedHashSet<>(violations),
            new LinkedHashSet<>(flaggedMods)
        );
    }
}
