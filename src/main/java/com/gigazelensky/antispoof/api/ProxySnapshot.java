package com.gigazelensky.antispoof.api;

import java.util.List;

public record ProxySnapshot(
    boolean enabled,
    boolean snifferActive,
    String status,
    String statusLabel,
    int minSamples,
    int warnThresholdMs,
    int thresholdMs,
    boolean hasHandshake,
    boolean hasEnoughSamples,
    boolean suspected,
    boolean warning,
    long handshakeRttMs,
    long lastPingMs,
    String lastPingSource,
    long lastDiffMs,
    double averageDiffMs,
    long minDiffMs,
    long maxDiffMs,
    int sampleCount,
    long lastSampleAt,
    List<Long> recentDiffs,
    List<Long> recentPings,
    List<Long> recentHandshakeRtts
) {
    public ProxySnapshot {
        recentDiffs = recentDiffs == null ? List.of() : List.copyOf(recentDiffs);
        recentPings = recentPings == null ? List.of() : List.copyOf(recentPings);
        recentHandshakeRtts = recentHandshakeRtts == null ? List.of() : List.copyOf(recentHandshakeRtts);
    }
}
