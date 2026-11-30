package com.gigazelensky.antispoof.data;

import java.util.List;

public record ProxyMetrics(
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
}
