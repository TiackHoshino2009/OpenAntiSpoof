package com.gigazelensky.antispoof.data;

public record ProxyEvaluation(
    boolean enabled,
    boolean snifferActive,
    ProxyMetrics metrics,
    int minSamples,
    int warnThresholdMs,
    int thresholdMs,
    double averageDiffMs,
    double minDiffMs,
    double maxDiffMs,
    double lastDiffMs,
    boolean suspected,
    boolean warning,
    String status
) {
}
