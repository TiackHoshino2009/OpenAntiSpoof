package com.gigazelensky.antispoof.data;

public class OsInfo {
    private final String osName;
    private final double confidence;
    private final String source;

    public OsInfo(String osName, double confidence, String source) {
        this.osName = (osName == null || osName.isBlank()) ? "Unknown" : osName;
        this.confidence = Math.max(0.0, Math.min(confidence, 1.0));
        this.source = source == null ? "unknown" : source;
    }

    public String getOsName() {
        return osName;
    }

    public double getConfidence() {
        return confidence;
    }

    public String getSource() {
        return source;
    }
}
