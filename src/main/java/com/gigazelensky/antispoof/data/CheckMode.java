package com.gigazelensky.antispoof.data;

public enum CheckMode {
    SAFE,
    LEGACY;

    public static CheckMode parse(String raw, CheckMode fallback) {
        if (raw == null || raw.isBlank()) {
            return fallback;
        }
        try {
            return valueOf(raw.trim().toUpperCase(java.util.Locale.ROOT));
        } catch (IllegalArgumentException ignored) {
            return fallback;
        }
    }
}
