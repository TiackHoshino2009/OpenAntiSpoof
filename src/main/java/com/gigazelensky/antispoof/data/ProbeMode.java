package com.gigazelensky.antispoof.data;

public enum ProbeMode {
    SIGN,
    ANVIL,
    BOTH;

    public static ProbeMode parse(String raw, ProbeMode fallback) {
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
