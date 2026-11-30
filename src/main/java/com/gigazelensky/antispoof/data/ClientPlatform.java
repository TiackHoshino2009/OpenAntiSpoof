package com.gigazelensky.antispoof.data;

import java.util.Locale;

public enum ClientPlatform {
    LUNAR("Lunar Client", "lunar"),
    FEATHER("Feather Client", "feather"),
    BADLION("Badlion Client", "blc"),
    LABYMOD("LabyMod", "laby");

    private final String displayName;
    private final String shortAlias;

    ClientPlatform(String displayName, String shortAlias) {
        this.displayName = displayName;
        this.shortAlias = shortAlias;
    }

    public String getDisplayName() {
        return displayName;
    }

    public String getShortAlias() {
        return shortAlias;
    }

    public static ClientPlatform parse(String raw) {
        if (raw == null || raw.isBlank()) {
            return null;
        }
        String norm = raw.trim().toLowerCase(Locale.ROOT).replace(" ", "").replace("-", "").replace("_", "");
        for (ClientPlatform p : values()) {
            if (p.name().toLowerCase(Locale.ROOT).equals(norm)
                || p.shortAlias.equals(norm)
                || p.displayName.toLowerCase(Locale.ROOT).replace(" ", "").equals(norm)) {
                return p;
            }
        }
        return null;
    }
}
