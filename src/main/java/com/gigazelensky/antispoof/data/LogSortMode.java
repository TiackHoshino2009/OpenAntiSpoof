package com.gigazelensky.antispoof.data;

public enum LogSortMode {
    FLAGS("Flags"),
    LOGS("Logs"),
    AVG_FLAGS("Average Flags"),
    ALPHABETICAL_AZ("A-Z"),
    ALPHABETICAL_ZA("Z-A"),
    LATEST("Latest"),
    OLDEST("Oldest");

    private final String label;

    LogSortMode(String label) {
        this.label = label;
    }

    public String getLabel() {
        return label;
    }

    public LogSortMode next() {
        LogSortMode[] vals = values();
        return vals[(ordinal() + 1) % vals.length];
    }
}
