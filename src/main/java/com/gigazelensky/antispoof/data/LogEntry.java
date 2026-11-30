package com.gigazelensky.antispoof.data;

public final class LogEntry {
    private long timestamp;
    private LogType logType;
    private String message;
    private PlayerSnapshotData snapshot;

    public LogEntry() {
    }

    public LogEntry(long timestamp, LogType logType, String message, PlayerSnapshotData snapshot) {
        this.timestamp = timestamp;
        this.logType = logType == null ? LogType.INFO : logType;
        this.message = message == null ? "" : message;
        this.snapshot = snapshot;
    }

    public long getTimestamp() { return timestamp; }
    public LogType getLogType() { return logType; }
    public String getMessage() { return message; }
    public PlayerSnapshotData getSnapshot() { return snapshot; }
}
