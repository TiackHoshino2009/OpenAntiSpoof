package com.gigazelensky.antispoof.data;

import com.gigazelensky.antispoof.core.AntiSpoofPlugin;
import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import java.io.BufferedWriter;
import java.io.File;
import java.io.FileWriter;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.logging.Level;
import org.bukkit.entity.Player;

/**
 * Per-player append-only JSON-lines log writer and reader (reconstructed from IllIIIllllllllI).
 */
public final class PlayerLogManager {
    private static final DateTimeFormatter TS_FMT = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss").withZone(ZoneId.systemDefault());
    private final AntiSpoofPlugin plugin;
    private final File logsDir;
    private final Gson gson = new GsonBuilder().disableHtmlEscaping().create();

    public PlayerLogManager(AntiSpoofPlugin plugin) {
        this.plugin = plugin;
        this.logsDir = new File(plugin.getDataFolder(), "logs");
        if (!logsDir.exists()) {
            logsDir.mkdirs();
        }
    }

    public File getLogsDir() {
        return logsDir;
    }

    public File getPlayerLogFile(UUID uniqueId) {
        return new File(logsDir, uniqueId + ".log");
    }

    public void log(Player player, LogType type, String message) {
        if (player == null || !plugin.getConfigManager().isLogsEnabled()) {
            return;
        }
        if (type == LogType.INFO && !plugin.getConfigManager().isLogsAlways()) {
            return;
        }
        UUID uuid = player.getUniqueId();
        PlayerProfile profile = plugin.getPlayerProfiles().get(uuid);
        OsInfo os = plugin.getOsInfo(uuid);
        PlayerSnapshotData snap = profile != null
            ? profile.toSnapshotData(
                plugin.getPlayerBrand(player),
                plugin.getPlayerVersion(player),
                plugin.getPlayerLocale(player),
                os != null ? os.getOsName() : "Unknown",
                plugin.isBedrock(player))
            : null;
        LogEntry entry = new LogEntry(System.currentTimeMillis(), type, message, snap);
        appendAsync(uuid, entry);
    }

    public void log(UUID uniqueId, LogType type, String message) {
        if (uniqueId == null || !plugin.getConfigManager().isLogsEnabled()) {
            return;
        }
        appendAsync(uniqueId, new LogEntry(System.currentTimeMillis(), type, message, null));
    }

    private void appendAsync(UUID uniqueId, LogEntry entry) {
        String line = "[" + TS_FMT.format(Instant.ofEpochMilli(entry.getTimestamp())) + "] [" + entry.getLogType().name() + "] "
            + entry.getMessage() + " | JSON:" + gson.toJson(entry);
        CompletableFuture.runAsync(() -> {
            File file = getPlayerLogFile(uniqueId);
            synchronized (this) {
                try (BufferedWriter bw = new BufferedWriter(new FileWriter(file, StandardCharsets.UTF_8, true))) {
                    bw.write(line);
                    bw.newLine();
                } catch (IOException e) {
                    plugin.getLogger().log(Level.WARNING, "Could not write log file for " + uniqueId, e);
                }
            }
        });
    }

    public List<LogEntry> readEntries(UUID uniqueId) {
        File file = getPlayerLogFile(uniqueId);
        if (!file.exists()) {
            return Collections.emptyList();
        }
        List<LogEntry> result = new ArrayList<>();
        try {
            for (String line : Files.readAllLines(file.toPath(), StandardCharsets.UTF_8)) {
                int marker = line.indexOf(" | JSON:");
                if (marker != -1) {
                    String json = line.substring(marker + " | JSON:".length()).trim();
                    try {
                        LogEntry parsed = gson.fromJson(json, LogEntry.class);
                        if (parsed != null) {
                            result.add(parsed);
                            continue;
                        }
                    } catch (Exception ignored) {
                    }
                }
                if (!line.isBlank()) {
                    LogType type = line.contains("[FLAG]") ? LogType.FLAG
                        : line.contains("[PUNISH]") ? LogType.PUNISH
                        : line.contains("[PROBE]") ? LogType.PROBE
                        : line.contains("[ADMIN]") ? LogType.ADMIN : LogType.INFO;
                    result.add(new LogEntry(file.lastModified(), type, line, null));
                }
            }
        } catch (IOException e) {
            plugin.getLogger().log(Level.WARNING, "Could not read log file for " + uniqueId, e);
        }
        return result;
    }

    public List<UUID> listLoggedPlayers() {
        File[] files = logsDir.listFiles((dir, name) -> name.endsWith(".log"));
        if (files == null) {
            return Collections.emptyList();
        }
        List<UUID> uuids = new ArrayList<>();
        for (File f : files) {
            String base = f.getName().substring(0, f.getName().length() - 4);
            try {
                uuids.add(UUID.fromString(base));
            } catch (IllegalArgumentException ignored) {
            }
        }
        return uuids;
    }
}
