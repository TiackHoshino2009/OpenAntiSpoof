package com.gigazelensky.antispoof.data;

import com.gigazelensky.antispoof.core.AntiSpoofPlugin;
import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Parses historical player log files to compute violation counts and leaderboard stats (reconstructed from IlIlIlIIIIlIIll).
 */
public final class LogReaderParser {
    private static final Pattern TOTAL_FLAGS_PATTERN = Pattern.compile("(?i)total\\s*flags\\s*:\\s*(\\d+)");
    private final AntiSpoofPlugin plugin;

    public LogReaderParser(AntiSpoofPlugin plugin) {
        this.plugin = plugin;
    }

    public CompletableFuture<Integer> getHistoricalViolationCount(UUID uniqueId) {
        return CompletableFuture.supplyAsync(() -> countViolations(uniqueId, TimeRange.ALL));
    }

    public int countViolations(UUID uniqueId, TimeRange range) {
        PlayerLogManager logMgr = plugin.getPlayerLogManager();
        if (logMgr == null || uniqueId == null) {
            return 0;
        }
        long cutoff = cutoffFor(range);
        File file = logMgr.getPlayerLogFile(uniqueId);
        if (!file.exists()) {
            return 0;
        }
        int count = 0;
        try {
            List<String> lines = Files.readAllLines(file.toPath(), StandardCharsets.UTF_8);
            for (String line : lines) {
                Matcher m = TOTAL_FLAGS_PATTERN.matcher(line);
                if (m.find()) {
                    count = Math.max(count, Integer.parseInt(m.group(1)));
                } else if (line.contains("[FLAG]") || line.contains("[PUNISH]")) {
                    if (cutoff <= 0L || file.lastModified() >= cutoff) {
                        count++;
                    }
                }
            }
        } catch (IOException | NumberFormatException ignored) {
        }
        return count;
    }

    public Map<UUID, Integer> getFlagLeaderboard(TimeRange range) {
        PlayerLogManager logMgr = plugin.getPlayerLogManager();
        if (logMgr == null) {
            return Collections.emptyMap();
        }
        Map<UUID, Integer> counts = new LinkedHashMap<>();
        for (UUID uuid : logMgr.listLoggedPlayers()) {
            int c = countViolations(uuid, range);
            if (c > 0) {
                counts.put(uuid, c);
            }
        }
        List<Map.Entry<UUID, Integer>> sorted = counts.entrySet().stream()
            .sorted((a, b) -> Integer.compare(b.getValue(), a.getValue()))
            .toList();
        Map<UUID, Integer> out = new LinkedHashMap<>();
        for (Map.Entry<UUID, Integer> e : sorted) {
            out.put(e.getKey(), e.getValue());
        }
        return out;
    }

    private static long cutoffFor(TimeRange range) {
        if (range == null || range == TimeRange.ALL) {
            return 0L;
        }
        long now = System.currentTimeMillis();
        return switch (range) {
            case WEEK -> now - TimeUnit.DAYS.toMillis(7L);
            case MONTH -> now - TimeUnit.DAYS.toMillis(30L);
            case ALL -> 0L;
        };
    }
}
