package com.gigazelensky.antispoof.hook;

import com.gigazelensky.antispoof.core.AntiSpoofPlugin;
import com.gigazelensky.antispoof.data.OsInfo;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.atomic.AtomicBoolean;
import org.bukkit.entity.Player;

/**
 * Async rate-limited Discord webhook embed notifier.
 * Strictly opt-in: does nothing unless `discord.enabled: true` and a valid webhook URL is configured.
 */
public final class DiscordWebhookNotifier {
    private static final int MAX_QUEUE = 128;
    private static final long MIN_INTERVAL_MS = 1_100L;

    private final AntiSpoofPlugin plugin;
    private final HttpClient httpClient;
    private final BlockingQueue<String> queue = new LinkedBlockingQueue<>(MAX_QUEUE);
    private final AtomicBoolean running = new AtomicBoolean(false);
    private Thread workerThread;

    public DiscordWebhookNotifier(AntiSpoofPlugin plugin) {
        this.plugin = plugin;
        this.httpClient = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(5))
            .build();
    }

    public void start() {
        if (!running.compareAndSet(false, true)) {
            return;
        }
        workerThread = new Thread(this::drainLoop, "AntiSpoof-DiscordWebhook");
        workerThread.setDaemon(true);
        workerThread.start();
    }

    public void sendAlert(Player player, String violationType, String reason, long threatLevel) {
        if (!plugin.getConfigManager().isDiscordEnabled()) {
            return;
        }
        String url = plugin.getConfigManager().getDiscordWebhookUrl();
        if (!isValidWebhookUrl(url)) {
            return;
        }
        String brand = player != null ? safe(plugin.getPlayerBrand(player), "Unknown") : "Unknown";
        String version = player != null ? safe(plugin.getPlayerVersion(player), "Unknown") : "Unknown";
        OsInfo osInfo = player != null ? plugin.getOsInfo(player.getUniqueId()) : null;
        String osName = osInfo != null ? osInfo.getOsName() : "Unknown";
        String playerName = player != null ? player.getName() : "Unknown";
        String uuidStr = player != null ? player.getUniqueId().toString() : "N/A";

        int color = threatLevel >= 25 ? 0xE74C3C : (threatLevel >= 12 ? 0xE67E22 : 0xF1C40F);
        String payload = buildEmbedJson(playerName, uuidStr, violationType, reason, brand, version, osName, threatLevel, color);
        queue.offer(payload);
    }

    private void drainLoop() {
        while (running.get()) {
            try {
                String payload = queue.take();
                String url = plugin.getConfigManager().getDiscordWebhookUrl();
                if (!plugin.getConfigManager().isDiscordEnabled() || !isValidWebhookUrl(url)) {
                    continue;
                }
                HttpRequest req = HttpRequest.newBuilder()
                    .uri(URI.create(url))
                    .timeout(Duration.ofSeconds(8))
                    .header("Content-Type", "application/json")
                    .header("User-Agent", "OpenAntiSpoof/1.5.0")
                    .POST(HttpRequest.BodyPublishers.ofString(payload, StandardCharsets.UTF_8))
                    .build();
                HttpResponse<String> resp = httpClient.send(req, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
                int code = resp.statusCode();
                if (code == 429) {
                    Thread.sleep(3_000L);
                } else if (code >= 400 && plugin.getConfigManager().isDebug()) {
                    plugin.getLogger().warning("[DiscordWebhook] HTTP " + code + ": " + resp.body());
                }
                Thread.sleep(MIN_INTERVAL_MS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                break;
            } catch (Throwable t) {
                if (plugin.getConfigManager().isDebug()) {
                    plugin.getLogger().warning("[DiscordWebhook] Send failed: " + t.getMessage());
                }
            }
        }
    }

    public void shutdown() {
        running.set(false);
        queue.clear();
        if (workerThread != null) {
            workerThread.interrupt();
        }
    }

    private static boolean isValidWebhookUrl(String url) {
        if (url == null || url.isBlank()) return false;
        String lower = url.toLowerCase();
        return lower.startsWith("https://discord.com/api/webhooks/")
            || lower.startsWith("https://discordapp.com/api/webhooks/")
            || lower.startsWith("https://canary.discord.com/api/webhooks/")
            || lower.startsWith("https://ptb.discord.com/api/webhooks/");
    }

    private static String buildEmbedJson(
        String playerName,
        String uuid,
        String violationType,
        String reason,
        String brand,
        String version,
        String osName,
        long threat,
        int color
    ) {
        return "{"
            + "\"embeds\":[{"
            + "\"title\":\"AntiSpoof Alert — " + esc(violationType) + "\","
            + "\"description\":\"" + esc(reason) + "\","
            + "\"color\":" + color + ","
            + "\"fields\":["
            + "{\"name\":\"Player\",\"value\":\"" + esc(playerName) + "\",\"inline\":true},"
            + "{\"name\":\"Brand\",\"value\":\"" + esc(brand) + "\",\"inline\":true},"
            + "{\"name\":\"Version\",\"value\":\"" + esc(version) + "\",\"inline\":true},"
            + "{\"name\":\"OS\",\"value\":\"" + esc(osName) + "\",\"inline\":true},"
            + "{\"name\":\"Threat Level\",\"value\":\"" + threat + "\",\"inline\":true},"
            + "{\"name\":\"UUID\",\"value\":\"`" + esc(uuid) + "`\",\"inline\":false}"
            + "],"
            + "\"footer\":{\"text\":\"OpenAntiSpoof-FullOpsec\"},"
            + "\"timestamp\":\"" + Instant.now().toString() + "\""
            + "}]}";
    }

    private static String safe(String v, String def) {
        return (v == null || v.isBlank()) ? def : v;
    }

    private static String esc(String s) {
        if (s == null) return "";
        return s.replace("\\", "\\\\")
            .replace("\"", "\\\"")
            .replace("\n", "\\n")
            .replace("\r", "");
    }
}
