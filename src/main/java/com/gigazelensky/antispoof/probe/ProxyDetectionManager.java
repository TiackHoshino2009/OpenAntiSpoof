package com.gigazelensky.antispoof.probe;

import com.github.retrooper.packetevents.event.PacketListenerAbstract;
import com.github.retrooper.packetevents.event.PacketListenerPriority;
import com.github.retrooper.packetevents.event.PacketReceiveEvent;
import com.github.retrooper.packetevents.event.PacketSendEvent;
import com.github.retrooper.packetevents.protocol.packettype.PacketType;
import com.github.retrooper.packetevents.wrapper.play.client.WrapperPlayClientKeepAlive;
import com.github.retrooper.packetevents.wrapper.play.server.WrapperPlayServerKeepAlive;
import com.gigazelensky.antispoof.config.ConfigManager;
import com.gigazelensky.antispoof.core.AntiSpoofPlugin;
import com.gigazelensky.antispoof.core.ViolationType;
import com.gigazelensky.antispoof.data.PlayerProfile;
import com.gigazelensky.antispoof.data.ProxyEvaluation;
import com.gigazelensky.antispoof.data.ProxyMetrics;
import com.gigazelensky.antispoof.fingerprint.OsFingerprintManager;
import com.gigazelensky.antispoof.util.SchedulerUtil;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import org.bukkit.entity.Player;

/**
 * Compares passive TCP SYN-ACK handshake RTT against in-game PacketEvents KeepAlive RTT
 * to detect proxy/VPN tunneling (reconstructed from lIllIIlIIIIIlII + llIlIllllIIlIlI).
 */
public final class ProxyDetectionManager extends PacketListenerAbstract {
    private final AntiSpoofPlugin plugin;
    private final Map<UUID, PendingKeepAlive> pendingKeepAlives = new ConcurrentHashMap<>();
    private final Map<UUID, Boolean> alertedPlayers = new ConcurrentHashMap<>();

    private record PendingKeepAlive(long id, long sentAtNanos) {
    }

    public ProxyDetectionManager(AntiSpoofPlugin plugin) {
        super(PacketListenerPriority.MONITOR);
        this.plugin = plugin;
    }

    @Override
    public void onPacketSend(PacketSendEvent event) {
        if (event.getPacketType() != PacketType.Play.Server.KEEP_ALIVE) {
            return;
        }
        UUID uuid = event.getUser().getUUID();
        if (uuid == null) {
            return;
        }
        WrapperPlayServerKeepAlive wrapper = new WrapperPlayServerKeepAlive(event);
        pendingKeepAlives.put(uuid, new PendingKeepAlive(wrapper.getId(), System.nanoTime()));
    }

    @Override
    public void onPacketReceive(PacketReceiveEvent event) {
        if (event.getPacketType() != PacketType.Play.Client.KEEP_ALIVE) {
            return;
        }
        UUID uuid = event.getUser().getUUID();
        if (uuid == null) {
            return;
        }
        PendingKeepAlive pending = pendingKeepAlives.get(uuid);
        if (pending == null) {
            return;
        }
        WrapperPlayClientKeepAlive wrapper = new WrapperPlayClientKeepAlive(event);
        if (wrapper.getId() != pending.id()) {
            return;
        }
        pendingKeepAlives.remove(uuid);
        long rttMs = Math.max(0L, (System.nanoTime() - pending.sentAtNanos()) / 1_000_000L);
        recordSample(uuid, rttMs, "KEEPALIVE");
    }

    public void attachHandshakeRtt(Player player) {
        if (player == null || player.getAddress() == null) {
            return;
        }
        OsFingerprintManager fp = plugin.getOsFingerprintManager();
        if (fp == null) {
            return;
        }
        Optional<Long> rtt = fp.getCache().findHandshakeRttMs(player.getAddress());
        rtt.ifPresent(ms -> plugin.getOrCreateProfile(player.getUniqueId()).getProxyState().recordHandshakeRtt(ms));
    }

    public void recordSample(UUID uuid, long pingMs, String source) {
        if (uuid == null || !plugin.getConfigManager().isProxyDetectionEnabled()) {
            return;
        }
        Player player = plugin.getServer().getPlayer(uuid);
        if (player == null) {
            return;
        }
        if (plugin.getSurgeGuardManager().isSurgeActive()) {
            if (plugin.getConfigManager().isDebug()) {
                plugin.getLogger().info("Proxy detection bypassed by surge guard for " + player.getName());
            }
            return;
        }
        PlayerProfile profile = plugin.getOrCreateProfile(uuid);
        if (profile.getProxyState().snapshot(1).handshakeRttMs() <= 0L) {
            attachHandshakeRtt(player);
        }
        profile.getProxyState().recordPingSample(pingMs, source);

        ProxyMetrics metrics = profile.getProxyState().snapshot(plugin.getConfigManager().getProxySampleWindow());
        ProxyEvaluation eval = evaluate(metrics);
        if ((eval.suspected() || eval.warning()) && alertedPlayers.putIfAbsent(uuid, Boolean.TRUE) == null) {
            String type = eval.suspected() ? ViolationType.SUSPECTED_PROXY : ViolationType.POSSIBLE_PROXY;
            String reason = String.format("Proxy/VPN heuristic triggered (avgDiff=%.1fms, handshake=%dms, ping=%dms)",
                eval.averageDiffMs(), metrics.handshakeRttMs(), metrics.lastPingMs());
            SchedulerUtil.runGlobal(plugin, () -> {
                Player online = plugin.getServer().getPlayer(uuid);
                if (online != null) {
                    plugin.flagPlayer(online, type, reason);
                }
            });
        }
    }

    public ProxyEvaluation evaluate(ProxyMetrics metrics) {
        ConfigManager cfg = plugin.getConfigManager();
        boolean enabled = cfg.isProxyDetectionEnabled();
        OsFingerprintManager fp = plugin.getOsFingerprintManager();
        boolean snifferActive = fp != null && fp.isSnifferActive();
        int minSamples = cfg.getProxyMinSamples();
        int warnMs = cfg.getProxyWarnThresholdMs();
        int threshMs = cfg.getProxyThresholdMs();

        if (!enabled) {
            return new ProxyEvaluation(false, snifferActive, metrics, minSamples, warnMs, threshMs, 0, 0, 0, 0, false, false, "DISABLED");
        }
        if (metrics == null || metrics.handshakeRttMs() <= 0L) {
            return new ProxyEvaluation(true, snifferActive, metrics, minSamples, warnMs, threshMs, 0, 0, 0, 0, false, false, "NO_HANDSHAKE");
        }
        if (metrics.sampleCount() < minSamples) {
            return new ProxyEvaluation(true, snifferActive, metrics, minSamples, warnMs, threshMs,
                metrics.averageDiffMs(), metrics.minDiffMs(), metrics.maxDiffMs(), metrics.lastDiffMs(), false, false, "COLLECTING");
        }
        boolean suspected = metrics.averageDiffMs() >= threshMs;
        boolean warning = !suspected && metrics.averageDiffMs() >= warnMs;
        String status = suspected ? "SUSPECTED" : (warning ? "POSSIBLE" : "CLEAN");
        return new ProxyEvaluation(
            true,
            snifferActive,
            metrics,
            minSamples,
            warnMs,
            threshMs,
            metrics.averageDiffMs(),
            metrics.minDiffMs(),
            metrics.maxDiffMs(),
            metrics.lastDiffMs(),
            suspected,
            warning,
            status
        );
    }

    public static String formatStatusLabel(String status) {
        if (status == null) {
            return "Unknown";
        }
        return switch (status) {
            case "SUSPECTED" -> "Suspected Proxy";
            case "POSSIBLE" -> "Possible Proxy";
            case "CLEAN" -> "Clean";
            case "COLLECTING" -> "Collecting Samples";
            case "NO_HANDSHAKE" -> "No TCP Handshake";
            case "DISABLED" -> "Disabled";
            default -> status;
        };
    }

    public void clearPlayer(UUID uuid) {
        pendingKeepAlives.remove(uuid);
        alertedPlayers.remove(uuid);
    }
}
