package com.gigazelensky.antispoof.probe;

import com.gigazelensky.antispoof.config.AssetProbeRule;
import com.gigazelensky.antispoof.core.AntiSpoofPlugin;
import com.gigazelensky.antispoof.core.ViolationType;
import com.gigazelensky.antispoof.data.AssetCheckType;
import com.gigazelensky.antispoof.data.LogType;
import com.gigazelensky.antispoof.data.PlayerProfile;
import com.gigazelensky.antispoof.util.SchedulerUtil;
import io.papermc.paper.threadedregions.scheduler.ScheduledTask;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import org.bukkit.entity.Player;
import org.bukkit.event.EventHandler;
import org.bukkit.event.EventPriority;
import org.bukkit.event.Listener;
import org.bukkit.event.player.PlayerQuitEvent;
import org.bukkit.event.player.PlayerResourcePackStatusEvent;

/**
 * Config-driven Resource-Pack Asset Probe engine (ported from IIIIIIllllllIII + IIllIlIIIIIIlII):
 * supports TEXTURES (bitmap font provider with A/B missing-texture control verification),
 * FONT (TTF font provider with A/B missing-font control verification), and CORRUPTION probes.
 */
public final class AssetProbeListener implements Listener {
    private static final int PACK_FORMAT_1_20_6 = 32;
    private static final String CONTROL_MISSING_BITMAP = "antispoof_missing_ctrl:nope.png";
    private static final String CONTROL_MISSING_TTF = "antispoof_missing_ctrl:nope.ttf";

    private record QueuedPack(AssetProbeRule rule, AssetCheckType checkType, boolean control, String targetPath) {
    }

    private static final class PlayerAssetSession {
        final UUID playerId;
        final List<QueuedPack> queue;
        int index;
        UUID currentPackId;
        String currentToken;
        String bitmapControlStatus;
        String fontControlStatus;
        ScheduledTask timeoutTask;

        PlayerAssetSession(UUID playerId, List<QueuedPack> queue) {
            this.playerId = playerId;
            this.queue = queue;
        }
    }

    private final AntiSpoofPlugin plugin;
    private final ProbeHttpServer httpServer;
    private final Map<UUID, PlayerAssetSession> activeSessions = new ConcurrentHashMap<>();

    public AssetProbeListener(AntiSpoofPlugin plugin, ProbeHttpServer httpServer) {
        this.plugin = plugin;
        this.httpServer = httpServer;
    }

    public boolean isRunning(UUID uuid) {
        return uuid != null && activeSessions.containsKey(uuid);
    }

    public void startProbes(Player player) {
        if (player == null || !player.isOnline() || httpServer == null) {
            return;
        }
        if (!plugin.getConfigManager().isAssetProbeEnabled() || plugin.isBedrock(player)) {
            return;
        }

        List<AssetProbeRule> enabled = new ArrayList<>();
        boolean hasTextures = false;
        boolean hasFont = false;
        for (AssetProbeRule rule : plugin.getConfigManager().getAssetProbeRules()) {
            if (!rule.isEnabled() || rule.getTargetPath() == null || rule.getTargetPath().isBlank()) {
                continue;
            }
            enabled.add(rule);
            if (rule.getCheckType() == AssetCheckType.TEXTURES) hasTextures = true;
            if (rule.getCheckType() == AssetCheckType.FONT) hasFont = true;
        }
        if (enabled.isEmpty()) {
            return;
        }

        List<QueuedPack> queue = new ArrayList<>();
        String ctrlNonce = TranslationProbeManager.generateNonce();
        if (hasTextures) {
            queue.add(new QueuedPack(null, AssetCheckType.TEXTURES, true, "antispoof_missing_" + ctrlNonce + ":nope.png"));
        }
        if (hasFont) {
            queue.add(new QueuedPack(null, AssetCheckType.FONT, true, "antispoof_missing_" + ctrlNonce + ":nope.ttf"));
        }
        for (AssetProbeRule rule : enabled) {
            queue.add(new QueuedPack(rule, rule.getCheckType(), false, rule.getTargetPath()));
        }

        UUID uuid = player.getUniqueId();
        cancelSession(uuid, player);
        PlayerAssetSession session = new PlayerAssetSession(uuid, queue);
        activeSessions.put(uuid, session);
        dispatchNext(player, session);
    }

    private void dispatchNext(Player player, PlayerAssetSession session) {
        if (!player.isOnline() || activeSessions.get(session.playerId) != session) {
            return;
        }
        if (session.index >= session.queue.size()) {
            finishSession(player, session);
            return;
        }

        QueuedPack item = session.queue.get(session.index);
        String nonce = TranslationProbeManager.generateNonce();
        String label = item.control() ? ("ctrl-" + item.checkType().name().toLowerCase()) : item.rule().getId();
        String token = "asset-" + label + "-" + nonce + ".zip";
        UUID packId = UUID.randomUUID();

        byte[] zip = buildAssetProbePack(item.checkType(), item.targetPath(), label);
        byte[] hash = ProbeHttpServer.sha1(zip);
        String url = httpServer.registerPack(session.playerId, token, zip, false);

        session.currentPackId = packId;
        session.currentToken = token;

        if (plugin.getConfigManager().isDebug()) {
            plugin.getLogger().info("[AssetProbe] Sending " + label + " (" + item.checkType() + ") -> "
                + item.targetPath() + " to " + player.getName());
        }

        SchedulerUtil.runEntity(plugin, player, () -> {
            if (!player.isOnline()) return;
            try {
                player.addResourcePack(packId, url, hash, null, false);
            } catch (Throwable t) {
                if (plugin.getConfigManager().isDebug()) {
                    plugin.getLogger().warning("[AssetProbe] Failed to send pack " + label + ": " + t.getMessage());
                }
                advance(player, session, packId);
            }
        });

        SchedulerUtil.cancelQuietly(session.timeoutTask);
        int capturedIdx = session.index;
        session.timeoutTask = SchedulerUtil.runEntityDelayed(plugin, player, () -> {
            if (activeSessions.get(session.playerId) == session && session.index == capturedIdx) {
                advance(player, session, packId);
            }
        }, 160L);
    }

    /**
     * Exact IIllIlIIIIIIlII.G payload builder for TEXTURES, FONT, and CORRUPTION.
     */
    public static byte[] buildAssetProbePack(AssetCheckType type, String targetPath, String marker) {
        Map<String, byte[]> files = new LinkedHashMap<>();
        String escaped = escapeJson(targetPath);
        if (type == AssetCheckType.TEXTURES) {
            String json = "{\"providers\":[{\"type\":\"bitmap\",\"file\":\"" + escaped
                + "\",\"ascent\":8,\"height\":8,\"chars\":[\"\\ue020\"]}]}";
            files.put("assets/minecraft/font/default.json", json.getBytes(StandardCharsets.UTF_8));
        } else if (type == AssetCheckType.FONT) {
            String json = "{\"providers\":[{\"type\":\"ttf\",\"file\":\"" + escaped
                + "\",\"size\":11.0,\"oversample\":1.0,\"shift\":[0.0,0.0]}]}";
            files.put("assets/minecraft/font/default.json", json.getBytes(StandardCharsets.UTF_8));
        } else {
            // CORRUPTION: write invalid data to mod asset path
            files.put(targetPath, ("CORRUPTED_ASSET_PROBE_" + marker).getBytes(StandardCharsets.UTF_8));
        }
        return ProbeHttpServer.buildMultiFilePack(PACK_FORMAT_1_20_6, "AntiSpoof Asset " + marker, files);
    }

    @EventHandler(priority = EventPriority.MONITOR)
    public void onPackStatus(PlayerResourcePackStatusEvent event) {
        Player player = event.getPlayer();
        if (player == null) return;
        PlayerAssetSession session = activeSessions.get(player.getUniqueId());
        if (session == null || session.currentPackId == null || !session.currentPackId.equals(event.getID())) {
            return;
        }

        PlayerResourcePackStatusEvent.Status status = event.getStatus();
        if (status == PlayerResourcePackStatusEvent.Status.ACCEPTED || status == PlayerResourcePackStatusEvent.Status.DOWNLOADED) {
            return;
        }

        SchedulerUtil.cancelQuietly(session.timeoutTask);
        QueuedPack item = session.queue.get(session.index);
        UUID completedPackId = session.currentPackId;
        session.currentPackId = null;

        if (item.control()) {
            if (status == PlayerResourcePackStatusEvent.Status.DECLINED) {
                plugin.flagPlayer(player, ViolationType.ASSET_DECLINED, "Declined asset probe control pack (" + item.checkType() + ")");
                finishSession(player, session);
                return;
            }
            if (item.checkType() == AssetCheckType.TEXTURES) {
                session.bitmapControlStatus = status.name();
                // On 1.20.5+ (protocol >= 766), a missing bitmap in font/default.json MUST return FAILED_RELOAD.
                // Returning SUCCESSFULLY_LOADED proves a Resource-Pack Spoofer / Font-Sanitizer intercepted the pack!
                if (status == PlayerResourcePackStatusEvent.Status.SUCCESSFULLY_LOADED && isModernFontStrictProtocol(player)) {
                    String reason = "Impossible SUCCESSFULLY_LOADED on missing-bitmap control pack ("
                        + item.targetPath() + ") — Resource-Pack Spoofer / Anti-Probe sanitizer detected";
                    plugin.getLogger().warning("[AssetProbe:SPOOF] " + player.getName() + " -> " + reason);
                    plugin.getPlayerLogManager().log(player, LogType.FLAG, "[AssetProbe:SPOOF] " + reason);
                    plugin.flagPlayer(player, ViolationType.RESOURCE_PACK_SPOOF, reason);
                }
            } else if (item.checkType() == AssetCheckType.FONT) {
                session.fontControlStatus = status.name();
            }
            if (plugin.getConfigManager().isDebug()) {
                plugin.getLogger().info("[AssetProbe] Control(" + item.checkType() + ") for " + player.getName() + " = " + status);
            }
        } else {
            evaluateRuleResult(player, session, item.rule(), status);
        }

        advance(player, session, completedPackId);
    }

    private void evaluateRuleResult(Player player, PlayerAssetSession session, AssetProbeRule rule, PlayerResourcePackStatusEvent.Status status) {
        if (status == PlayerResourcePackStatusEvent.Status.DECLINED) {
            plugin.flagPlayer(player, ViolationType.ASSET_DECLINED, "Declined asset probe pack (" + rule.getDisplayName() + ")");
            return;
        }

        boolean detected = false;
        String detail = "";
        if (rule.getCheckType() == AssetCheckType.TEXTURES) {
            // A/B verified: missing control returned FAILED_RELOAD, real mod texture returns SUCCESSFULLY_LOADED
            if ("FAILED_RELOAD".equals(session.bitmapControlStatus) && status == PlayerResourcePackStatusEvent.Status.SUCCESSFULLY_LOADED) {
                detected = true;
                detail = "Bitmap texture asset exists (" + rule.getTargetPath() + ", control=FAILED_RELOAD)";
            }
        } else if (rule.getCheckType() == AssetCheckType.FONT) {
            if ("FAILED_RELOAD".equals(session.fontControlStatus) && status == PlayerResourcePackStatusEvent.Status.SUCCESSFULLY_LOADED) {
                detected = true;
                detail = "Font asset exists (" + rule.getTargetPath() + ", control=FAILED_RELOAD)";
            }
        } else if (rule.getCheckType() == AssetCheckType.CORRUPTION) {
            if (status == PlayerResourcePackStatusEvent.Status.FAILED_RELOAD) {
                detected = true;
                detail = "Corrupted mod asset triggered FAILED_RELOAD (" + rule.getTargetPath() + ")";
            }
        }

        if (plugin.getConfigManager().isDebug()) {
            plugin.getLogger().info("[AssetProbe] Rule " + rule.getId() + " (" + rule.getCheckType() + ") for "
                + player.getName() + " status=" + status + " detected=" + detected);
        }

        if (detected) {
            PlayerProfile profile = plugin.getOrCreateProfile(player.getUniqueId());
            profile.addDetectedMod(rule.getDisplayName());
            profile.addAlertedMod(rule.getDisplayName());
            plugin.getPlayerLogManager().log(player, LogType.PROBE, "Asset probe hit (" + rule.getCheckType() + "): " + rule.getDisplayName() + " - " + detail);
            plugin.flagPlayer(player, ViolationType.ASSET_DETECTED, "Detected mod asset [" + rule.getDisplayName() + "]: " + detail);
            if (rule.isPunish() && !rule.getPunishments().isEmpty()) {
                plugin.executePunishment(
                    player,
                    ViolationType.ASSET_DETECTED,
                    detail,
                    plugin.getPlayerBrand(player),
                    rule.getDisplayName(),
                    rule.getPunishments(),
                    profile.getThreatLevel()
                );
            }
        }
    }

    private void advance(Player player, PlayerAssetSession session, UUID packToRemove) {
        session.index++;
        SchedulerUtil.runEntity(plugin, player, () -> {
            if (player.isOnline() && packToRemove != null) {
                try {
                    player.removeResourcePack(packToRemove);
                } catch (Throwable ignored) {
                }
            }
        });
        SchedulerUtil.runEntityDelayed(plugin, player, () -> {
            if (player.isOnline() && activeSessions.get(session.playerId) == session) {
                dispatchNext(player, session);
            }
        }, 25L);
    }

    private void finishSession(Player player, PlayerAssetSession session) {
        activeSessions.remove(session.playerId, session);
        SchedulerUtil.cancelQuietly(session.timeoutTask);
        if (httpServer != null) {
            httpServer.cleanupPlayer(session.playerId);
        }
        if (plugin.getProbeFreezeManager() != null) {
            plugin.getProbeFreezeManager().tryUnfreezeIfClear(player);
        }
    }

    private void cancelSession(UUID uuid, Player player) {
        PlayerAssetSession prev = activeSessions.remove(uuid);
        if (prev == null) return;
        SchedulerUtil.cancelQuietly(prev.timeoutTask);
        if (prev.currentPackId != null && player != null && player.isOnline()) {
            try {
                player.removeResourcePack(prev.currentPackId);
            } catch (Throwable ignored) {
            }
        }
    }

    @EventHandler
    public void onQuit(PlayerQuitEvent event) {
        cancelSession(event.getPlayer().getUniqueId(), event.getPlayer());
    }

    public void shutdown() {
        for (PlayerAssetSession s : activeSessions.values()) {
            SchedulerUtil.cancelQuietly(s.timeoutTask);
        }
        activeSessions.clear();
    }

    private static boolean isModernFontStrictProtocol(Player player) {
        try {
            // 1.20.5 = protocol 766
            return player.getProtocolVersion() >= 766;
        } catch (Throwable ignored) {
            return true;
        }
    }

    private static String escapeJson(String s) {
        if (s == null) return "";
        return s.replace("\\", "\\\\").replace("\"", "\\\"");
    }
}
