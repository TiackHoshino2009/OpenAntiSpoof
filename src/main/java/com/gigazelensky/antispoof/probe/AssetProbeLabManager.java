package com.gigazelensky.antispoof.probe;

import com.gigazelensky.antispoof.core.AntiSpoofPlugin;
import com.gigazelensky.antispoof.core.ViolationType;
import com.gigazelensky.antispoof.data.LogType;
import com.gigazelensky.antispoof.util.SchedulerUtil;
import com.gigazelensky.antispoof.util.TextUtil;
import io.papermc.paper.threadedregions.scheduler.ScheduledTask;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import net.kyori.adventure.text.Component;
import org.bukkit.command.CommandSender;
import org.bukkit.entity.Player;
import org.bukkit.event.EventHandler;
import org.bukkit.event.EventPriority;
import org.bukkit.event.Listener;
import org.bukkit.event.player.PlayerQuitEvent;
import org.bukkit.event.player.PlayerResourcePackStatusEvent;

/**
 * Multi-Pack Differential Asset Probe Lab (ports original IIllIlIIIIIIlII TEXTURES/FONT/CORRUPTION
 * + zero-width bitmap overflow + mod shader/asset corruption vs missing-asset control baseline).
 */
public final class AssetProbeLabManager implements Listener {
    private static final int PACK_FORMAT_1_20_6 = 32;

    private record ProbeSpec(String name, Map<String, byte[]> files) {
    }

    private record ProbeResult(String name, String status, long totalMs, long reloadMs, boolean fetched) {
    }

    private static final class LabRun {
        final UUID playerId;
        final CommandSender requester;
        final List<ProbeSpec> specs;
        final List<ProbeResult> results = new ArrayList<>();
        int index;
        UUID currentPackId;
        String currentToken;
        long sentAtMs;
        long downloadedAtMs;
        ScheduledTask timeoutTask;

        LabRun(UUID playerId, CommandSender requester, List<ProbeSpec> specs) {
            this.playerId = playerId;
            this.requester = requester;
            this.specs = specs;
        }
    }

    private final AntiSpoofPlugin plugin;
    private final ProbeHttpServer httpServer;
    private final Map<UUID, LabRun> activeRuns = new ConcurrentHashMap<>();

    public AssetProbeLabManager(AntiSpoofPlugin plugin, ProbeHttpServer httpServer) {
        this.plugin = plugin;
        this.httpServer = httpServer;
    }

    public boolean isAvailable() {
        return httpServer != null;
    }

    public void startLab(Player player, CommandSender requester) {
        if (player == null || !player.isOnline() || plugin.isBedrock(player)) {
            return;
        }
        if (httpServer == null) {
            notifyTarget(requester, player, "&c[AssetLab] HTTP probe server is not running.");
            return;
        }

        UUID uuid = player.getUniqueId();
        cancelRun(uuid, player);

        List<ProbeSpec> specs = buildSpecs();
        LabRun run = new LabRun(uuid, requester, specs);
        activeRuns.put(uuid, run);

        plugin.getLogger().info("[AssetLab] Starting " + specs.size() + "-pack differential Asset Probe on " + player.getName());
        notifyTarget(requester, player, "&b[AssetLab] &fRunning &e" + specs.size() + " &fAsset Probes (Control vs Meteor/OpSec/Fabric)...");
        dispatchNext(player, run);
    }

    private List<ProbeSpec> buildSpecs() {
        List<ProbeSpec> list = new ArrayList<>();

        // 0. CONTROL: Guaranteed non-existent bitmap (baseline on every client)
        list.add(new ProbeSpec("0_CONTROL_MISSING_BITMAP", mapOf(
            "assets/minecraft/font/default.json",
            "{\"providers\":[{\"type\":\"bitmap\",\"file\":\"antispoof_missing_999:nope.png\",\"ascent\":8,\"height\":8,\"chars\":[\"\\ue020\"]}]}"
        )));

        // 1. Original AntiSpoof TEXTURES probe: bitmap referencing meteor-client:meteor.png (resolves to assets/meteor-client/textures/meteor.png)
        list.add(new ProbeSpec("1_BITMAP_METEOR_LOGO", mapOf(
            "assets/minecraft/font/default.json",
            "{\"providers\":[{\"type\":\"bitmap\",\"file\":\"meteor-client:meteor.png\",\"ascent\":8,\"height\":8,\"chars\":[\"\\ue020\"]}]}"
        )));

        // 2. Zero-width bitmap overflow trap: 300 chars in 1 row -> if meteor-client:meteor.png exists (width < 300), cellWidth = width/300 = 0!
        StringBuilder chars300 = new StringBuilder();
        for (int i = 0; i < 300; i++) {
            chars300.append(String.format("\\u%04x", 0xE100 + i));
        }
        list.add(new ProbeSpec("2_BITMAP_METEOR_DIVZERO", mapOf(
            "assets/minecraft/font/default.json",
            "{\"providers\":[{\"type\":\"bitmap\",\"file\":\"meteor-client:meteor.png\",\"ascent\":8,\"height\":8,\"chars\":[\"" + chars300 + "\"]}]}"
        )));

        // 3. Zero-width bitmap overflow on vanilla/fabric/opsec icons (icon.png & textures/icons)
        list.add(new ProbeSpec("3_BITMAP_METEOR_ICONS_DIVZERO", mapOf(
            "assets/minecraft/font/default.json",
            "{\"providers\":["
                + "{\"type\":\"bitmap\",\"file\":\"meteor-client:icons/meteor.png\",\"ascent\":8,\"height\":8,\"chars\":[\"" + chars300 + "\"]},"
                + "{\"type\":\"bitmap\",\"file\":\"meteor-client:textures/meteor.png\",\"ascent\":8,\"height\":8,\"chars\":[\"" + chars300 + "\"]}"
                + "]}"
        )));

        // 4. Original AntiSpoof FONT probe: TTF provider pointing at Meteor's PNG/TTF
        list.add(new ProbeSpec("4_TTF_METEOR_PROBE", mapOf(
            "assets/minecraft/font/default.json",
            "{\"providers\":[{\"type\":\"ttf\",\"file\":\"meteor-client:JetBrainsMono-Regular.ttf\",\"size\":11.0,\"oversample\":1.0,\"shift\":[0.0,0.0]}]}"
        )));

        // 5. Original AntiSpoof CORRUPTION probe: corrupt Meteor shader + texture + font paths (Vanilla never reads these!)
        Map<String, byte[]> corruptFiles = new LinkedHashMap<>();
        byte[] garbage = "CORRUPT_NOT_VALID_GLSL_OR_PNG_{{{[[[".getBytes(StandardCharsets.UTF_8);
        corruptFiles.put("assets/meteor-client/shaders/pos_color.vert", garbage);
        corruptFiles.put("assets/meteor-client/shaders/pos_color.frag", garbage);
        corruptFiles.put("assets/meteor-client/shaders/text.frag", garbage);
        corruptFiles.put("assets/meteor-client/textures/meteor.png", garbage);
        corruptFiles.put("assets/meteor-client/fonts/JetBrainsMono-Regular.ttf", garbage);
        list.add(new ProbeSpec("5_CORRUPT_METEOR_ASSETS", corruptFiles));

        // 6. Corrupt Sodium/Iris/Fabric shaders (Vanilla never reads these namespaces)
        Map<String, byte[]> corruptSodium = new LinkedHashMap<>();
        corruptSodium.put("assets/sodium/shaders/blocks/block_layer_opaque.vsh", garbage);
        corruptSodium.put("assets/sodium/shaders/blocks/block_layer_opaque.fsh", garbage);
        corruptSodium.put("assets/sodium/shaders/include/fog.glsl", garbage);
        list.add(new ProbeSpec("6_CORRUPT_SODIUM_SHADERS", corruptSodium));

        return list;
    }

    private static Map<String, byte[]> mapOf(String path, String utf8) {
        Map<String, byte[]> m = new LinkedHashMap<>();
        m.put(path, utf8.getBytes(StandardCharsets.UTF_8));
        return m;
    }

    private void dispatchNext(Player player, LabRun run) {
        if (!player.isOnline() || activeRuns.get(run.playerId) != run) {
            return;
        }
        if (run.index >= run.specs.size()) {
            finishRun(player, run);
            return;
        }

        ProbeSpec spec = run.specs.get(run.index);
        UUID packId = UUID.randomUUID();
        String nonce = TranslationProbeManager.generateNonce();
        String token = "aslab-" + run.index + "-" + nonce + ".zip";

        byte[] zip = ProbeHttpServer.buildMultiFilePack(PACK_FORMAT_1_20_6, "AssetLab " + spec.name(), spec.files());
        byte[] sha1 = ProbeHttpServer.sha1(zip);
        String url = httpServer.registerPack(run.playerId, token, zip, false);

        run.currentPackId = packId;
        run.currentToken = token;
        run.sentAtMs = System.currentTimeMillis();
        run.downloadedAtMs = 0L;

        plugin.getLogger().info("[AssetLab] [" + (run.index + 1) + "/" + run.specs.size() + "] Pushing " + spec.name()
            + " to " + player.getName() + " bytes=" + zip.length);

        SchedulerUtil.runEntity(plugin, player, () -> {
            if (!player.isOnline()) return;
            try {
                player.addResourcePack(packId, url, sha1, null, true);
            } catch (Throwable t) {
                plugin.getLogger().warning("[AssetLab] addResourcePack error on " + spec.name() + ": " + t.getMessage());
                recordAndAdvance(player, run, "SEND_ERROR", false);
            }
        });

        SchedulerUtil.cancelQuietly(run.timeoutTask);
        int capturedIdx = run.index;
        run.timeoutTask = SchedulerUtil.runEntityDelayed(plugin, player, () -> {
            if (activeRuns.get(run.playerId) == run && run.index == capturedIdx) {
                boolean fetched = httpServer.wasFetched(token);
                recordAndAdvance(player, run, "TIMEOUT", fetched);
            }
        }, 160L); // 8s per pack
    }

    @EventHandler(priority = EventPriority.MONITOR)
    public void onPackStatus(PlayerResourcePackStatusEvent event) {
        Player player = event.getPlayer();
        if (player == null) return;
        LabRun run = activeRuns.get(player.getUniqueId());
        if (run == null || run.currentPackId == null || !run.currentPackId.equals(event.getID())) {
            return;
        }

        PlayerResourcePackStatusEvent.Status st = event.getStatus();
        long now = System.currentTimeMillis();
        boolean fetched = httpServer.wasFetched(run.currentToken);

        if (st == PlayerResourcePackStatusEvent.Status.ACCEPTED) {
            return;
        }
        if (st == PlayerResourcePackStatusEvent.Status.DOWNLOADED) {
            run.downloadedAtMs = now;
            return;
        }

        // Terminal status: SUCCESSFULLY_LOADED, FAILED_RELOAD, FAILED_DOWNLOAD, DECLINED, INVALID_URL, DISCARDED
        SchedulerUtil.cancelQuietly(run.timeoutTask);
        recordAndAdvance(player, run, st.name(), fetched);
    }

    private void recordAndAdvance(Player player, LabRun run, String status, boolean fetched) {
        ProbeSpec spec = run.specs.get(run.index);
        long now = System.currentTimeMillis();
        long totalMs = now - run.sentAtMs;
        long reloadMs = run.downloadedAtMs > 0 ? (now - run.downloadedAtMs) : -1L;

        run.results.add(new ProbeResult(spec.name(), status, totalMs, reloadMs, fetched));
        plugin.getLogger().info("[AssetLab:RESULT] " + player.getName()
            + " test=" + spec.name() + " status=" + status
            + " totalMs=" + totalMs + " reloadMs=" + reloadMs + " fetched=" + fetched);

        UUID packToRemove = run.currentPackId;
        run.currentPackId = null;
        run.index++;

        SchedulerUtil.runEntity(plugin, player, () -> {
            if (player.isOnline() && packToRemove != null) {
                try {
                    player.removeResourcePack(packToRemove);
                } catch (Throwable ignored) {
                }
            }
        });

        // Wait 30 ticks (1.5s) between packs so removals don't overlap
        SchedulerUtil.runEntityDelayed(plugin, player, () -> {
            if (player.isOnline() && activeRuns.get(run.playerId) == run) {
                dispatchNext(player, run);
            }
        }, 30L);
    }

    private void finishRun(Player player, LabRun run) {
        activeRuns.remove(run.playerId, run);
        SchedulerUtil.cancelQuietly(run.timeoutTask);
        httpServer.cleanupPlayer(run.playerId);

        String controlStatus = run.results.isEmpty() ? "UNKNOWN" : run.results.get(0).status();
        List<String> diffs = new ArrayList<>();
        StringBuilder table = new StringBuilder("[AssetLab:SUMMARY] " + player.getName() + " control=" + controlStatus);

        // Only compare bitmap-font probes against the bitmap control (`0_CONTROL_MISSING_BITMAP`)
        // to avoid false positives from non-bitmap packs that don't override font/default.json.
        for (int i = 0; i < run.results.size(); i++) {
            ProbeResult r = run.results.get(i);
            table.append("\n  - ").append(r.name())
                .append(" => status=").append(r.status())
                .append(" reloadMs=").append(r.reloadMs())
                .append(" fetched=").append(r.fetched());
            boolean isBitmapProbe = r.name().contains("_BITMAP_");
            if (i > 0 && isBitmapProbe && "FAILED_RELOAD".equals(controlStatus) && "SUCCESSFULLY_LOADED".equals(r.status())) {
                diffs.add(r.name() + ":SUCCESSFULLY_LOADED(vs control FAILED_RELOAD)");
            }
        }
        plugin.getLogger().info(table.toString());

        if (diffs.isEmpty()) {
            notifyTarget(run.requester, player, "&e[AssetLab] &fAll " + run.results.size()
                + " packs returned same status (&f" + controlStatus + "&e) — check console for reloadMs diffs.");
        } else {
            String msg = String.join("; ", diffs);
            plugin.getLogger().warning("[AssetLab:DETECTED] " + player.getName() + " differential hit: " + msg);
            plugin.getPlayerLogManager().log(player, LogType.FLAG, "[AssetLab] Differential hit: " + msg);
            plugin.flagPlayer(player, ViolationType.ASSET_DETECTED, "Asset differential hit: " + msg);
            notifyTarget(run.requester, player, "&c&l[AssetLab] DETECTED &e" + player.getName() + "&c: &f" + msg);
        }

        // Auto-chain into CommandBookProbe (exact AntiSpoof 1.5.0 OpSec book probe) on automatic join runs
        if (run.requester == null && player.isOnline() && plugin.getConfigManager().isCommandBookEnabled()
            && plugin.getCommandBookProbeManager() != null) {
            SchedulerUtil.runEntityDelayed(plugin, player, () -> {
                if (player.isOnline()) {
                    plugin.getCommandBookProbeManager().runBookProbe(player, null);
                }
            }, 30L);
        }
        if (plugin.getProbeFreezeManager() != null) {
            plugin.getProbeFreezeManager().tryUnfreezeIfClear(player);
        }
    }

    private void notifyTarget(CommandSender requester, Player target, String legacyMsg) {
        Component comp = TextUtil.toComponent(legacyMsg);
        if (requester != null) {
            requester.sendMessage(comp);
        } else if (target != null && target.isOnline() && (target.isOp() || target.hasPermission("antispoof.alerts"))) {
            target.sendMessage(comp);
        }
    }

    private void cancelRun(UUID uuid, Player player) {
        LabRun prev = activeRuns.remove(uuid);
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
        cancelRun(event.getPlayer().getUniqueId(), event.getPlayer());
    }

    public void shutdown() {
        for (LabRun r : activeRuns.values()) {
            SchedulerUtil.cancelQuietly(r.timeoutTask);
        }
        activeRuns.clear();
    }
}
