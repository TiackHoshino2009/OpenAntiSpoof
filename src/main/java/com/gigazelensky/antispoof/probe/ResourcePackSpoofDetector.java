package com.gigazelensky.antispoof.probe;

import com.github.retrooper.packetevents.PacketEvents;
import com.github.retrooper.packetevents.event.PacketListenerAbstract;
import com.github.retrooper.packetevents.event.PacketListenerPriority;
import com.github.retrooper.packetevents.event.PacketReceiveEvent;
import com.github.retrooper.packetevents.protocol.nbt.NBTByte;
import com.github.retrooper.packetevents.protocol.nbt.NBTCompound;
import com.github.retrooper.packetevents.protocol.nbt.NBTInt;
import com.github.retrooper.packetevents.protocol.nbt.NBTList;
import com.github.retrooper.packetevents.protocol.nbt.NBTString;
import com.github.retrooper.packetevents.protocol.packettype.PacketType;
import com.github.retrooper.packetevents.protocol.world.blockentity.BlockEntityTypes;
import com.github.retrooper.packetevents.protocol.world.states.WrappedBlockState;
import com.github.retrooper.packetevents.protocol.world.states.type.StateTypes;
import com.github.retrooper.packetevents.util.Vector3i;
import com.github.retrooper.packetevents.wrapper.play.client.WrapperPlayClientUpdateSign;
import com.github.retrooper.packetevents.wrapper.play.server.WrapperPlayServerBlockChange;
import com.github.retrooper.packetevents.wrapper.play.server.WrapperPlayServerBlockEntityData;
import com.github.retrooper.packetevents.wrapper.play.server.WrapperPlayServerCloseWindow;
import com.github.retrooper.packetevents.wrapper.play.server.WrapperPlayServerOpenSignEditor;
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
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import net.kyori.adventure.text.Component;
import org.bukkit.Location;
import org.bukkit.command.CommandSender;
import org.bukkit.entity.Player;
import org.bukkit.event.EventHandler;
import org.bukkit.event.EventPriority;
import org.bukkit.event.Listener;
import org.bukkit.event.player.PlayerQuitEvent;
import org.bukkit.event.player.PlayerResourcePackStatusEvent;

/**
 * 4-Layer Server Resource-Pack Spoofer Detector (catches Meteor ServerSpoof, Wurst/LiquidBounce
 * ResourcePackSpoof, NoServerPack, fake-accept / download-and-discard mods):
 *
 * Layer 1 — Bad-SHA1 Honeypot Pack (Stage A):
 *   Sends a tiny 1-time pack with a deliberately inverted SHA-1 hash.
 *   Real Vanilla downloads it, detects SHA-1 mismatch, and immediately returns FAILED_DOWNLOAD
 *   without reloading resources (zero loading screen).
 *   Packet spoofers blindly reply ACCEPTED -> SUCCESSFULLY_LOADED -> INSTANT DETECTION!
 *
 * Layer 2 — Zero-Fetch HTTP Check (Stage B):
 *   Sends a unique no-store pack URL. If client reports DOWNLOADED or SUCCESSFULLY_LOADED
 *   without ever hitting the HTTP server (`httpFetched == false`) -> INSTANT DETECTION!
 *
 * Layer 3 — Protocol State Machine & Reload Timing Check (Stage B):
 *   On 1.20.3+, real Vanilla strictly emits ACCEPTED -> DOWNLOADED -> SUCCESSFULLY_LOADED with
 *   realistic reload duration (>= 15ms). Skipped states or instantaneous (<15ms) reload -> FLAGGED!
 *
 * Layer 4 — Cryptographic Proof-of-Apply Sign Probe (Stage B):
 *   Embeds a secret one-time translation key (`antispoof.rpverify.<nonce> -> RP_OK_<secret>`)
 *   inside the pack. After SUCCESSFULLY_LOADED, verifies via Sign Probe that the client actually
 *   applied the pack rather than downloading & discarding it.
 */
public final class ResourcePackSpoofDetector extends PacketListenerAbstract implements Listener {
    private static final int PACK_FORMAT_1_20_6 = 32;
    private static final long MIN_RELOAD_MS = 15L;
    private static final long MIN_TOTAL_ACCEPT_TO_LOAD_MS = 20L;

    private enum Stage {
        STAGE_A_HONEYPOT,
        STAGE_B_WAIT_PACK,
        STAGE_B_SIGN_PROOF,
        STAGE_C_CORRUPT_MCMETA,
        DONE
    }

    private static final class SpoofSession {
        final UUID playerId;
        final CommandSender requester;
        final Runnable onComplete;
        final String nonce;
        final String secret;
        final String verifyKey;
        final String expectedTranslation;

        volatile Stage stage = Stage.STAGE_A_HONEYPOT;

        // Stage A (Honeypot)
        volatile UUID honeypotPackId;
        volatile String honeypotToken;
        volatile boolean honeypotSawAccepted;
        volatile long honeypotSentMs;

        // Stage A2 (Corrupt pack.mcmeta Honeypot — catches FAILED_RELOAD -> SUCCESSFULLY_LOADED spoofers)
        volatile UUID corruptMetaPackId;
        volatile String corruptMetaToken;
        volatile long corruptMetaSentMs;

        // Stage B (Proof-of-Apply)
        volatile UUID verifyPackId;
        volatile String verifyToken;
        volatile boolean verifySawAccepted;
        volatile boolean verifySawDownloaded;
        volatile long verifySentMs;
        volatile long verifyAcceptedMs;
        volatile long verifyDownloadedMs;
        volatile boolean verifyPackLoaded;

        // Stage B Sign proof
        volatile Vector3i fakePos;
        volatile String canaryKey;
        volatile String signNonce;
        volatile String vanillaKey;

        volatile ScheduledTask stageTimeoutTask;
        volatile ScheduledTask signCloseTask;
        volatile ScheduledTask signTimeoutTask;

        final List<String> hits = new ArrayList<>();

        SpoofSession(UUID playerId, CommandSender requester, Runnable onComplete, String nonce, String secret) {
            this.playerId = playerId;
            this.requester = requester;
            this.onComplete = onComplete;
            this.nonce = nonce;
            this.secret = secret;
            this.verifyKey = "antispoof.rpverify." + nonce;
            this.expectedTranslation = "RP_OK_" + secret;
        }
    }

    private final AntiSpoofPlugin plugin;
    private final ProbeHttpServer httpServer;
    private final Map<UUID, SpoofSession> sessions = new ConcurrentHashMap<>();

    public ResourcePackSpoofDetector(AntiSpoofPlugin plugin, ProbeHttpServer httpServer) {
        super(PacketListenerPriority.HIGHEST);
        this.plugin = plugin;
        this.httpServer = httpServer;
    }

    public boolean isAvailable() {
        return httpServer != null && plugin.getConfigManager().isRpSpoofCheckEnabled();
    }

    public boolean isRunning(UUID uuid) {
        return uuid != null && sessions.containsKey(uuid);
    }

    public void startCheck(Player player, CommandSender requester, Runnable onComplete) {
        if (player == null || !player.isOnline() || plugin.isBedrock(player)) {
            if (onComplete != null) onComplete.run();
            return;
        }
        if (httpServer == null) {
            notifyTarget(requester, player, "&c[RPSpoof] Probe HTTP server is not running.");
            if (onComplete != null) onComplete.run();
            return;
        }

        UUID uuid = player.getUniqueId();
        cancelSession(uuid, player, false);

        String nonce = TranslationProbeManager.generateNonce();
        String secret = TranslationProbeManager.generateNonce();
        SpoofSession s = new SpoofSession(uuid, requester, onComplete, nonce, secret);
        sessions.put(uuid, s);

        plugin.getLogger().info("[RPSpoof] Starting 4-layer Resource-Pack Spoofer check on " + player.getName() + " nonce=" + nonce);
        if (requester != null) {
            requester.sendMessage(TextUtil.toComponent("&b[RPSpoof] &fRunning 4-layer Resource-Pack Spoofer check on &e" + player.getName() + "&7..."));
        }

        if (plugin.getConfigManager().isRpSpoofHoneypotEnabled()) {
            startStageAHoneypot(player, s);
        } else if (plugin.getConfigManager().isRpSpoofProofOfApplyEnabled()) {
            startStageBVerifyPack(player, s);
        } else {
            finalizeSession(player, s);
        }
    }

    // =========================================================================
    // STAGE A: Bad-SHA1 Honeypot Pack (Zero screen reload on Vanilla!)
    // =========================================================================
    private void startStageAHoneypot(Player player, SpoofSession s) {
        s.stage = Stage.STAGE_A_HONEYPOT;
        s.honeypotPackId = UUID.randomUUID();
        s.honeypotToken = "rphoney-" + s.nonce + ".zip";
        s.honeypotSentMs = System.currentTimeMillis();

        byte[] payload = ("ANTISPOOF_HONEYPOT_" + s.nonce).getBytes(StandardCharsets.UTF_8);
        byte[] realSha1 = ProbeHttpServer.sha1(payload);
        // Deliberately invert every byte of SHA-1 so a real Vanilla client MUST fail hash verification!
        byte[] badSha1 = new byte[realSha1.length];
        for (int i = 0; i < realSha1.length; i++) {
            badSha1[i] = (byte) (~realSha1[i]);
        }

        String url = httpServer.registerPack(s.playerId, s.honeypotToken, payload, false);
        boolean required = plugin.getConfigManager().isRpSpoofRequirePack();

        if (plugin.getConfigManager().isDebug()) {
            plugin.getLogger().info("[RPSpoof:StageA] Pushing Bad-SHA1 honeypot pack to " + player.getName()
                + " packId=" + s.honeypotPackId + " url=" + url);
        }

        SchedulerUtil.runEntity(plugin, player, () -> {
            if (!player.isOnline()) return;
            try {
                player.addResourcePack(s.honeypotPackId, url, badSha1, null, required);
            } catch (Throwable t) {
                plugin.getLogger().warning("[RPSpoof:StageA] addResourcePack error: " + t.getMessage());
                advanceFromStageA(player, s, false);
            }
        });

        SchedulerUtil.cancelQuietly(s.stageTimeoutTask);
        s.stageTimeoutTask = SchedulerUtil.runEntityDelayed(plugin, player, () -> {
            if (sessions.get(s.playerId) == s && s.stage == Stage.STAGE_A_HONEYPOT) {
                boolean fetched = httpServer.wasFetched(s.honeypotToken);
                plugin.getLogger().info("[RPSpoof:StageA] Honeypot timed out for " + player.getName()
                    + " (accepted=" + s.honeypotSawAccepted + ", httpFetched=" + fetched + ")");
                advanceFromStageA(player, s, false);
            }
        }, 120L); // 6s max
    }

    private void advanceFromStageA(Player player, SpoofSession s, boolean wasLoadedBySpoofer) {
        SchedulerUtil.cancelQuietly(s.stageTimeoutTask);
        // Only send removeResourcePack if a spoofer falsely claimed it loaded (never on FAILED_DOWNLOAD)
        if (wasLoadedBySpoofer && s.honeypotPackId != null && player.isOnline()) {
            try {
                player.removeResourcePack(s.honeypotPackId);
            } catch (Throwable ignored) {
            }
        }
        if (plugin.getConfigManager().isRpSpoofProofOfApplyEnabled()) {
            SchedulerUtil.runEntityDelayed(plugin, player, () -> {
                if (player.isOnline() && sessions.get(s.playerId) == s) {
                    startStageBVerifyPack(player, s);
                }
            }, 6L);
        } else {
            SchedulerUtil.runEntityDelayed(plugin, player, () -> {
                if (player.isOnline() && sessions.get(s.playerId) == s) {
                    startStageCCorruptMcmeta(player, s);
                }
            }, 6L);
        }
    }

    // =========================================================================
    // STAGE C: Valid-SHA1 ZIP with Malformed pack.mcmeta (runs AFTER Stage B so rollback never races Stage B!)
    // =========================================================================
    private void startStageCCorruptMcmeta(Player player, SpoofSession s) {
        s.stage = Stage.STAGE_C_CORRUPT_MCMETA;
        s.corruptMetaPackId = UUID.randomUUID();
        s.corruptMetaToken = "rphoney-meta-" + s.nonce + ".zip";
        s.corruptMetaSentMs = System.currentTimeMillis();

        byte[] zip = buildCorruptMcmetaZip(s.nonce);
        byte[] sha1 = ProbeHttpServer.sha1(zip);
        String url = httpServer.registerPack(s.playerId, s.corruptMetaToken, zip, false);
        boolean required = plugin.getConfigManager().isRpSpoofRequirePack();

        if (plugin.getConfigManager().isDebug()) {
            plugin.getLogger().info("[RPSpoof:StageC] Pushing Corrupt-pack.mcmeta honeypot to " + player.getName()
                + " packId=" + s.corruptMetaPackId + " bytes=" + zip.length);
        }

        SchedulerUtil.runEntity(plugin, player, () -> {
            if (!player.isOnline()) return;
            try {
                player.addResourcePack(s.corruptMetaPackId, url, sha1, null, required);
            } catch (Throwable t) {
                finishAfterStageC(player, s, false);
            }
        });

        SchedulerUtil.cancelQuietly(s.stageTimeoutTask);
        s.stageTimeoutTask = SchedulerUtil.runEntityDelayed(plugin, player, () -> {
            if (sessions.get(s.playerId) == s && s.stage == Stage.STAGE_C_CORRUPT_MCMETA) {
                plugin.getLogger().info("[RPSpoof:StageC] Corrupt-mcmeta timed out for " + player.getName());
                finishAfterStageC(player, s, false);
            }
        }, 140L);
    }

    private void finishAfterStageC(Player player, SpoofSession s, boolean wasLoadedBySpoofer) {
        SchedulerUtil.cancelQuietly(s.stageTimeoutTask);
        if (wasLoadedBySpoofer && s.corruptMetaPackId != null && player.isOnline()) {
            try {
                player.removeResourcePack(s.corruptMetaPackId);
            } catch (Throwable ignored) {
            }
        }
        finalizeSession(player, s);
    }

    private static byte[] buildCorruptMcmetaZip(String nonce) {
        try (java.io.ByteArrayOutputStream baos = new java.io.ByteArrayOutputStream();
             java.util.zip.ZipOutputStream zos = new java.util.zip.ZipOutputStream(baos, StandardCharsets.UTF_8)) {
            zos.putNextEntry(new java.util.zip.ZipEntry("pack.mcmeta"));
            zos.write(("{\"pack\":{INVALID_MCMETA_HONEYPOT_" + nonce).getBytes(StandardCharsets.UTF_8));
            zos.closeEntry();
            zos.finish();
            return baos.toByteArray();
        } catch (Exception e) {
            return new byte[0];
        }
    }

    // =========================================================================
    // STAGE B: Valid Proof-of-Apply Pack + HTTP Fetch + Sequence + Timing + Sign Proof
    // =========================================================================
    private void startStageBVerifyPack(Player player, SpoofSession s) {
        s.stage = Stage.STAGE_B_WAIT_PACK;
        s.verifyPackId = UUID.randomUUID();
        s.verifyToken = "rpverify-" + s.nonce + ".zip";
        s.verifySentMs = System.currentTimeMillis();

        String rawLocale = plugin.getPlayerLocales().getOrDefault(s.playerId,
            player.locale() != null ? player.locale().toString() : "en_us");
        String normLocale = normalizeLocale(rawLocale);

        String langJson = "{\n  \"" + s.verifyKey + "\": \"" + s.expectedTranslation + "\"\n}\n";
        byte[] langBytes = langJson.getBytes(StandardCharsets.UTF_8);

        Map<String, byte[]> files = new LinkedHashMap<>();
        files.put("assets/minecraft/lang/en_us.json", langBytes);
        if (!"en_us".equals(normLocale)) {
            files.put("assets/minecraft/lang/" + normLocale + ".json", langBytes);
        }

        byte[] zip = ProbeHttpServer.buildMultiFilePack(PACK_FORMAT_1_20_6, "AntiSpoof Verify " + s.nonce, files);
        byte[] sha1 = ProbeHttpServer.sha1(zip);
        String url = httpServer.registerPack(s.playerId, s.verifyToken, zip, false);
        boolean required = plugin.getConfigManager().isRpSpoofRequirePack();

        if (plugin.getConfigManager().isDebug()) {
            plugin.getLogger().info("[RPSpoof:StageB] Pushing Proof-of-Apply pack to " + player.getName()
                + " packId=" + s.verifyPackId + " locale=" + normLocale + " key=" + s.verifyKey);
        }

        SchedulerUtil.runEntity(plugin, player, () -> {
            if (!player.isOnline()) return;
            try {
                player.addResourcePack(s.verifyPackId, url, sha1, null, required);
            } catch (Throwable t) {
                plugin.getLogger().warning("[RPSpoof:StageB] addResourcePack error: " + t.getMessage());
                finalizeSession(player, s);
            }
        });

        SchedulerUtil.cancelQuietly(s.stageTimeoutTask);
        s.stageTimeoutTask = SchedulerUtil.runEntityDelayed(plugin, player, () -> {
            if (sessions.get(s.playerId) == s && s.stage == Stage.STAGE_B_WAIT_PACK) {
                boolean fetched = httpServer.wasFetched(s.verifyToken);
                plugin.getLogger().warning("[RPSpoof:StageB] Proof-of-Apply pack timed out for " + player.getName()
                    + " (accepted=" + s.verifySawAccepted + ", downloaded=" + s.verifySawDownloaded + ", fetched=" + fetched + ")");
                finalizeSession(player, s);
            }
        }, 200L);
    }

    @EventHandler(priority = EventPriority.MONITOR)
    public void onPackStatus(PlayerResourcePackStatusEvent event) {
        Player player = event.getPlayer();
        if (player == null) return;
        SpoofSession s = sessions.get(player.getUniqueId());
        if (s == null) return;

        UUID packId = event.getID();
        PlayerResourcePackStatusEvent.Status st = event.getStatus();
        long now = System.currentTimeMillis();

        // --- Stage A: Bad-SHA1 Honeypot ---
        if (s.stage == Stage.STAGE_A_HONEYPOT && s.honeypotPackId != null && s.honeypotPackId.equals(packId)) {
            boolean fetched = httpServer.wasFetched(s.honeypotToken);
            if (plugin.getConfigManager().isDebug()) {
                plugin.getLogger().info("[RPSpoof:StageA] " + player.getName()
                    + " status=" + st + " elapsedMs=" + (now - s.honeypotSentMs) + " httpFetched=" + fetched);
            }
            switch (st) {
                case ACCEPTED -> s.honeypotSawAccepted = true;
                case DOWNLOADED -> {
                    if (!fetched) {
                        s.hits.add("RP_SPOOF_HONEYPOT_FAKE_DOWNLOAD(httpFetched=false)");
                    }
                }
                case SUCCESSFULLY_LOADED -> {
                    // IMPOSSIBLE on Vanilla: SHA-1 was deliberately inverted!
                    s.hits.add("RP_SPOOF_HONEYPOT_LOADED(acceptedBadSha1Pack,httpFetched=" + fetched
                        + ",elapsedMs=" + (now - s.honeypotSentMs) + ")");
                    advanceFromStageA(player, s, true);
                }
                case FAILED_DOWNLOAD, FAILED_RELOAD, INVALID_URL -> {
                    // Expected legitimate Vanilla behavior!
                    if (plugin.getConfigManager().isDebug()) {
                        plugin.getLogger().info("[RPSpoof:StageA] " + player.getName()
                            + " correctly rejected Bad-SHA1 honeypot (" + st + ", httpFetched=" + fetched + ")");
                    }
                    advanceFromStageA(player, s, false);
                }
                case DECLINED, DISCARDED -> {
                    if (plugin.getConfigManager().isDebug()) {
                        plugin.getLogger().info("[RPSpoof:StageA] " + player.getName() + " declined/discarded honeypot (" + st + ")");
                    }
                    advanceFromStageA(player, s, false);
                }
            }
            return;
        }

        // --- Stage C: Corrupt pack.mcmeta Honeypot ---
        if (s.stage == Stage.STAGE_C_CORRUPT_MCMETA && s.corruptMetaPackId != null && s.corruptMetaPackId.equals(packId)) {
            boolean fetched = httpServer.wasFetched(s.corruptMetaToken);
            if (plugin.getConfigManager().isDebug()) {
                plugin.getLogger().info("[RPSpoof:StageC] " + player.getName()
                    + " status=" + st + " elapsedMs=" + (now - s.corruptMetaSentMs) + " httpFetched=" + fetched);
            }
            switch (st) {
                case ACCEPTED -> {
                }
                case DOWNLOADED -> {
                    if (!fetched) {
                        s.hits.add("RP_SPOOF_CORRUPT_META_NO_FETCH");
                    }
                }
                case SUCCESSFULLY_LOADED -> {
                    // IMPOSSIBLE on Vanilla: pack.mcmeta JSON is syntactically invalid!
                    s.hits.add("RP_SPOOF_CORRUPT_MCMETA_LOADED(fakedSuccessOnBrokenPack,httpFetched=" + fetched
                        + ",elapsedMs=" + (now - s.corruptMetaSentMs) + ")");
                    finishAfterStageC(player, s, true);
                }
                case FAILED_RELOAD, FAILED_DOWNLOAD, INVALID_URL -> {
                    if (plugin.getConfigManager().isDebug()) {
                        plugin.getLogger().info("[RPSpoof:StageC] " + player.getName()
                            + " correctly rejected Corrupt-pack.mcmeta (" + st + ")");
                    }
                    finishAfterStageC(player, s, false);
                }
                case DECLINED, DISCARDED -> finishAfterStageC(player, s, false);
            }
            return;
        }

        // --- Stage B: Valid Proof-of-Apply Pack ---
        if (s.stage == Stage.STAGE_B_WAIT_PACK && s.verifyPackId != null && s.verifyPackId.equals(packId)) {
            boolean fetched = httpServer.wasFetched(s.verifyToken);
            if (plugin.getConfigManager().isDebug()) {
                plugin.getLogger().info("[RPSpoof:StageB] " + player.getName()
                    + " status=" + st + " elapsedMs=" + (now - s.verifySentMs) + " httpFetched=" + fetched);
            }
            switch (st) {
                case ACCEPTED -> {
                    s.verifySawAccepted = true;
                    s.verifyAcceptedMs = now;
                }
                case DOWNLOADED -> {
                    s.verifySawDownloaded = true;
                    s.verifyDownloadedMs = now;
                    if (!fetched) {
                        s.hits.add("RP_SPOOF_NO_HTTP_FETCH_ON_DOWNLOADED");
                    }
                }
                case SUCCESSFULLY_LOADED -> {
                    s.verifyPackLoaded = true;
                    SchedulerUtil.cancelQuietly(s.stageTimeoutTask);

                    // Layer 2: HTTP fetch check
                    if (!fetched) {
                        s.hits.add("RP_SPOOF_NO_HTTP_FETCH(claimedLoadedWithoutDownloading)");
                    }

                    // Layer 3: State-machine sequence & timing checks
                    if (!s.verifySawAccepted) {
                        s.hits.add("RP_SPOOF_SKIPPED_ACCEPTED");
                    }
                    if (!s.verifySawDownloaded && isModernProtocol(player)) {
                        s.hits.add("RP_SPOOF_SKIPPED_DOWNLOADED");
                    }
                    if (s.verifyAcceptedMs > 0) {
                        long totalLoadMs = now - s.verifyAcceptedMs;
                        if (totalLoadMs < MIN_TOTAL_ACCEPT_TO_LOAD_MS) {
                            s.hits.add("RP_SPOOF_INSTANT_TOTAL_LOAD(" + totalLoadMs + "ms)");
                        }
                    }
                    if (s.verifyDownloadedMs > 0) {
                        long reloadMs = now - s.verifyDownloadedMs;
                        if (reloadMs < MIN_RELOAD_MS) {
                            s.hits.add("RP_SPOOF_INSTANT_RELOAD(" + reloadMs + "ms)");
                        }
                    }

                    // Layer 4: Cryptographic Proof-of-Apply Sign Probe (8 ticks after load)
                    SchedulerUtil.runEntityDelayed(plugin, player, () -> {
                        if (player.isOnline() && sessions.get(s.playerId) == s) {
                            dispatchSignProof(player, s);
                        }
                    }, 8L);
                }
                case DECLINED -> {
                    SchedulerUtil.cancelQuietly(s.stageTimeoutTask);
                    if (plugin.getConfigManager().isDebug()) {
                        plugin.getLogger().info("[RPSpoof:StageB] " + player.getName() + " declined verify pack.");
                    }
                    finalizeSession(player, s);
                }
                case FAILED_DOWNLOAD, FAILED_RELOAD, INVALID_URL, DISCARDED -> {
                    SchedulerUtil.cancelQuietly(s.stageTimeoutTask);
                    plugin.getLogger().warning("[RPSpoof:StageB] " + player.getName()
                        + " failed valid verify pack: status=" + st + " httpFetched=" + fetched);
                    finalizeSession(player, s);
                }
            }
        }
    }

    // =========================================================================
    // LAYER 4: Proof-of-Apply Sign Probe (catches download-and-discard spoofers!)
    // =========================================================================
    private void dispatchSignProof(Player player, SpoofSession s) {
        s.stage = Stage.STAGE_B_SIGN_PROOF;
        Location loc = player.getLocation();
        int fakeY = Math.max(loc.getWorld().getMinHeight(), loc.getBlockY() - 6);
        Vector3i fakePos = new Vector3i(loc.getBlockX(), fakeY, loc.getBlockZ());

        s.fakePos = fakePos;
        s.canaryKey = TranslationProbeManager.generateCanaryKey();
        s.signNonce = TranslationProbeManager.generateNonce();
        s.vanillaKey = TranslationProbeManager.randomVanillaBaselineKey();

        try {
            var user = PacketEvents.getAPI().getPlayerManager().getUser(player);
            if (user == null) {
                finalizeSession(player, s);
                return;
            }
            WrappedBlockState signState = WrappedBlockState.getDefaultState(StateTypes.OAK_SIGN);
            user.sendPacket(new WrapperPlayServerBlockChange(fakePos, signState.getGlobalId()));

            String[] lines = new String[]{
                // Line 0: Canary baseline
                "{\"translate\":\"" + s.canaryKey + "\","
                    + "\"fallback\":\"" + TranslationProbeManager.MARKER_START + "%2$s|%1$s" + TranslationProbeManager.MARKER_END + "\","
                    + "\"with\":[{\"text\":\"" + s.signNonce + "\"},{\"translate\":\"" + s.vanillaKey + "\"}]}",
                // Line 1: Secret key embedded in the server resource pack!
                "{\"translate\":\"" + s.verifyKey + "\","
                    + "\"fallback\":\"" + TranslationProbeManager.MARKER_START + "%3$s|%2$s|%1$s" + TranslationProbeManager.MARKER_END + "\","
                    + "\"with\":[{\"text\":\"" + s.signNonce + "\"},{\"translate\":\"" + s.vanillaKey + "\"},{\"translate\":\"" + s.verifyKey + "\"}]}",
                "{\"text\":\"\"}",
                "{\"text\":\"\"}"
            };

            user.sendPacket(new WrapperPlayServerBlockEntityData(fakePos, BlockEntityTypes.SIGN, buildSignNbt(fakePos, lines)));
            user.sendPacket(new WrapperPlayServerOpenSignEditor(fakePos, true));

            s.signCloseTask = SchedulerUtil.runEntityDelayed(plugin, player, () -> {
                if (!player.isOnline()) return;
                var u = PacketEvents.getAPI().getPlayerManager().getUser(player);
                if (u != null) u.sendPacket(new WrapperPlayServerCloseWindow(0));
                restoreFakeBlock(player, fakePos);
            }, 1L);

            s.signTimeoutTask = SchedulerUtil.runEntityDelayed(plugin, player, () -> {
                if (sessions.get(s.playerId) == s && s.stage == Stage.STAGE_B_SIGN_PROOF) {
                    restoreFakeBlock(player, fakePos);
                    s.hits.add("RP_SPOOF_PROOF_SIGN_TIMEOUT");
                    finalizeSession(player, s);
                }
            }, 60L);
        } catch (Throwable t) {
            plugin.getLogger().warning("[RPSpoof:SignProof] Dispatch failed: " + t.getMessage());
            finalizeSession(player, s);
        }
    }

    @Override
    public void onPacketReceive(PacketReceiveEvent event) {
        if (event.getPacketType() != PacketType.Play.Client.UPDATE_SIGN) return;
        UUID uuid = event.getUser() != null ? event.getUser().getUUID() : null;
        if (uuid == null) return;
        SpoofSession s = sessions.get(uuid);
        if (s == null || s.stage != Stage.STAGE_B_SIGN_PROOF || s.fakePos == null) return;

        WrapperPlayClientUpdateSign wrapper = new WrapperPlayClientUpdateSign(event);
        if (!s.fakePos.equals(wrapper.getBlockPosition())) return;

        event.setCancelled(true);
        Vector3i restorePos = s.fakePos;
        s.fakePos = null;
        SchedulerUtil.cancelQuietly(s.signCloseTask);
        SchedulerUtil.cancelQuietly(s.signTimeoutTask);

        String[] lines = wrapper.getTextLines();
        Player player = plugin.getServer().getPlayer(uuid);
        if (player == null) return;

        SchedulerUtil.runEntity(plugin, player, () -> {
            restoreFakeBlock(player, restorePos);
            String l0 = lines.length > 0 && lines[0] != null ? lines[0] : "";
            String l1 = lines.length > 1 && lines[1] != null ? lines[1] : "";

            boolean canaryOk = l0.startsWith(TranslationProbeManager.MARKER_START)
                && l0.endsWith(TranslationProbeManager.MARKER_END)
                && l0.contains("|" + s.signNonce);
            boolean proofOk = s.expectedTranslation.equals(l1);

            plugin.getLogger().info("[RPSpoof:SignProof] " + player.getName()
                + " canaryOk=" + canaryOk + " proofOk=" + proofOk
                + " expected=\"" + s.expectedTranslation + "\" raw=\"" + l1 + "\"");

            if (canaryOk && !proofOk) {
                // Client claimed SUCCESSFULLY_LOADED, sign works, yet the pack's translation key is missing!
                s.hits.add("RP_SPOOF_NOT_APPLIED(claimedLoadedButKeyUnresolved,raw=\"" + l1 + "\")");
            }
            // Remove Stage B verify pack cleanly, then run Stage C Corrupt-pack.mcmeta after reload settles
            if (s.verifyPackId != null && player.isOnline()) {
                try {
                    player.removeResourcePack(s.verifyPackId);
                } catch (Throwable ignored) {
                }
                s.verifyPackId = null;
            }
            if (plugin.getConfigManager().isRpSpoofHoneypotEnabled()) {
                SchedulerUtil.runEntityDelayed(plugin, player, () -> {
                    if (player.isOnline() && sessions.get(s.playerId) == s) {
                        startStageCCorruptMcmeta(player, s);
                    }
                }, 30L);
            } else {
                finalizeSession(player, s);
            }
        });
    }

    private void finalizeSession(Player player, SpoofSession s) {
        s.stage = Stage.DONE;
        if (sessions.remove(s.playerId, s)) {
            SchedulerUtil.cancelQuietly(s.stageTimeoutTask);
            SchedulerUtil.cancelQuietly(s.signCloseTask);
            SchedulerUtil.cancelQuietly(s.signTimeoutTask);
        }

        // Remove temporary verify pack cleanly
        if (s.verifyPackId != null && player.isOnline()) {
            try {
                player.removeResourcePack(s.verifyPackId);
            } catch (Throwable ignored) {
            }
        }
        if (httpServer != null) {
            httpServer.cleanupPlayer(s.playerId);
        }

        if (s.hits.isEmpty()) {
            String msg = "[RPSpoof:VERDICT] " + player.getName() + " -> CLEAN (genuine resource-pack handling verified)";
            plugin.getLogger().info(msg);
            plugin.getPlayerLogManager().log(player, LogType.PROBE, msg);
            notifyTarget(s.requester, player, "&a[RPSpoof] &f" + player.getName() + " &aCLEAN &7(genuine RP load verified)");
        } else {
            String detail = String.join("; ", s.hits);
            String msg = "[RPSpoof:VERDICT] " + player.getName() + " -> RESOURCE PACK SPOOFER DETECTED! hits=[" + detail + "]";
            plugin.getLogger().warning(msg);
            plugin.getPlayerLogManager().log(player, LogType.FLAG, msg);
            plugin.flagPlayer(player, ViolationType.RESOURCE_PACK_SPOOF, "Resource-Pack Spoofer detected: " + detail);
            notifyTarget(s.requester, player, "&c&l[RPSpoof] SPOOFER DETECTED &e" + player.getName() + "&c: &f" + detail);
        }

        if (s.onComplete != null) {
            SchedulerUtil.runEntityDelayed(plugin, player, () -> {
                if (player.isOnline()) {
                    s.onComplete.run();
                }
            }, 35L);
        } else if (plugin.getProbeFreezeManager() != null) {
            plugin.getProbeFreezeManager().tryUnfreezeIfClear(player);
        }
    }

    private boolean isModernProtocol(Player player) {
        try {
            // 1.20.3 = protocol 765 (introduced DOWNLOADED resource-pack status)
            return player.getProtocolVersion() >= 765;
        } catch (Throwable ignored) {
            return true;
        }
    }

    private static NBTCompound buildSignNbt(Vector3i pos, String[] lineJsons) {
        NBTCompound root = new NBTCompound();
        root.setTag("id", new NBTString("minecraft:sign"));
        root.setTag("x", new NBTInt(pos.getX()));
        root.setTag("y", new NBTInt(pos.getY()));
        root.setTag("z", new NBTInt(pos.getZ()));
        root.setTag("is_waxed", new NBTByte((byte) 0));

        NBTCompound frontText = new NBTCompound();
        frontText.setTag("has_glowing_text", new NBTByte((byte) 0));
        frontText.setTag("color", new NBTString("black"));
        NBTList<NBTString> messages = NBTList.createStringList();
        for (int i = 0; i < 4; i++) {
            String json = (i < lineJsons.length && lineJsons[i] != null) ? lineJsons[i] : "{\"text\":\"\"}";
            messages.addTag(new NBTString(json));
            root.setTag("Text" + (i + 1), new NBTString(json));
        }
        frontText.setTag("messages", messages);
        root.setTag("front_text", frontText);
        return root;
    }

    private void restoreFakeBlock(Player player, Vector3i pos) {
        if (player == null || !player.isOnline() || pos == null) return;
        try {
            var block = player.getWorld().getBlockAt(pos.getX(), pos.getY(), pos.getZ());
            player.sendBlockChange(block.getLocation(), block.getBlockData());
        } catch (Throwable ignored) {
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

    private void cancelSession(UUID uuid, Player player, boolean removePacks) {
        SpoofSession prev = sessions.remove(uuid);
        if (prev == null) return;
        SchedulerUtil.cancelQuietly(prev.stageTimeoutTask);
        SchedulerUtil.cancelQuietly(prev.signCloseTask);
        SchedulerUtil.cancelQuietly(prev.signTimeoutTask);
        if (removePacks && player != null && player.isOnline()) {
            try {
                if (prev.honeypotPackId != null) player.removeResourcePack(prev.honeypotPackId);
                if (prev.corruptMetaPackId != null) player.removeResourcePack(prev.corruptMetaPackId);
                if (prev.verifyPackId != null) player.removeResourcePack(prev.verifyPackId);
            } catch (Throwable ignored) {
            }
        }
    }

    @EventHandler
    public void onQuit(PlayerQuitEvent event) {
        cancelSession(event.getPlayer().getUniqueId(), event.getPlayer(), false);
        if (httpServer != null) {
            httpServer.cleanupPlayer(event.getPlayer().getUniqueId());
        }
    }

    public void shutdown() {
        for (SpoofSession s : sessions.values()) {
            SchedulerUtil.cancelQuietly(s.stageTimeoutTask);
            SchedulerUtil.cancelQuietly(s.signCloseTask);
            SchedulerUtil.cancelQuietly(s.signTimeoutTask);
        }
        sessions.clear();
    }

    private static String normalizeLocale(String locale) {
        if (locale == null || locale.isBlank()) return "en_us";
        String norm = locale.trim().toLowerCase(Locale.ROOT).replace('-', '_');
        return norm.matches("[a-z0-9_]+") ? norm : "en_us";
    }
}
