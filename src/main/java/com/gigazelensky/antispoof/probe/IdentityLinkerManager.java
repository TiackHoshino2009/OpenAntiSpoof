package com.gigazelensky.antispoof.probe;

import com.gigazelensky.antispoof.api.events.IdentityAnomalyType;
import com.gigazelensky.antispoof.core.AntiSpoofPlugin;
import com.gigazelensky.antispoof.core.IdentityAnomalyInternalEvent;
import com.gigazelensky.antispoof.core.ViolationType;
import com.gigazelensky.antispoof.data.IdentityProbeStage;
import com.gigazelensky.antispoof.data.IdentityRecord;
import com.gigazelensky.antispoof.data.LogType;
import com.gigazelensky.antispoof.data.ProbeStepResult;
import com.gigazelensky.antispoof.util.SchedulerUtil;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Pattern;
import org.bukkit.Bukkit;
import org.bukkit.entity.Player;
import org.bukkit.event.EventHandler;
import org.bukkit.event.EventPriority;
import org.bukkit.event.Listener;
import org.bukkit.event.player.PlayerQuitEvent;
import org.bukkit.event.player.PlayerResourcePackStatusEvent;

/**
 * Resource-pack cache-based cross-account identity linker & anti-spoof anomaly detector
 * (reconstructed from lIIllIlIIllIlll).
 */
public final class IdentityLinkerManager implements Listener {
    public static final Pattern MD5_HEX = Pattern.compile("^[0-9a-fA-F]{32}$");
    public static final Pattern SHA1_HEX = Pattern.compile("^[0-9a-fA-F]{40}$");

    private final AntiSpoofPlugin plugin;
    private final ProbeHttpServer httpServer;
    private final SecureRandom random = new SecureRandom();
    private final Map<UUID, IdentitySession> sessions = new ConcurrentHashMap<>();
    private final Map<UUID, String> liveFingerprints = new ConcurrentHashMap<>();

    public static final class IdentitySession {
        public volatile IdentityProbeStage stage = IdentityProbeStage.WAITING_FOR_HIDER;
        public final ProbeStepResult[] bitResults;
        public final String[] probeTokens;
        public final UUID[] packIds;
        public volatile int currentBit;
        public volatile UUID hiderPackId;
        public volatile String hiderToken;
        public final long startedAt = System.currentTimeMillis();

        public IdentitySession(int bitCount) {
            this.bitResults = new ProbeStepResult[bitCount];
            Arrays.fill(this.bitResults, ProbeStepResult.WAITING);
            this.probeTokens = new String[bitCount];
            this.packIds = new UUID[bitCount];
        }
    }

    public IdentityLinkerManager(AntiSpoofPlugin plugin, ProbeHttpServer httpServer) {
        this.plugin = plugin;
        this.httpServer = httpServer;
    }

    public boolean isEnabled() {
        return plugin.getConfigManager().isIdentityLinkerEnabled() && httpServer != null;
    }

    public void startProbe(Player player) {
        if (player == null || !player.isOnline() || !isEnabled() || plugin.isBedrock(player)) {
            return;
        }
        int bits = plugin.getConfigManager().getIdentityProbeBitCount();
        IdentitySession session = new IdentitySession(bits);
        sessions.put(player.getUniqueId(), session);

        if (plugin.getConfigManager().isIdentityRequireHider()) {
            session.stage = IdentityProbeStage.WAITING_FOR_HIDER;
            String token = "hider-" + player.getUniqueId() + "-" + System.nanoTime() + ".zip";
            byte[] zip = ProbeHttpServer.buildMinimalPack("hider", null, null);
            byte[] hash = ProbeHttpServer.sha1(zip);
            UUID packUuid = UUID.nameUUIDFromBytes(token.getBytes(StandardCharsets.UTF_8));
            session.hiderPackId = packUuid;
            session.hiderToken = token;
            String url = httpServer.registerPack(player.getUniqueId(), token, zip, false);
            sendPack(player, packUuid, url, hash);
        } else {
            beginCacheProbing(player, session);
        }
    }

    private void beginCacheProbing(Player player, IdentitySession session) {
        session.stage = IdentityProbeStage.PROBING_CACHE;
        session.currentBit = 0;
        sendNextProbeBit(player, session);
    }

    private void sendNextProbeBit(Player player, IdentitySession session) {
        if (!player.isOnline()) {
            sessions.remove(player.getUniqueId());
            return;
        }
        int bit = session.currentBit;
        if (bit >= session.bitResults.length) {
            finalizeFingerprint(player, session);
            return;
        }
        String token = "id-bit-" + bit + ".zip";
        byte[] zip = ProbeHttpServer.buildMinimalPack("id-bit-" + bit, "assets/antispoof/bit_" + bit + ".txt", ("bit-" + bit).getBytes(StandardCharsets.UTF_8));
        byte[] hash = ProbeHttpServer.sha1(zip);
        UUID packUuid = UUID.nameUUIDFromBytes(("antispoof-probe-bit-" + bit).getBytes(StandardCharsets.UTF_8));
        session.probeTokens[bit] = token;
        session.packIds[bit] = packUuid;
        // Return 305 on HTTP fetch so uncached clients fail while cached clients succeed immediately!
        String url = httpServer.registerPack(player.getUniqueId(), token, zip, true);
        sendPack(player, packUuid, url, hash);
    }

    private void sendPack(Player player, UUID packUuid, String url, byte[] sha1) {
        SchedulerUtil.runEntity(plugin, player, () -> {
            if (!player.isOnline()) return;
            try {
                player.addResourcePack(packUuid, url, sha1, null, false);
            } catch (Throwable ignored) {
                try {
                    player.setResourcePack(url, sha1);
                } catch (Throwable ignored2) {
                }
            }
        });
    }

    @EventHandler(priority = EventPriority.MONITOR)
    public void onPackStatus(PlayerResourcePackStatusEvent event) {
        Player player = event.getPlayer();
        IdentitySession session = sessions.get(player.getUniqueId());
        if (session == null) {
            return;
        }
        PlayerResourcePackStatusEvent.Status status = event.getStatus();
        if (status == PlayerResourcePackStatusEvent.Status.ACCEPTED || status == PlayerResourcePackStatusEvent.Status.DOWNLOADED) {
            return;
        }

        if (session.stage == IdentityProbeStage.WAITING_FOR_HIDER) {
            if (status == PlayerResourcePackStatusEvent.Status.DECLINED) {
                Map<String, Object> ctx = new LinkedHashMap<>();
                ctx.put("stage", session.stage.name());
                ctx.put("status", status.name());
                plugin.getEventBus().publish(new IdentityAnomalyInternalEvent(
                    player,
                    IdentityAnomalyType.HIDER_PACK_REJECTED,
                    "Player declined identity hider resource pack",
                    ctx
                ));
                plugin.flagPlayer(player, ViolationType.HIDER_PACK_REJECTED, "Declined identity hider resource pack");
                sessions.remove(player.getUniqueId());
                return;
            }
            if (status == PlayerResourcePackStatusEvent.Status.SUCCESSFULLY_LOADED) {
                if (session.hiderToken != null && !httpServer.wasFetched(session.hiderToken)) {
                    Map<String, Object> ctx = new LinkedHashMap<>();
                    ctx.put("token", session.hiderToken);
                    plugin.getEventBus().publish(new IdentityAnomalyInternalEvent(
                        player,
                        IdentityAnomalyType.RESOURCE_PACK_SPOOF,
                        "Client reported SUCCESSFULLY_LOADED without downloading hider pack",
                        ctx
                    ));
                    plugin.flagPlayer(player, ViolationType.RESOURCE_PACK_SPOOF, "Spoofed resource pack load without HTTP fetch");
                }
                beginCacheProbing(player, session);
            } else {
                sessions.remove(player.getUniqueId());
            }
            return;
        }

        if (session.stage == IdentityProbeStage.PROBING_CACHE) {
            int bit = session.currentBit;
            if (bit < session.bitResults.length) {
                session.bitResults[bit] = (status == PlayerResourcePackStatusEvent.Status.SUCCESSFULLY_LOADED)
                    ? ProbeStepResult.SUCCEEDED
                    : ProbeStepResult.FAILED;
                session.currentBit++;
                sendNextProbeBit(player, session);
            }
            return;
        }

        if (session.stage == IdentityProbeStage.MARKING_NEW) {
            sessions.remove(player.getUniqueId());
        }
    }

    private void finalizeFingerprint(Player player, IdentitySession session) {
        int hits = 0;
        StringBuilder bits = new StringBuilder(session.bitResults.length);
        for (ProbeStepResult res : session.bitResults) {
            if (res == ProbeStepResult.SUCCEEDED) {
                bits.append('1');
                hits++;
            } else {
                bits.append('0');
            }
        }
        String fingerprint;
        if (hits == 0) {
            // New client — assign random fingerprint and mark cache
            byte[] rnd = new byte[16];
            random.nextBytes(rnd);
            fingerprint = ProbeHttpServer.sha1Hex(rnd).substring(0, 16);
            session.stage = IdentityProbeStage.MARKING_NEW;
        } else {
            fingerprint = ProbeHttpServer.sha1Hex(bits.toString().getBytes(StandardCharsets.UTF_8)).substring(0, 16);
            sessions.remove(player.getUniqueId());
        }

        liveFingerprints.put(player.getUniqueId(), fingerprint);
        boolean banned = checkLiteBansBanned(player.getUniqueId());
        plugin.getPlayerStorageManager().recordIdentity(
            player.getUniqueId(),
            player.getName(),
            fingerprint,
            System.currentTimeMillis(),
            false,
            banned
        );
        plugin.getPlayerLogManager().log(player, LogType.PROBE, "Identity fingerprint resolved: " + fingerprint + " (cacheHits=" + hits + ")");

        // Check linked alt accounts
        Optional<IdentityRecord> record = getIdentityRecord(player.getUniqueId());
        if (record.isPresent() && !record.get().getAltAccounts().isEmpty()) {
            plugin.getPlayerLogManager().log(player, LogType.INFO, "Linked alts: " + String.join(", ", record.get().getAltAccounts()));
        }
    }

    private boolean checkLiteBansBanned(UUID uuid) {
        if (!plugin.getConfigManager().isUseLiteBansApi()) {
            return false;
        }
        try {
            Class<?> dbCls = Class.forName("litebans.api.Database");
            Object db = dbCls.getMethod("get").invoke(null);
            if (db == null) return false;
            Object res = dbCls.getMethod("isPlayerBanned", UUID.class, String.class).invoke(db, uuid, null);
            return Boolean.TRUE.equals(res);
        } catch (Throwable t) {
            plugin.getLogger().info("[Identity Linker] banned-account-actions.use-litebans-api is enabled, but LiteBans API is unavailable; continuing with remaining ban checks.");
            return false;
        }
    }

    @EventHandler
    public void onQuit(PlayerQuitEvent event) {
        UUID id = event.getPlayer().getUniqueId();
        sessions.remove(id);
        if (httpServer != null) {
            httpServer.cleanupPlayer(id);
        }
    }

    public boolean isRunning(UUID uuid) {
        return sessions.containsKey(uuid);
    }

    public Optional<String> getFingerprint(UUID uuid) {
        String live = liveFingerprints.get(uuid);
        if (live != null) {
            return Optional.of(live);
        }
        return plugin.getPlayerStorageManager().getFingerprint(uuid);
    }

    public Optional<IdentityRecord> getIdentityRecord(UUID uuid) {
        return plugin.getPlayerStorageManager().getIdentityRecord(uuid);
    }

    public ProbeHttpServer getHttpServer() {
        return httpServer;
    }

    public void shutdown() {
        sessions.clear();
        if (httpServer != null) {
            try {
                httpServer.stop();
            } catch (Throwable ignored) {
            }
        }
    }
}
