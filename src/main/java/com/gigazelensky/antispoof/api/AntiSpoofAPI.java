package com.gigazelensky.antispoof.api;

import com.gigazelensky.antispoof.api.events.AntiSpoofViolationEvent;
import com.gigazelensky.antispoof.api.events.IdentityAnomalyEvent;
import com.gigazelensky.antispoof.config.ConfigManager;
import com.gigazelensky.antispoof.core.AntiSpoofPlugin;
import com.gigazelensky.antispoof.core.EventBus;
import com.gigazelensky.antispoof.core.EventSubscription;
import com.gigazelensky.antispoof.core.IdentityAnomalyInternalEvent;
import com.gigazelensky.antispoof.core.ViolationReportedEvent;
import com.gigazelensky.antispoof.data.IdentityRecord;
import com.gigazelensky.antispoof.data.OsInfo;
import com.gigazelensky.antispoof.data.PlayerProfile;
import com.gigazelensky.antispoof.data.ProxyEvaluation;
import com.gigazelensky.antispoof.data.ProxyMetrics;
import com.gigazelensky.antispoof.data.ProbeStatus;
import com.gigazelensky.antispoof.fingerprint.OsDetectorService;
import com.gigazelensky.antispoof.probe.IdentityLinkerManager;
import com.gigazelensky.antispoof.probe.ProxyDetectionManager;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import org.bukkit.Bukkit;
import org.bukkit.OfflinePlayer;
import org.bukkit.entity.Player;

public final class AntiSpoofAPI {
    private static volatile AntiSpoofAPI INSTANCE;
    private static final long SNAPSHOT_CACHE_TTL_NANOS = TimeUnit.SECONDS.toNanos(2L);

    private final AtomicReference<AntiSpoofPlugin> pluginRef = new AtomicReference<>();
    private final List<EventSubscription> registrations = new CopyOnWriteArrayList<>();
    private final Map<UUID, CachedSnapshot> snapshotCache = new ConcurrentHashMap<>();

    private record CachedSnapshot(PlayerSnapshot snapshot, long expiresAt) {
    }

    private AntiSpoofAPI() {
    }

    public static AntiSpoofAPI get() {
        AntiSpoofAPI api = INSTANCE;
        if (api == null) {
            throw new IllegalStateException("AntiSpoofAPI has not been initialized or is not accessible.");
        }
        return api;
    }

    static void initialize(AntiSpoofPlugin plugin, EventBus eventBus) {
        Objects.requireNonNull(plugin, "plugin");
        Objects.requireNonNull(eventBus, "eventBus");
        AntiSpoofAPI api = new AntiSpoofAPI();
        api.pluginRef.set(plugin);
        api.snapshotCache.clear();
        api.registrations.add(eventBus.subscribe(ViolationReportedEvent.class, api::onViolationReported));
        api.registrations.add(eventBus.subscribe(IdentityAnomalyInternalEvent.class, api::onIdentityAnomalyDetected));
        INSTANCE = api;
    }

    static void reset() {
        AntiSpoofAPI api = INSTANCE;
        if (api != null) {
            api.pluginRef.set(null);
            api.snapshotCache.clear();
            for (EventSubscription sub : new ArrayList<>(api.registrations)) {
                sub.close();
            }
            api.registrations.clear();
        }
        INSTANCE = null;
    }

    public int getApiVersion() {
        return 4;
    }

    public Optional<String> getClientBrand(Player player) {
        return player == null ? Optional.empty() : Optional.ofNullable(requirePlugin().getPlayerBrand(player));
    }

    public Optional<String> getClientBrand(UUID uniqueId) {
        return uniqueId == null ? Optional.empty() : Optional.ofNullable(requirePlugin().getPlayerBrands().get(uniqueId));
    }

    public Optional<String> getPlayerVersion(Player player) {
        return player == null ? Optional.empty() : Optional.ofNullable(requirePlugin().getPlayerVersion(player));
    }

    public Optional<String> getPlayerVersion(UUID uniqueId) {
        return uniqueId == null ? Optional.empty() : Optional.ofNullable(requirePlugin().getPlayerVersions().get(uniqueId));
    }

    public Optional<String> getLocale(Player player) {
        return player == null ? Optional.empty() : Optional.ofNullable(requirePlugin().getPlayerLocale(player));
    }

    public Optional<String> getLocale(UUID uniqueId) {
        return uniqueId == null ? Optional.empty() : Optional.ofNullable(requirePlugin().getPlayerLocale(uniqueId));
    }

    public Optional<List<String>> getFlagReasons(Player player) {
        if (player == null) {
            return Optional.empty();
        }
        List<String> reasons = requirePlugin().getFlagReasons(player);
        return reasons != null && !reasons.isEmpty() ? Optional.of(List.copyOf(reasons)) : Optional.empty();
    }

    public Optional<String> getFingerprint(UUID uniqueId) {
        if (uniqueId == null) {
            return Optional.empty();
        }
        IdentityLinkerManager linker = requirePlugin().getIdentityLinkerManager();
        return linker == null ? Optional.empty() : linker.getFingerprint(uniqueId);
    }

    public Optional<IdentitySnapshot> getIdentitySnapshot(Player player) {
        return player == null ? Optional.empty() : getIdentitySnapshot(player.getUniqueId());
    }

    public Optional<IdentitySnapshot> getIdentitySnapshot(UUID uniqueId) {
        if (uniqueId == null) {
            return Optional.empty();
        }
        AntiSpoofPlugin plugin = requirePlugin();
        IdentityLinkerManager linker = plugin.getIdentityLinkerManager();
        if (linker == null) {
            return Optional.empty();
        }
        Optional<IdentityRecord> record = linker.getIdentityRecord(uniqueId);
        if (record.isEmpty()) {
            return Optional.empty();
        }
        String name = plugin.getServer().getOfflinePlayer(uniqueId).getName();
        IdentityRecord ir = record.get();
        return Optional.of(new IdentitySnapshot(uniqueId, name, ir.getAllAccounts(), ir.getAltAccounts()));
    }

    public Optional<PlayerSnapshot> getPlayerSnapshot(UUID uniqueId) {
        if (uniqueId == null) {
            return Optional.empty();
        }
        CachedSnapshot cached = snapshotCache.get(uniqueId);
        long now = System.nanoTime();
        if (cached != null && cached.expiresAt() >= now) {
            return Optional.of(cached.snapshot());
        }
        AntiSpoofPlugin plugin = requirePlugin();
        PlayerProfile profile = plugin.getPlayerProfiles().get(uniqueId);
        if (profile == null) {
            snapshotCache.remove(uniqueId);
            return Optional.empty();
        }
        PlayerSnapshot snap = buildSnapshot(plugin, uniqueId, profile);
        snapshotCache.put(uniqueId, new CachedSnapshot(snap, now + SNAPSHOT_CACHE_TTL_NANOS));
        return Optional.of(snap);
    }

    public Optional<PlayerSnapshot> getPlayerSnapshot(Player player) {
        return player == null ? Optional.empty() : getPlayerSnapshot(player.getUniqueId());
    }

    public Optional<ProxySnapshot> getProxySnapshot(Player player) {
        return player == null ? Optional.empty() : getProxySnapshot(player.getUniqueId());
    }

    public Optional<ProxySnapshot> getProxySnapshot(UUID uniqueId) {
        if (uniqueId == null) {
            return Optional.empty();
        }
        AntiSpoofPlugin plugin = requirePlugin();
        PlayerProfile profile = plugin.getPlayerProfiles().get(uniqueId);
        return profile == null ? Optional.empty() : Optional.ofNullable(buildProxySnapshot(plugin, profile));
    }

    public Optional<String> getProxyStatus(UUID uniqueId) {
        return getProxySnapshot(uniqueId).map(ProxySnapshot::status);
    }

    public Optional<String> getProxyStatus(Player player) {
        return player == null ? Optional.empty() : getProxyStatus(player.getUniqueId());
    }

    public Optional<List<String>> getChannels(Player player) {
        return player == null ? Optional.empty() : getChannels(player.getUniqueId());
    }

    public Optional<List<String>> getChannels(UUID uniqueId) {
        return getProfile(uniqueId).map(p -> copyStrings(p.getChannels()));
    }

    public Optional<List<String>> getAllChannels(Player player) {
        return player == null ? Optional.empty() : getAllChannels(player.getUniqueId());
    }

    public Optional<List<String>> getAllChannels(UUID uniqueId) {
        return getProfile(uniqueId).map(p -> copyStrings(p.getAllChannels()));
    }

    public Optional<List<String>> getFilteredChannels(Player player) {
        return player == null ? Optional.empty() : getFilteredChannels(player.getUniqueId());
    }

    public Optional<List<String>> getFilteredChannels(UUID uniqueId) {
        return getProfile(uniqueId).map(p -> copyStrings(p.getFilteredChannels()));
    }

    public Optional<List<String>> getDetectedMods(Player player) {
        return player == null ? Optional.empty() : getDetectedMods(player.getUniqueId());
    }

    public Optional<List<String>> getDetectedMods(UUID uniqueId) {
        return getProfile(uniqueId).map(p -> copyStrings(p.getDetectedMods()));
    }

    public Optional<List<String>> getAlertedMods(Player player) {
        return player == null ? Optional.empty() : getAlertedMods(player.getUniqueId());
    }

    public Optional<List<String>> getAlertedMods(UUID uniqueId) {
        return getProfile(uniqueId).map(p -> copyStrings(p.getAlertedMods()));
    }

    public Optional<List<String>> getAlertedKeys(Player player) {
        return player == null ? Optional.empty() : getAlertedKeys(player.getUniqueId());
    }

    public Optional<List<String>> getAlertedKeys(UUID uniqueId) {
        return getProfile(uniqueId).map(p -> copyStrings(p.getAlertedKeys()));
    }

    public Optional<List<String>> getAlertedCombinations(Player player) {
        return player == null ? Optional.empty() : getAlertedCombinations(player.getUniqueId());
    }

    public Optional<List<String>> getAlertedCombinations(UUID uniqueId) {
        return getProfile(uniqueId).map(p -> copyStrings(p.getAlertedCombinations()));
    }

    public Optional<List<String>> getViolations(Player player) {
        return player == null ? Optional.empty() : getViolations(player.getUniqueId());
    }

    public Optional<List<String>> getViolations(UUID uniqueId) {
        return getProfile(uniqueId).map(p -> copyStrings(p.getViolations()));
    }

    public Optional<List<String>> getSessionViolations(Player player) {
        return player == null ? Optional.empty() : getSessionViolations(player.getUniqueId());
    }

    public Optional<List<String>> getSessionViolations(UUID uniqueId) {
        return getProfile(uniqueId).map(p -> copyStrings(p.getSessionViolations()));
    }

    public Optional<List<String>> getLastTranslatedKeys(Player player) {
        return player == null ? Optional.empty() : getLastTranslatedKeys(player.getUniqueId());
    }

    public Optional<List<String>> getLastTranslatedKeys(UUID uniqueId) {
        return getProfile(uniqueId).map(p -> copyStrings(p.getLastTranslatedKeys()));
    }

    public Optional<List<String>> getLastMissingKeys(Player player) {
        return player == null ? Optional.empty() : getLastMissingKeys(player.getUniqueId());
    }

    public Optional<List<String>> getLastMissingKeys(UUID uniqueId) {
        return getProfile(uniqueId).map(p -> copyStrings(p.getLastMissingKeys()));
    }

    public Optional<ProbeStatus> getProbeStatus(Player player) {
        return player == null ? Optional.empty() : getProbeStatus(player.getUniqueId());
    }

    public Optional<ProbeStatus> getProbeStatus(UUID uniqueId) {
        return getProfile(uniqueId).map(PlayerProfile::getProbeStatus);
    }

    public Optional<Boolean> isAlreadyPunished(Player player) {
        return player == null ? Optional.empty() : isAlreadyPunished(player.getUniqueId());
    }

    public Optional<Boolean> isAlreadyPunished(UUID uniqueId) {
        return getProfile(uniqueId).map(PlayerProfile::isAlreadyPunished);
    }

    public Optional<Boolean> isInitialChannelsRegistered(Player player) {
        return player == null ? Optional.empty() : isInitialChannelsRegistered(player.getUniqueId());
    }

    public Optional<Boolean> isInitialChannelsRegistered(UUID uniqueId) {
        return getProfile(uniqueId).map(PlayerProfile::isInitialChannelsRegistered);
    }

    public Optional<Instant> getJoinTime(Player player) {
        return player == null ? Optional.empty() : getJoinTime(player.getUniqueId());
    }

    public Optional<Instant> getJoinTime(UUID uniqueId) {
        return getProfile(uniqueId).map(p -> Instant.ofEpochMilli(p.getJoinTimeMillis()));
    }

    public boolean isBedrock(Player player) {
        return player != null && requirePlugin().isBedrock(player);
    }

    public Optional<Boolean> isBedrock(UUID uniqueId) {
        if (uniqueId == null) {
            return Optional.empty();
        }
        AntiSpoofPlugin plugin = requirePlugin();
        Player player = plugin.getServer().getPlayer(uniqueId);
        return player == null ? Optional.empty() : Optional.of(plugin.isBedrock(player));
    }

    public Optional<String> getOperatingSystem(UUID uniqueId) {
        if (uniqueId == null) {
            return Optional.empty();
        }
        AntiSpoofPlugin plugin = requirePlugin();
        OsDetectorService osService = plugin.getOsDetectorService();
        if (osService == null || !osService.isEnabled()) {
            return Optional.empty();
        }
        OsInfo info = plugin.getOsInfo(uniqueId);
        return info == null ? Optional.empty() : Optional.ofNullable(info.getOsName());
    }

    public Optional<String> getOperatingSystem(Player player) {
        if (player == null) {
            return Optional.empty();
        }
        OsDetectorService osService = requirePlugin().getOsDetectorService();
        return osService != null && osService.isEnabled()
            ? osService.detectOs(player).map(OsInfo::getOsName)
            : Optional.empty();
    }

    public Optional<OsInfo> getOperatingSystemInfo(UUID uniqueId) {
        if (uniqueId == null) {
            return Optional.empty();
        }
        AntiSpoofPlugin plugin = requirePlugin();
        OsDetectorService osService = plugin.getOsDetectorService();
        return osService != null && osService.isEnabled()
            ? Optional.ofNullable(plugin.getOsInfo(uniqueId))
            : Optional.empty();
    }

    public Optional<OsInfo> getOperatingSystemInfo(Player player) {
        if (player == null) {
            return Optional.empty();
        }
        OsDetectorService osService = requirePlugin().getOsDetectorService();
        return osService != null && osService.isEnabled()
            ? osService.detectOs(player)
            : Optional.empty();
    }

    public void addViolation(Player player, String sourcePlugin, String reason) {
        Objects.requireNonNull(player, "player");
        Objects.requireNonNull(sourcePlugin, "sourcePlugin");
        Objects.requireNonNull(reason, "reason");
        String src = sanitize(sourcePlugin);
        String rsn = sanitize(reason);
        if (src.isEmpty() || rsn.isEmpty()) {
            throw new IllegalArgumentException("sourcePlugin and reason must not be blank");
        }
        requirePlugin().reportExternalViolation(player, src, rsn);
    }

    public void setBypassed(Player player, boolean bypassed, long durationMillis) {
        Objects.requireNonNull(player, "player");
        requirePlugin().setBypassed(player.getUniqueId(), bypassed, durationMillis);
    }

    public CompletableFuture<Integer> getHistoricalViolationCount(UUID uniqueId) {
        return uniqueId == null ? CompletableFuture.completedFuture(0) : requirePlugin().getHistoricalViolationCount(uniqueId);
    }

    public Set<String> getKnownViolationTypes() {
        ConfigManager cfg = requirePlugin().getConfigManager();
        return cfg == null ? Set.of() : cfg.getKnownViolationTypes();
    }

    public boolean isBypassed(UUID uniqueId) {
        return uniqueId != null && requirePlugin().isBypassed(uniqueId);
    }

    public Optional<Long> getThreatLevel(UUID uniqueId) {
        return uniqueId == null ? Optional.empty() : requirePlugin().getThreatLevel(uniqueId);
    }

    public void resetThreatLevel(Player moderator, UUID target, String reason) {
        Objects.requireNonNull(moderator, "moderator");
        Objects.requireNonNull(target, "target");
        String rsn = sanitize(reason);
        if (rsn.isEmpty()) {
            throw new IllegalArgumentException("reason must not be blank");
        }
        requirePlugin().resetThreatLevel(moderator, target, rsn);
    }

    public void modifyThreatLevel(Player moderator, UUID target, int delta, String reason) {
        Objects.requireNonNull(moderator, "moderator");
        Objects.requireNonNull(target, "target");
        String rsn = sanitize(reason);
        if (rsn.isEmpty()) {
            throw new IllegalArgumentException("reason must not be blank");
        }
        requirePlugin().modifyThreatLevel(moderator, target, delta, rsn);
    }

    private void onViolationReported(ViolationReportedEvent event) {
        Optional<PlayerSnapshot> snap = getPlayerSnapshot(event.getPlayer().getUniqueId());
        Bukkit.getPluginManager().callEvent(new AntiSpoofViolationEvent(
            event.getPlayer(),
            event.getViolationType(),
            event.getReason(),
            event.getBrand(),
            snap.orElse(null)
        ));
    }

    private void onIdentityAnomalyDetected(IdentityAnomalyInternalEvent event) {
        Bukkit.getPluginManager().callEvent(new IdentityAnomalyEvent(
            event.getPlayer(),
            event.getType(),
            event.getDescription(),
            event.getContext()
        ));
    }

    private PlayerSnapshot buildSnapshot(AntiSpoofPlugin plugin, UUID uniqueId, PlayerProfile profile) {
        List<String> channels = List.copyOf(new ArrayList<>(profile.getChannels()));
        List<String> detectedMods = List.copyOf(new ArrayList<>(profile.getDetectedMods()));
        List<String> violations = List.copyOf(new ArrayList<>(profile.getViolations()));
        List<String> filteredChannels = List.copyOf(new ArrayList<>(profile.getFilteredChannels()));

        Player online = plugin.getServer().getPlayer(uniqueId);
        OfflinePlayer offline = online != null ? online : plugin.getServer().getOfflinePlayer(uniqueId);
        String name = offline != null ? offline.getName() : null;

        String brand = plugin.getPlayerBrands().get(uniqueId);
        String version = plugin.getPlayerVersions().get(uniqueId);
        String locale = plugin.getPlayerLocales().get(uniqueId);
        OsInfo osInfo = plugin.getOsInfo(uniqueId);
        String osName = osInfo != null ? osInfo.getOsName() : null;

        ProxySnapshot proxy = buildProxySnapshot(plugin, profile);
        return new PlayerSnapshot(
            uniqueId,
            name,
            brand,
            version,
            locale,
            osName,
            channels,
            filteredChannels,
            detectedMods,
            violations,
            proxy,
            profile.isAlreadyPunished(),
            Instant.ofEpochMilli(profile.getJoinTimeMillis())
        );
    }

    private ProxySnapshot buildProxySnapshot(AntiSpoofPlugin plugin, PlayerProfile profile) {
        if (plugin == null || profile == null) {
            return null;
        }
        ProxyDetectionManager proxyMgr = plugin.getProxyDetectionManager();
        if (proxyMgr == null) {
            return null;
        }
        ConfigManager cfg = plugin.getConfigManager();
        int window = cfg != null ? cfg.getProxySampleWindow() : 0;
        ProxyMetrics metrics = profile.getProxyState().snapshot(window);
        ProxyEvaluation eval = proxyMgr.evaluate(metrics);
        return toProxySnapshot(eval);
    }

    private ProxySnapshot toProxySnapshot(ProxyEvaluation eval) {
        if (eval == null) {
            return null;
        }
        ProxyMetrics m = eval.metrics();
        String status = eval.status();
        String statusLabel = ProxyDetectionManager.formatStatusLabel(status);
        if (m == null) {
            return new ProxySnapshot(
                eval.enabled(),
                eval.snifferActive(),
                status,
                statusLabel,
                eval.minSamples(),
                eval.warnThresholdMs(),
                eval.thresholdMs(),
                false,
                false,
                eval.suspected(),
                eval.warning(),
                0L,
                0L,
                null,
                0L,
                0.0,
                0L,
                0L,
                0,
                0L,
                List.of(),
                List.of(),
                List.of()
            );
        }
        return new ProxySnapshot(
            eval.enabled(),
            eval.snifferActive(),
            status,
            statusLabel,
            eval.minSamples(),
            eval.warnThresholdMs(),
            eval.thresholdMs(),
            m.handshakeRttMs() > 0L,
            m.sampleCount() >= eval.minSamples(),
            eval.suspected(),
            eval.warning(),
            m.handshakeRttMs(),
            m.lastPingMs(),
            m.lastPingSource(),
            m.lastDiffMs(),
            m.averageDiffMs(),
            m.minDiffMs(),
            m.maxDiffMs(),
            m.sampleCount(),
            m.lastSampleAt(),
            m.recentDiffs() == null ? List.of() : List.copyOf(m.recentDiffs()),
            m.recentPings() == null ? List.of() : List.copyOf(m.recentPings()),
            m.recentHandshakeRtts() == null ? List.of() : List.copyOf(m.recentHandshakeRtts())
        );
    }

    private Optional<PlayerProfile> getProfile(UUID uniqueId) {
        return uniqueId == null ? Optional.empty() : Optional.ofNullable(requirePlugin().getPlayerProfiles().get(uniqueId));
    }

    private static List<String> copyStrings(Iterable<String> src) {
        if (src == null) {
            return List.of();
        }
        List<String> out = new ArrayList<>();
        for (String s : src) {
            if (s != null) {
                out.add(s);
            }
        }
        return List.copyOf(out);
    }

    private AntiSpoofPlugin requirePlugin() {
        AntiSpoofPlugin plugin = pluginRef.get();
        if (plugin == null) {
            throw new IllegalStateException("AntiSpoofAPI has not been initialized yet");
        }
        return plugin;
    }

    private static String sanitize(String input) {
        if (input == null) {
            return "";
        }
        String trimmed = input.trim();
        if (trimmed.length() > 256) {
            trimmed = trimmed.substring(0, 256);
        }
        return trimmed.replaceAll("[\\r\\n]+", " ");
    }
}
