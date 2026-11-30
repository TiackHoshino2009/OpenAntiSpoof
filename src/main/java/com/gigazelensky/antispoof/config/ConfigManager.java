package com.gigazelensky.antispoof.config;

import com.gigazelensky.antispoof.core.AntiSpoofPlugin;
import com.gigazelensky.antispoof.core.ViolationType;
import com.gigazelensky.antispoof.data.AssetCheckType;
import com.gigazelensky.antispoof.data.CheckMode;
import com.gigazelensky.antispoof.data.ClientPlatform;
import com.gigazelensky.antispoof.data.ProbeKeyType;
import com.gigazelensky.antispoof.data.ProbeMode;
import com.gigazelensky.antispoof.data.SurgeGuardAction;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.bukkit.configuration.ConfigurationSection;
import org.bukkit.configuration.file.FileConfiguration;
import org.bukkit.configuration.file.YamlConfiguration;

/**
 * Loads, caches, formats, and reloads all AntiSpoof configuration files (config.yml & brands-and-channels.yml).
 */
public final class ConfigManager {
    private static final Pattern PREFIX_TOKEN = Pattern.compile("%(prefix(?:_[0-9]+)?)%");
    public static final String DEFAULT_PREFIX = "<gradient:#00E8FF:#F500EE><b>[AntiSpoof]<reset>";
    public static final String DEFAULT_ALERTS_ENABLED = "%prefix_2% <green>Alerts enabled.<gray> You'll now receive AntiSpoof notifications.";
    public static final String DEFAULT_ALERTS_DISABLED = "%prefix_2% <yellow>Alerts disabled.<gray> Use <white>/%command% alerts</white> to turn them back on.";
    public static final String DEFAULT_ALERTS_PERSIST_ON = "%prefix_2% <green>Staff alert preferences will now persist across sessions and restarts.";
    public static final String DEFAULT_ALERTS_PERSIST_OFF = "%prefix_2% <yellow>Staff alert preferences will reset each time staff join.";

    private final AntiSpoofPlugin plugin;
    private FileConfiguration config;
    private FileConfiguration brandsConfig;

    private final Map<String, String> prefixes = new LinkedHashMap<>();
    private final Map<String, Integer> violationWeights = new LinkedHashMap<>(ViolationType.DEFAULT_WEIGHTS);
    private final Map<String, BrandRuleConfig> brandRules = new LinkedHashMap<>();
    private final Map<String, ModProbeRule> modProbeRules = new LinkedHashMap<>();
    private final List<AssetProbeRule> assetProbeRules = new ArrayList<>();
    private final Set<String> blockedChannels = new LinkedHashSet<>();
    private final Set<String> whitelistedChannels = new LinkedHashSet<>();
    private final Set<String> vanillaAllowedChannels = new LinkedHashSet<>();
    private final Set<String> blockedVirtualHosts = new LinkedHashSet<>();
    private final Map<ClientPlatform, Set<String>> blockedClientMods = new LinkedHashMap<>();

    // Core flags & timings
    private boolean debug;
    private int delayInSeconds;
    private boolean lpxSignPatch;
    private boolean packetEventsReEncode;
    private boolean weirdServerSoftware;
    private boolean logsEnabled;
    private boolean logsAlways;
    private boolean alertsConsistent;
    private CheckMode checkMode = CheckMode.SAFE;

    // Individual checks
    private PunishmentRule noBrandRule;
    private PunishmentRule vanillaSpoofRule;
    private PunishmentRule nonVanillaRule;
    private PunishmentRule unknownBrandRule;
    private PunishmentRule blockedChannelRule;
    private PunishmentRule channelWhitelistRule;
    private PunishmentRule geyserSpoofRule;
    private PunishmentRule blockedVirtualHostRule;
    private PunishmentRule rpSpoofRule;
    private PunishmentRule keySpoofRule;
    private PunishmentRule commandBookRule;
    private PunishmentRule assetDeclinedRule;

    // Translatable / Anvil / Sign / Book probes
    private boolean translatableEnabled;
    private ProbeMode defaultProbeMode = ProbeMode.SIGN;
    private int maxLineLength = 10_000;
    private long probeTimeoutTicks = 60L;
    private boolean anvilProbeEnabled;
    private boolean commandBookEnabled;

    // Identity linker & HTTP probe server
    private boolean identityLinkerEnabled;
    private String httpHost = "0.0.0.0";
    private int httpPort = 25580;
    private String httpPublicHost = "127.0.0.1";
    private boolean identityRequireHider = true;
    private int identityProbeBitCount = 8;
    private boolean useLiteBansApi;

    // Asset probe
    private boolean assetProbeEnabled;

    // Server Resource-Pack Key Spoof probe (Method 1)
    private boolean keySpoofProbeEnabled = true;
    private boolean keySpoofProbeRequirePack = true;

    // Probe freeze (locks movement/actions/commands while probes run)
    private boolean probeFreezeEnabled;
    private int probeFreezeTimeoutSeconds = 15;
    private List<String> probeFreezeAllowedCommands = List.of("^/(login|register|l|reg)(\\s.*)?$");

    // 4-Layer Server Resource-Pack Spoofer Detector
    private boolean rpSpoofCheckEnabled = true;
    private boolean rpSpoofHoneypotEnabled = true;
    private boolean rpSpoofProofOfApplyEnabled = true;
    private boolean rpSpoofRequirePack = true;

    // Proxy detection & TCP/OS fingerprinting
    private boolean proxyDetectionEnabled;
    private int proxyMinSamples = 5;
    private int proxySampleWindow = 10;
    private int proxyWarnThresholdMs = 60;
    private int proxyThresholdMs = 120;
    private boolean osDetectionEnabled;
    private boolean osUseTcpSniffer;
    private String pcapInterface = "auto";
    private int[] pcapPorts = new int[]{25565};

    // Active recon
    private boolean activeReconEnabled;
    private int activeReconTimeoutMs = 1200;
    private List<Integer> activeReconPorts = List.of();

    // Surge guard
    private boolean surgeGuardEnabled;
    private int surgeGuardJoinsPerWindow = 15;
    private int surgeGuardWindowSeconds = 5;
    private SurgeGuardAction surgeGuardAction = SurgeGuardAction.DELAY;

    // Client-specific spoof checks
    private boolean lunarEnabled;
    private boolean lunarSpoofCheck;
    private boolean featherEnabled;
    private boolean featherSpoofCheck;
    private boolean badlionEnabled;
    private boolean badlionSpoofCheck;
    private boolean labymodEnabled;
    private boolean labymodSpoofCheck;

    // Discord webhook (user-configured only — disabled by default unless admin sets webhook URL)
    private boolean discordEnabled;
    private String discordWebhookUrl = "";

    public ConfigManager(AntiSpoofPlugin plugin) {
        this.plugin = plugin;
        ensureDefaultFiles();
        reload();
    }

    public void ensureDefaultFiles() {
        File dataFolder = plugin.getDataFolder();
        if (!dataFolder.exists()) {
            dataFolder.mkdirs();
        }
        File configFile = new File(dataFolder, "config.yml");
        if (!configFile.exists()) {
            plugin.saveResource("config.yml", false);
        }
        File brandsFile = new File(dataFolder, "brands-and-channels.yml");
        if (!brandsFile.exists()) {
            plugin.saveResource("brands-and-channels.yml", false);
        }
    }

    public void reload() {
        plugin.reloadConfig();
        this.config = plugin.getConfig();
        File brandsFile = new File(plugin.getDataFolder(), "brands-and-channels.yml");
        this.brandsConfig = YamlConfiguration.loadConfiguration(brandsFile);

        loadPrefixes();
        loadCoreSettings();
        loadViolationWeights();
        loadCheckRules();
        loadBrandAndChannelRules();
        loadModProbeRules();
        loadAssetProbeRules();
        loadClientRules();
    }

    private void loadPrefixes() {
        prefixes.clear();
        prefixes.put("prefix", config.getString("prefix", DEFAULT_PREFIX));
        prefixes.put("prefix_2", config.getString("prefix_2", prefixes.get("prefix")));
        for (String key : config.getKeys(false)) {
            if (key.startsWith("prefix_")) {
                prefixes.put(key, config.getString(key, prefixes.get("prefix")));
            }
        }
    }

    private void loadCoreSettings() {
        debug = config.getBoolean("debug", false);
        delayInSeconds = Math.max(0, config.getInt("delay-in-seconds", 2));
        lpxSignPatch = config.getBoolean("lpx-sign-patch", false);
        packetEventsReEncode = config.getBoolean("packet-events.re-encode-by-default", false);
        weirdServerSoftware = config.getBoolean("weird-server-software", false);
        logsEnabled = config.getBoolean("logs.enabled", true);
        logsAlways = config.getBoolean("logs.always", false);
        alertsConsistent = config.getBoolean("alerts.consistent", true);
        checkMode = CheckMode.parse(config.getString("check-mode", "SAFE"), CheckMode.SAFE);

        translatableEnabled = config.getBoolean("translatable-keys.enabled", true);
        defaultProbeMode = ProbeMode.parse(config.getString("translatable-keys.mode", "SIGN"), ProbeMode.SIGN);
        maxLineLength = Math.max(256, config.getInt("translatable-keys.check.max-line-length", 10_000));
        probeTimeoutTicks = Math.max(20L, config.getLong("translatable-keys.timeout-ticks", 60L));
        anvilProbeEnabled = config.getBoolean("anvil-probe.enabled", true);
        commandBookEnabled = config.getBoolean("command-book.enabled", false);

        identityLinkerEnabled = config.getBoolean("identity-linker.enabled", false);
        httpHost = config.getString("identity-linker.http.bind-host", "0.0.0.0");
        httpPort = config.getInt("identity-linker.http.port", 25580);
        httpPublicHost = config.getString("identity-linker.http.public-host", "127.0.0.1");
        identityRequireHider = config.getBoolean("identity-linker.require-hider-pack", true);
        identityProbeBitCount = Math.max(4, Math.min(16, config.getInt("identity-linker.probe-bits", 8)));
        useLiteBansApi = config.getBoolean("identity-linker.banned-account-actions.use-litebans-api", false);

        assetProbeEnabled = config.getBoolean("asset-probe.enabled", false);

        keySpoofProbeEnabled = config.getBoolean("key-spoof-probe.enabled", true);
        keySpoofProbeRequirePack = config.getBoolean("key-spoof-probe.require-pack", true);

        probeFreezeEnabled = config.getBoolean("probe-freeze.enabled", false);
        probeFreezeTimeoutSeconds = Math.max(3, config.getInt("probe-freeze.timeout-seconds", 15));
        List<String> freezeCmds = config.getStringList("probe-freeze.allowed-commands");
        probeFreezeAllowedCommands = freezeCmds.isEmpty()
            ? List.of("^/(login|register|l|reg)(\\s.*)?$")
            : List.copyOf(freezeCmds);

        rpSpoofCheckEnabled = config.getBoolean("resource-pack-spoof-check.enabled", true);
        rpSpoofHoneypotEnabled = config.getBoolean("resource-pack-spoof-check.honeypot-bad-sha1", true);
        rpSpoofProofOfApplyEnabled = config.getBoolean("resource-pack-spoof-check.proof-of-apply", true);
        rpSpoofRequirePack = config.getBoolean("resource-pack-spoof-check.require-pack", true);

        proxyDetectionEnabled = config.getBoolean("proxy-detection.enabled", true);
        proxyMinSamples = Math.max(1, config.getInt("proxy-detection.min-samples", 5));
        proxySampleWindow = Math.max(proxyMinSamples, config.getInt("proxy-detection.sample-window", 10));
        proxyWarnThresholdMs = Math.max(10, config.getInt("proxy-detection.warn-threshold-ms", 60));
        proxyThresholdMs = Math.max(proxyWarnThresholdMs, config.getInt("proxy-detection.threshold-ms", 120));

        osDetectionEnabled = config.getBoolean("os-detection.enabled", true);
        osUseTcpSniffer = config.getBoolean("os-detection.use-tcp-sniffer", false);
        pcapInterface = config.getString("os-detection.interface", "auto");
        List<Integer> ports = config.getIntegerList("os-detection.ports");
        if (ports.isEmpty()) {
            int serverPort = plugin.getServer() != null ? plugin.getServer().getPort() : 25565;
            pcapPorts = new int[]{serverPort > 0 ? serverPort : 25565};
        } else {
            pcapPorts = ports.stream().mapToInt(Integer::intValue).filter(p -> p > 0).distinct().toArray();
        }

        activeReconEnabled = config.getBoolean("active-recon.enabled", false);
        activeReconTimeoutMs = Math.max(200, config.getInt("active-recon.timeout-ms", 1200));
        activeReconPorts = List.copyOf(config.getIntegerList("active-recon.ports"));

        surgeGuardEnabled = config.getBoolean("surge-guard.enabled", true);
        surgeGuardJoinsPerWindow = Math.max(3, config.getInt("surge-guard.joins-per-window", 15));
        surgeGuardWindowSeconds = Math.max(1, config.getInt("surge-guard.window-seconds", 5));
        try {
            surgeGuardAction = SurgeGuardAction.valueOf(config.getString("surge-guard.action", "DELAY").trim().toUpperCase(Locale.ROOT));
        } catch (IllegalArgumentException ignored) {
            surgeGuardAction = SurgeGuardAction.DELAY;
        }

        lunarEnabled = config.getBoolean("lunar.enabled", true);
        lunarSpoofCheck = config.getBoolean("lunar.spoof-check.enabled", true);
        featherEnabled = config.getBoolean("feather.enabled", true);
        featherSpoofCheck = config.getBoolean("feather.spoof-check.enabled", true);
        badlionEnabled = config.getBoolean("badlion.enabled", true);
        badlionSpoofCheck = config.getBoolean("badlion.spoof-check.enabled", true);
        labymodEnabled = config.getBoolean("labymod.enabled", true);
        labymodSpoofCheck = config.getBoolean("labymod.spoof-check.enabled", true);

        discordEnabled = config.getBoolean("discord.enabled", false);
        discordWebhookUrl = config.getString("discord.webhook-url", "").trim();
    }

    private void loadViolationWeights() {
        violationWeights.clear();
        violationWeights.putAll(ViolationType.DEFAULT_WEIGHTS);
        ConfigurationSection sec = config.getConfigurationSection("threat-weights");
        if (sec != null) {
            for (String key : sec.getKeys(false)) {
                violationWeights.put(key.toUpperCase(Locale.ROOT), sec.getInt(key, 10));
            }
        }
    }

    private void loadCheckRules() {
        noBrandRule = readRule("no-brand-check", "%prefix% &e%player% flagged! &cNo client brand detected", "%player% flagged! No client brand detected");
        vanillaSpoofRule = readRule("vanillaspoof-check", "%prefix% &e%player% flagged! &cVanilla brand with extra channels (%channels%)", "%player% flagged! Vanilla spoof (%channels%)");
        nonVanillaRule = readRule("non-vanilla-check", "%prefix% &e%player% flagged! &cNon-vanilla client (%brand%)", "%player% flagged! Non-vanilla client (%brand%)");
        unknownBrandRule = readRule("unknown-brand-check", "%prefix% &e%player% flagged! &cUnknown client brand (%brand%)", "%player% flagged! Unknown brand (%brand%)");
        blockedChannelRule = readRule("blocked-channels", "%prefix% &e%player% flagged! &cBlocked channel: %channel%", "%player% flagged! Blocked channel: %channel%");
        channelWhitelistRule = readRule("channel-whitelist", "%prefix% &e%player% flagged! &cNon-whitelisted channel: %channel%", "%player% flagged! Non-whitelisted channel: %channel%");
        geyserSpoofRule = readRule("geyser-spoof-check", "%prefix% &e%player% flagged! &cGeyser/Bedrock spoof detected", "%player% flagged! Geyser spoof");
        blockedVirtualHostRule = readRule("blocked-virtual-hosts", "%prefix% &e%player% flagged! &cBlocked virtual host: %host%", "%player% flagged! Blocked virtual host: %host%");
        rpSpoofRule = readRule("resource-pack-spoof-check", "%prefix% &e%player% flagged! &cResource-Pack Spoofer detected (%reason%)", "%player% flagged! Resource-Pack Spoofer (%reason%)");
        keySpoofRule = readRule("key-spoof-probe", "%prefix% &e%player% flagged! &cKey Spoof detected (%reason%)", "%player% flagged! Key Spoof (%reason%)");
        commandBookRule = readRule("command-book", "%prefix% &e%player% flagged! &cCommand-book verification blocked", "%player% flagged! Command-book blocked");
        assetDeclinedRule = readRule("asset-probe.declined", "%prefix% &e%player% flagged! &cDeclined required verification resource pack", "%player% flagged! Declined verification resource pack");

        blockedVirtualHosts.clear();
        for (String h : config.getStringList("blocked-virtual-hosts.hosts")) {
            if (h != null && !h.isBlank()) {
                blockedVirtualHosts.add(h.trim().toLowerCase(Locale.ROOT));
            }
        }
    }

    private PunishmentRule readRule(String path, String defAlert, String defDiscord) {
        return new PunishmentRule(
            config.getBoolean(path + ".enabled", true),
            config.getBoolean(path + ".discord-alert", true),
            config.getBoolean(path + ".punish", false),
            config.getString(path + ".alert-message", defAlert),
            config.getString(path + ".discord-message", defDiscord),
            config.getStringList(path + ".punishments")
        );
    }

    private void loadBrandAndChannelRules() {
        brandRules.clear();
        blockedChannels.clear();
        whitelistedChannels.clear();
        vanillaAllowedChannels.clear();

        for (String ch : config.getStringList("vanillaspoof-check.channel-whitelist")) {
            if (ch != null && !ch.isBlank()) {
                vanillaAllowedChannels.add(ch.trim().toLowerCase(Locale.ROOT));
            }
        }
        for (String ch : brandsConfig.getStringList("blocked-channels")) {
            if (ch != null && !ch.isBlank()) {
                blockedChannels.add(ch.trim().toLowerCase(Locale.ROOT));
            }
        }
        for (String ch : config.getStringList("blocked-channels.channels")) {
            if (ch != null && !ch.isBlank()) {
                blockedChannels.add(ch.trim().toLowerCase(Locale.ROOT));
            }
        }
        for (String ch : brandsConfig.getStringList("whitelisted-channels")) {
            if (ch != null && !ch.isBlank()) {
                whitelistedChannels.add(ch.trim().toLowerCase(Locale.ROOT));
            }
        }
        for (String ch : config.getStringList("channel-whitelist.channels")) {
            if (ch != null && !ch.isBlank()) {
                whitelistedChannels.add(ch.trim().toLowerCase(Locale.ROOT));
            }
        }

        ConfigurationSection brandsSec = brandsConfig.getConfigurationSection("client-brands.brands");
        if (brandsSec == null) {
            brandsSec = config.getConfigurationSection("client-brands.brands");
        }
        if (brandsSec != null) {
            for (String id : brandsSec.getKeys(false)) {
                ConfigurationSection b = brandsSec.getConfigurationSection(id);
                if (b == null) {
                    continue;
                }
                List<String> matchers = b.getStringList("matchers");
                if (matchers.isEmpty()) {
                    matchers = List.of(id);
                }
                brandRules.put(id.toLowerCase(Locale.ROOT), new BrandRuleConfig(
                    id,
                    b.getBoolean("enabled", true),
                    matchers,
                    b.getStringList("required-channels"),
                    b.getStringList("allowed-channels"),
                    b.getStringList("blocked-channels"),
                    b.getBoolean("notify-staff", true),
                    b.getBoolean("discord-alert", true),
                    b.getBoolean("punish", false),
                    b.getString("alert-message", "%prefix% &e%player% flagged! &cBrand rule matched: " + id),
                    b.getString("discord-message", "%player% flagged! Brand: " + id),
                    b.getStringList("punishments"),
                    b.getBoolean("allowed", true)
                ));
            }
        }
    }

    private void loadModProbeRules() {
        modProbeRules.clear();
        ConfigurationSection modsSec = config.getConfigurationSection("translatable-keys.mods");
        if (modsSec == null) {
            return;
        }
        for (String label : modsSec.getKeys(false)) {
            ConfigurationSection m = modsSec.getConfigurationSection(label);
            if (m == null) {
                continue;
            }
            ProbeKeyType keyType = ProbeKeyType.TRANSLATE;
            try {
                keyType = ProbeKeyType.valueOf(m.getString("type", "TRANSLATE").trim().toUpperCase(Locale.ROOT));
            } catch (IllegalArgumentException ignored) {
            }
            ProbeMode mode = ProbeMode.parse(m.getString("mode", defaultProbeMode.name()), defaultProbeMode);
            modProbeRules.put(label, new ModProbeRule(
                label,
                m.getBoolean("enabled", true),
                m.getBoolean("notify-staff", true),
                m.getBoolean("discord-alert", true),
                m.getBoolean("punish", false),
                m.getBoolean("log-only", false),
                m.getString("alert-message", "%prefix% &e%player% flagged! &cDetected mod: " + label),
                m.getString("discord-message", "%player% detected using mod: " + label),
                m.getStringList("keys"),
                m.getStringList("punishments"),
                keyType,
                mode,
                m.getBoolean("require-all", false)
            ));
        }
    }

    private void loadAssetProbeRules() {
        assetProbeRules.clear();
        ConfigurationSection sec = config.getConfigurationSection("asset-probe.rules");
        if (sec == null) {
            return;
        }
        for (String id : sec.getKeys(false)) {
            ConfigurationSection r = sec.getConfigurationSection(id);
            if (r == null) {
                continue;
            }
            AssetCheckType type = AssetCheckType.TEXTURES;
            try {
                type = AssetCheckType.valueOf(r.getString("type", "TEXTURES").trim().toUpperCase(Locale.ROOT));
            } catch (IllegalArgumentException ignored) {
            }
            assetProbeRules.add(new AssetProbeRule(
                id,
                r.getBoolean("enabled", true),
                type,
                r.getString("path", ""),
                r.getString("name", id),
                r.getBoolean("punish", false),
                r.getBoolean("discord-alert", true),
                r.getStringList("punishments")
            ));
        }
    }

    private void loadClientRules() {
        blockedClientMods.clear();
        for (ClientPlatform platform : ClientPlatform.values()) {
            String key = platform.name().toLowerCase(Locale.ROOT);
            Set<String> blocked = new LinkedHashSet<>();
            for (String mod : config.getStringList(key + ".blocked-mods")) {
                if (mod != null && !mod.isBlank()) {
                    blocked.add(mod.trim().toLowerCase(Locale.ROOT));
                }
            }
            for (String mod : config.getStringList(key + ".disabled-addons")) {
                if (mod != null && !mod.isBlank()) {
                    blocked.add(mod.trim().toLowerCase(Locale.ROOT));
                }
            }
            blockedClientMods.put(platform, Collections.unmodifiableSet(blocked));
        }
    }

    public String expandPrefixes(String input) {
        if (input == null || input.isEmpty()) {
            return "";
        }
        Matcher matcher = PREFIX_TOKEN.matcher(input);
        StringBuffer sb = new StringBuffer();
        while (matcher.find()) {
            String key = matcher.group(1);
            String replacement = prefixes.getOrDefault(key, prefixes.getOrDefault("prefix", DEFAULT_PREFIX));
            matcher.appendReplacement(sb, Matcher.quoteReplacement(replacement));
        }
        matcher.appendTail(sb);
        return sb.toString();
    }

    public int mergeMissingDefaults(String resourceName) {
        File target = new File(plugin.getDataFolder(), resourceName);
        try (InputStream in = plugin.getResource(resourceName)) {
            if (in == null) {
                return 0;
            }
            YamlConfiguration defYaml = YamlConfiguration.loadConfiguration(new InputStreamReader(in, StandardCharsets.UTF_8));
            YamlConfiguration curYaml = target.exists() ? YamlConfiguration.loadConfiguration(target) : new YamlConfiguration();
            int added = 0;
            for (String key : defYaml.getKeys(true)) {
                if (!defYaml.isConfigurationSection(key) && !curYaml.contains(key)) {
                    curYaml.set(key, defYaml.get(key));
                    added++;
                }
            }
            if (added > 0) {
                curYaml.save(target);
            }
            return added;
        } catch (IOException e) {
            return 0;
        }
    }

    public boolean resetFileToDefault(String resourceName) {
        File target = new File(plugin.getDataFolder(), resourceName);
        if (target.exists() && !target.delete()) {
            return false;
        }
        plugin.saveResource(resourceName, true);
        reload();
        return true;
    }

    public File getConfigFile() { return new File(plugin.getDataFolder(), "config.yml"); }
    public File getBrandsConfigFile() { return new File(plugin.getDataFolder(), "brands-and-channels.yml"); }
    public FileConfiguration getRawConfig() { return config; }
    public FileConfiguration getBrandsConfig() { return brandsConfig; }
    public String getPrefix() { return prefixes.getOrDefault("prefix", DEFAULT_PREFIX); }
    public Set<String> getKnownViolationTypes() { return Collections.unmodifiableSet(violationWeights.keySet()); }
    public int getViolationWeight(String type) { return violationWeights.getOrDefault(type == null ? "" : type.toUpperCase(Locale.ROOT), 10); }
    public Map<String, BrandRuleConfig> getBrandRules() { return Collections.unmodifiableMap(brandRules); }
    public Map<String, ModProbeRule> getModProbeRules() { return Collections.unmodifiableMap(modProbeRules); }
    public List<AssetProbeRule> getAssetProbeRules() { return Collections.unmodifiableList(assetProbeRules); }
    public Set<String> getBlockedChannels() { return Collections.unmodifiableSet(blockedChannels); }
    public Set<String> getWhitelistedChannels() { return Collections.unmodifiableSet(whitelistedChannels); }
    public Set<String> getVanillaAllowedChannels() { return Collections.unmodifiableSet(vanillaAllowedChannels); }
    public Set<String> getBlockedVirtualHosts() { return Collections.unmodifiableSet(blockedVirtualHosts); }
    public Set<String> getBlockedClientMods(ClientPlatform platform) { return blockedClientMods.getOrDefault(platform, Set.of()); }

    public boolean isDebug() { return debug; }
    public int getDelayInSeconds() { return delayInSeconds; }
    public boolean isLpxSignPatch() { return lpxSignPatch; }
    public boolean isPacketEventsReEncode() { return packetEventsReEncode; }
    public boolean isWeirdServerSoftware() { return weirdServerSoftware; }
    public boolean isLogsEnabled() { return logsEnabled; }
    public boolean isLogsAlways() { return logsAlways; }
    public boolean isAlertsConsistent() { return alertsConsistent; }
    public CheckMode getCheckMode() { return checkMode; }

    public PunishmentRule getNoBrandRule() { return noBrandRule; }
    public PunishmentRule getVanillaSpoofRule() { return vanillaSpoofRule; }
    public PunishmentRule getNonVanillaRule() { return nonVanillaRule; }
    public PunishmentRule getUnknownBrandRule() { return unknownBrandRule; }
    public PunishmentRule getBlockedChannelRule() { return blockedChannelRule; }
    public PunishmentRule getChannelWhitelistRule() { return channelWhitelistRule; }
    public PunishmentRule getGeyserSpoofRule() { return geyserSpoofRule; }
    public PunishmentRule getBlockedVirtualHostRule() { return blockedVirtualHostRule; }
    public PunishmentRule getRpSpoofRule() { return rpSpoofRule; }
    public PunishmentRule getKeySpoofRule() { return keySpoofRule; }
    public PunishmentRule getCommandBookRule() { return commandBookRule; }
    public PunishmentRule getAssetDeclinedRule() { return assetDeclinedRule; }

    public boolean isTranslatableEnabled() { return translatableEnabled; }
    public ProbeMode getDefaultProbeMode() { return defaultProbeMode; }
    public int getMaxLineLength() { return maxLineLength; }
    public long getProbeTimeoutTicks() { return probeTimeoutTicks; }
    public boolean isAnvilProbeEnabled() { return anvilProbeEnabled; }
    public boolean isCommandBookEnabled() { return commandBookEnabled; }

    public boolean isIdentityLinkerEnabled() { return identityLinkerEnabled; }
    public String getHttpHost() { return httpHost; }
    public int getHttpPort() { return httpPort; }
    public String getHttpPublicHost() { return httpPublicHost; }
    public boolean isIdentityRequireHider() { return identityRequireHider; }
    public int getIdentityProbeBitCount() { return identityProbeBitCount; }
    public boolean isUseLiteBansApi() { return useLiteBansApi; }

    public boolean isAssetProbeEnabled() { return assetProbeEnabled; }
    public boolean isKeySpoofProbeEnabled() { return keySpoofProbeEnabled; }
    public boolean isKeySpoofProbeRequirePack() { return keySpoofProbeRequirePack; }
    public boolean isProbeFreezeEnabled() { return probeFreezeEnabled; }
    public int getProbeFreezeTimeoutSeconds() { return probeFreezeTimeoutSeconds; }
    public List<String> getProbeFreezeAllowedCommands() { return probeFreezeAllowedCommands; }
    public boolean isRpSpoofCheckEnabled() { return rpSpoofCheckEnabled; }
    public boolean isRpSpoofHoneypotEnabled() { return rpSpoofHoneypotEnabled; }
    public boolean isRpSpoofProofOfApplyEnabled() { return rpSpoofProofOfApplyEnabled; }
    public boolean isRpSpoofRequirePack() { return rpSpoofRequirePack; }

    public boolean isProxyDetectionEnabled() { return proxyDetectionEnabled; }
    public int getProxyMinSamples() { return proxyMinSamples; }
    public int getProxySampleWindow() { return proxySampleWindow; }
    public int getProxyWarnThresholdMs() { return proxyWarnThresholdMs; }
    public int getProxyThresholdMs() { return proxyThresholdMs; }

    public boolean isOsDetectionEnabled() { return osDetectionEnabled; }
    public boolean isOsUseTcpSniffer() { return osUseTcpSniffer; }
    public String getPcapInterface() { return pcapInterface; }
    public int[] getPcapPorts() { return pcapPorts.clone(); }

    public boolean isActiveReconEnabled() { return activeReconEnabled; }
    public int getActiveReconTimeoutMs() { return activeReconTimeoutMs; }
    public List<Integer> getActiveReconPorts() { return activeReconPorts; }

    public boolean isSurgeGuardEnabled() { return surgeGuardEnabled; }
    public int getSurgeGuardJoinsPerWindow() { return surgeGuardJoinsPerWindow; }
    public int getSurgeGuardWindowSeconds() { return surgeGuardWindowSeconds; }
    public SurgeGuardAction getSurgeGuardAction() { return surgeGuardAction; }

    public boolean isLunarEnabled() { return lunarEnabled; }
    public boolean isLunarSpoofCheck() { return lunarSpoofCheck; }
    public boolean isFeatherEnabled() { return featherEnabled; }
    public boolean isFeatherSpoofCheck() { return featherSpoofCheck; }
    public boolean isBadlionEnabled() { return badlionEnabled; }
    public boolean isBadlionSpoofCheck() { return badlionSpoofCheck; }
    public boolean isLabyModEnabled() { return labymodEnabled; }
    public boolean isLabyModSpoofCheck() { return labymodSpoofCheck; }

    public boolean isDiscordEnabled() { return discordEnabled && !discordWebhookUrl.isEmpty(); }
    public String getDiscordWebhookUrl() { return discordWebhookUrl; }
}
