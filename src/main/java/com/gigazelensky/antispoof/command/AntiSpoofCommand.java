package com.gigazelensky.antispoof.command;

import com.gigazelensky.antispoof.config.BrandRuleConfig;
import com.gigazelensky.antispoof.config.ConfigManager;
import com.gigazelensky.antispoof.config.ConfigToggleWriter;
import com.gigazelensky.antispoof.core.AntiSpoofPlugin;
import com.gigazelensky.antispoof.data.ClientPlatform;
import com.gigazelensky.antispoof.data.LogEntry;
import com.gigazelensky.antispoof.data.OsInfo;
import com.gigazelensky.antispoof.data.PlayerProfile;
import com.gigazelensky.antispoof.data.ProbeKeyType;
import com.gigazelensky.antispoof.data.ProxyEvaluation;
import com.gigazelensky.antispoof.data.ProxyMetrics;
import com.gigazelensky.antispoof.gui.MainMenuGui;
import com.gigazelensky.antispoof.probe.ProxyDetectionManager;
import com.gigazelensky.antispoof.util.TextUtil;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.bukkit.Bukkit;
import org.bukkit.OfflinePlayer;
import org.bukkit.command.Command;
import org.bukkit.command.CommandExecutor;
import org.bukkit.command.CommandSender;
import org.bukkit.command.TabCompleter;
import org.bukkit.entity.Player;
import org.jetbrains.annotations.NotNull;
import org.jetbrains.annotations.Nullable;

/**
 * Complete /antispoof command handler implementing all 27 subcommands and tab completion
 * (reconstructed from lIllllllllIIIlI).
 */
public final class AntiSpoofCommand implements CommandExecutor, TabCompleter {
    private static final int HELP_PAGE_SIZE = 8;
    private static final DateTimeFormatter LOG_FMT = DateTimeFormatter.ofPattern("yyyy-MM-dd_HH-mm-ss").withZone(ZoneId.systemDefault());

    public record SubcommandHelp(String usage, String description) {
    }

    private static final List<SubcommandHelp> SUBCOMMANDS = List.of(
        new SubcommandHelp("gui", "Open the management GUI"),
        new SubcommandHelp("alerts", "Toggle your in-game staff alerts"),
        new SubcommandHelp("alerts consistent [on|off]", "Choose whether alert preferences persist between joins"),
        new SubcommandHelp("guard [status|on|off]", "View or toggle surge guard"),
        new SubcommandHelp("channels <player>", "Show player's plugin channels"),
        new SubcommandHelp("brand <player>", "Show player's client brand"),
        new SubcommandHelp("host <player>", "Show the hostname:port used by a player"),
        new SubcommandHelp("os <player>", "Show the player's detected OS"),
        new SubcommandHelp("mods <player>", "Show detected mods for a player"),
        new SubcommandHelp("translate <player> <key>", "Send a translate test key"),
        new SubcommandHelp("keybind <player> <key>", "Send a keybind test to a player"),
        new SubcommandHelp("keyspoof [player]", "Run Server RP Custom Key Spoof probe"),
        new SubcommandHelp("assetlab [player]", "Run 6-pack differential Asset Probe lab"),
        new SubcommandHelp("rpspoof [player]", "Run 4-layer Resource-Pack Spoofer detector"),
        new SubcommandHelp("check [player|*]", "Check if player is spoofing"),
        new SubcommandHelp("proxy [player]", "Check proxy/VPN heuristic for a player"),
        new SubcommandHelp("runcheck [player|*]", "Re-run checks on player(s)"),
        new SubcommandHelp("runmods [player|*]", "Re-run mod probes on player(s)"),
        new SubcommandHelp("runbook [player|*]", "Run command-book probes on player(s)"),
        new SubcommandHelp("stopmods [player|*]", "Stop pending mod probes for player(s)"),
        new SubcommandHelp("verify <player> <label>", "Verify keys for a mod label"),
        new SubcommandHelp("search <mod>", "List online players with a detected mod"),
        new SubcommandHelp("client <lunar|feather|badlion|labymod> [player|list|refresh|search]", "Inspect supported client data"),
        new SubcommandHelp("logs [player]", "View player logs or list players"),
        new SubcommandHelp("listchannels", "Show channel configuration"),
        new SubcommandHelp("listbrands", "Show configured brands"),
        new SubcommandHelp("reload", "Reload the plugin configuration"),
        new SubcommandHelp("config reset [<file>|section <path>]", "Reset config file(s) to defaults"),
        new SubcommandHelp("config update [all|mods|brands|channels|section <path>|<path>]", "Merge missing defaults without overwriting edits"),
        new SubcommandHelp("help [page]", "Show this help message")
    );

    private static final List<String> ROOT_SUBS = List.of(
        "gui", "alerts", "guard", "channels", "brand", "host", "os", "mods",
        "translate", "keybind", "keyspoof", "assetlab", "rpspoof", "check", "proxy", "runcheck", "runmods", "runbook",
        "stopmods", "verify", "search", "client", "logs", "listchannels", "listbrands",
        "reload", "config", "help"
    );

    private final AntiSpoofPlugin plugin;

    public AntiSpoofCommand(AntiSpoofPlugin plugin) {
        this.plugin = plugin;
    }

    @Override
    public boolean onCommand(@NotNull CommandSender sender, @NotNull Command command, @NotNull String label, @NotNull String[] args) {
        if (!sender.hasPermission("antispoof.admin") && !sender.hasPermission("antispoof.staff")) {
            send(sender, "%prefix% &cYou do not have permission to use this command.");
            return true;
        }
        if (args.length == 0) {
            sendHelp(sender, label, 1);
            return true;
        }

        String sub = args[0].toLowerCase(Locale.ROOT);
        switch (sub) {
            case "help" -> {
                int page = args.length >= 2 ? parseInt(args[1], 1) : 1;
                sendHelp(sender, label, page);
            }
            case "gui" -> handleGui(sender);
            case "alerts" -> handleAlerts(sender, label, args);
            case "guard" -> handleGuard(sender, args);
            case "channels" -> handleChannels(sender, args);
            case "brand" -> handleBrand(sender, args);
            case "host" -> handleHost(sender, args);
            case "os" -> handleOs(sender, args);
            case "mods" -> handleMods(sender, args);
            case "translate" -> handleKeyProbe(sender, args, ProbeKeyType.TRANSLATE);
            case "keybind" -> handleKeyProbe(sender, args, ProbeKeyType.KEYBIND);
            case "keyspoof" -> handleKeySpoofProbe(sender, args);
            case "assetlab" -> handleAssetLab(sender, args);
            case "rpspoof" -> handleRpSpoof(sender, args);
            case "check" -> handleCheck(sender, args);
            case "proxy" -> handleProxy(sender, args);
            case "runcheck" -> handleRunCheck(sender, args);
            case "runmods" -> handleRunMods(sender, args);
            case "runbook" -> handleRunBook(sender, args);
            case "stopmods" -> handleStopMods(sender, args);
            case "verify" -> handleVerify(sender, args);
            case "search" -> handleSearch(sender, args);
            case "client" -> handleClient(sender, args);
            case "logs" -> handleLogs(sender, args);
            case "listchannels" -> handleListChannels(sender);
            case "listbrands" -> handleListBrands(sender);
            case "reload" -> handleReload(sender);
            case "config" -> handleConfig(sender, args);
            default -> {
                send(sender, "%prefix% &cUnknown subcommand: &f" + args[0] + "&c. Use /" + label + " help");
            }
        }
        return true;
    }

    private void handleGui(CommandSender sender) {
        if (!(sender instanceof Player player)) {
            send(sender, "%prefix% &cOnly players can open the GUI.");
            return;
        }
        if (!player.hasPermission("antispoof.gui") && !player.hasPermission("antispoof.admin")) {
            send(sender, "%prefix% &cYou don't have permission to open the GUI.");
            return;
        }
        new MainMenuGui(plugin, player).open();
    }

    private void handleAlerts(CommandSender sender, String label, String[] args) {
        if (args.length >= 2 && "consistent".equalsIgnoreCase(args[1])) {
            if (!sender.hasPermission("antispoof.admin")) {
                send(sender, "%prefix% &cYou need antispoof.admin to change alert persistence.");
                return;
            }
            boolean next = args.length >= 3
                ? ("on".equalsIgnoreCase(args[2]) || "true".equalsIgnoreCase(args[2]))
                : !plugin.getConfigManager().isAlertsConsistent();
            ConfigToggleWriter.setValue(plugin.getConfigManager().getConfigFile(), "alerts.consistent", next, plugin.getLogger());
            plugin.getConfigManager().reload();
            send(sender, next ? ConfigManager.DEFAULT_ALERTS_PERSIST_ON : ConfigManager.DEFAULT_ALERTS_PERSIST_OFF);
            return;
        }
        if (!(sender instanceof Player player)) {
            send(sender, "%prefix% &cOnly players can toggle in-game alerts.");
            return;
        }
        boolean enabled = plugin.toggleStaffAlerts(player.getUniqueId());
        String msg = (enabled ? ConfigManager.DEFAULT_ALERTS_ENABLED : ConfigManager.DEFAULT_ALERTS_DISABLED)
            .replace("%command%", label);
        send(sender, msg);
    }

    private void handleGuard(CommandSender sender, String[] args) {
        var sg = plugin.getSurgeGuardManager();
        if (args.length < 2 || "status".equalsIgnoreCase(args[1])) {
            send(sender, "%prefix% &7Surge Guard: " + (sg.isSurgeActive() ? "&cACTIVE" : "&aIDLE")
                + " &8| &7Joins/window: &f" + sg.getRecentJoinCount()
                + " &8| &7Action: &f" + sg.getAction().name());
            return;
        }
        if ("on".equalsIgnoreCase(args[1])) {
            sg.setManualOverride(Boolean.TRUE);
            send(sender, "%prefix% &eSurge Guard manually enabled.");
        } else if ("off".equalsIgnoreCase(args[1])) {
            sg.setManualOverride(Boolean.FALSE);
            send(sender, "%prefix% &aSurge Guard manually disabled.");
        } else if ("auto".equalsIgnoreCase(args[1])) {
            sg.setManualOverride(null);
            send(sender, "%prefix% &aSurge Guard returned to automatic mode.");
        } else {
            send(sender, "%prefix% &eUsage: /antispoof guard [status|on|off|auto]");
        }
    }

    private void handleChannels(CommandSender sender, String[] args) {
        Player target = requirePlayer(sender, args, 1, "channels <player>");
        if (target == null) return;
        PlayerProfile profile = plugin.getPlayerProfiles().get(target.getUniqueId());
        Set<String> channels = profile == null ? Set.of() : profile.getChannels();
        send(sender, "%prefix% &f" + target.getName() + "&7's channels (&f" + channels.size() + "&7): &b"
            + (channels.isEmpty() ? "None" : String.join(", ", channels)));
    }

    private void handleBrand(CommandSender sender, String[] args) {
        Player target = requirePlayer(sender, args, 1, "brand <player>");
        if (target == null) return;
        String brand = plugin.getPlayerBrand(target);
        String ver = plugin.getPlayerVersion(target);
        send(sender, "%prefix% &f" + target.getName() + "&7 brand: &b" + (brand == null ? "Unknown" : brand)
            + " &8(&7v" + (ver == null ? "?" : ver) + "&8)");
    }

    private void handleHost(CommandSender sender, String[] args) {
        Player target = requirePlayer(sender, args, 1, "host <player>");
        if (target == null) return;
        PlayerProfile profile = plugin.getPlayerProfiles().get(target.getUniqueId());
        String host = profile != null && profile.getVirtualHost() != null ? profile.getVirtualHost() : "Unknown";
        send(sender, "%prefix% &f" + target.getName() + "&7 virtual host: &b" + host);
    }

    private void handleOs(CommandSender sender, String[] args) {
        Player target = requirePlayer(sender, args, 1, "os <player>");
        if (target == null) return;
        OsInfo info = plugin.getOsDetectorService().detectOs(target).orElse(null);
        if (info == null) {
            send(sender, "%prefix% &f" + target.getName() + "&7 OS: &eUnknown");
        } else {
            send(sender, "%prefix% &f" + target.getName() + "&7 OS: &b" + info.getOsName()
                + String.format(Locale.ROOT, " &8(&7%.0f%% via %s&8)", info.getConfidence() * 100.0, info.getSource()));
        }
    }

    private void handleMods(CommandSender sender, String[] args) {
        Player target = requirePlayer(sender, args, 1, "mods <player>");
        if (target == null) return;
        PlayerProfile profile = plugin.getPlayerProfiles().get(target.getUniqueId());
        Set<String> mods = profile == null ? Set.of() : profile.getDetectedMods();
        send(sender, "%prefix% &f" + target.getName() + "&7 detected mods (&f" + mods.size() + "&7): &e"
            + (mods.isEmpty() ? "None" : String.join(", ", mods)));
    }

    private void handleKeyProbe(CommandSender sender, String[] args, ProbeKeyType type) {
        if (args.length < 3) {
            send(sender, "%prefix% &eUsage: /antispoof " + args[0] + " <player> <key>");
            return;
        }
        Player target = Bukkit.getPlayerExact(args[1]);
        if (target == null) {
            send(sender, "%prefix% &cPlayer not found: &f" + args[1]);
            return;
        }
        plugin.getTranslationProbeManager().sendSingleKeyProbe(target, args[2], type, sender);
        send(sender, "%prefix% &7Sent " + type.name().toLowerCase(Locale.ROOT) + " probe &f" + args[2] + " &7to &f" + target.getName());
    }

    private void handleCheck(CommandSender sender, String[] args) {
        Collection<Player> targets = resolveTargetOrAll(sender, args, 1);
        for (Player p : targets) {
            PlayerProfile profile = plugin.getPlayerProfiles().get(p.getUniqueId());
            String brand = plugin.getPlayerBrand(p);
            int vCount = profile == null ? 0 : profile.getViolations().size();
            long threat = profile == null ? 0L : profile.getThreatLevel();
            send(sender, "%prefix% &f" + p.getName() + " &8| &7Brand: &b" + (brand == null ? "Unknown" : brand)
                + " &8| &7Flags: " + (vCount > 0 ? "&c" + vCount : "&a0")
                + " &8| &7Threat: &e" + threat);
        }
    }

    private void handleProxy(CommandSender sender, String[] args) {
        Player target = args.length >= 2 ? Bukkit.getPlayerExact(args[1]) : (sender instanceof Player p ? p : null);
        if (target == null) {
            send(sender, "%prefix% &cPlayer not found.");
            return;
        }
        PlayerProfile profile = plugin.getPlayerProfiles().get(target.getUniqueId());
        if (profile == null) {
            send(sender, "%prefix% &eNo profile data for &f" + target.getName());
            return;
        }
        ProxyMetrics m = profile.getProxyState().snapshot(plugin.getConfigManager().getProxySampleWindow());
        ProxyEvaluation ev = plugin.getProxyDetectionManager().evaluate(m);
        send(sender, "%prefix% &f" + target.getName() + " &7Proxy status: &b" + ProxyDetectionManager.formatStatusLabel(ev.status())
            + String.format(Locale.ROOT, " &8| &7Handshake: &f%dms &8| &7Ping: &f%dms &8| &7AvgDiff: &f%.1fms (%d samples)",
                m.handshakeRttMs(), m.lastPingMs(), m.averageDiffMs(), m.sampleCount()));
    }

    private void handleRunCheck(CommandSender sender, String[] args) {
        Collection<Player> targets = resolveTargetOrAll(sender, args, 1);
        for (Player p : targets) {
            plugin.getBrandChannelListener().evaluatePlayerChecks(p);
        }
        send(sender, "%prefix% &aRe-ran brand/channel checks on &f" + targets.size() + " &aplayer(s).");
    }

    private void handleRunMods(CommandSender sender, String[] args) {
        Collection<Player> targets = resolveTargetOrAll(sender, args, 1);
        for (Player p : targets) {
            plugin.getTranslationProbeManager().runAllModProbes(p, sender);
        }
        send(sender, "%prefix% &aStarted mod probes for &f" + targets.size() + " &aplayer(s).");
    }

    private void handleRunBook(CommandSender sender, String[] args) {
        Collection<Player> targets = resolveTargetOrAll(sender, args, 1);
        for (Player p : targets) {
            plugin.getCommandBookProbeManager().runBookProbe(p, sender);
        }
    }

    private void handleStopMods(CommandSender sender, String[] args) {
        Collection<Player> targets = resolveTargetOrAll(sender, args, 1);
        for (Player p : targets) {
            plugin.getTranslationProbeManager().stopProbes(p.getUniqueId());
        }
        send(sender, "%prefix% &eStopped pending mod probes for &f" + targets.size() + " &eplayer(s).");
    }

    private void handleVerify(CommandSender sender, String[] args) {
        if (args.length < 3) {
            send(sender, "%prefix% &eUsage: /antispoof verify <player> <label>");
            return;
        }
        Player target = Bukkit.getPlayerExact(args[1]);
        if (target == null) {
            send(sender, "%prefix% &cPlayer not found: &f" + args[1]);
            return;
        }
        plugin.getTranslationProbeManager().verifyModLabel(target, args[2], sender);
    }

    private void handleSearch(CommandSender sender, String[] args) {
        if (args.length < 2) {
            send(sender, "%prefix% &eUsage: /antispoof search <mod>");
            return;
        }
        String query = args[1].toLowerCase(Locale.ROOT);
        List<String> matches = new ArrayList<>();
        for (Player p : Bukkit.getOnlinePlayers()) {
            PlayerProfile prof = plugin.getPlayerProfiles().get(p.getUniqueId());
            if (prof == null) continue;
            for (String m : prof.getDetectedMods()) {
                if (m.toLowerCase(Locale.ROOT).contains(query)) {
                    matches.add(p.getName() + " (" + m + ")");
                    break;
                }
            }
        }
        send(sender, "%prefix% &7Players matching mod '&f" + args[1] + "&7': &e"
            + (matches.isEmpty() ? "None" : String.join(", ", matches)));
    }

    private void handleClient(CommandSender sender, String[] args) {
        if (args.length < 2) {
            send(sender, "%prefix% &eUsage: /antispoof client <lunar|feather|badlion|labymod> [player|list]");
            return;
        }
        ClientPlatform platform = ClientPlatform.parse(args[1]);
        if (platform == null) {
            send(sender, "%prefix% &cUnknown client platform: &f" + args[1]);
            return;
        }
        if (args.length == 2 || "list".equalsIgnoreCase(args[2])) {
            Map<UUID, Set<String>> all = plugin.getClientApiHookManager().getAllPlatformPlayers(platform);
            List<String> names = new ArrayList<>();
            for (UUID u : all.keySet()) {
                Player p = Bukkit.getPlayer(u);
                if (p != null) names.add(p.getName());
            }
            send(sender, "%prefix% &b" + platform.getDisplayName() + " &7online players (&f" + names.size() + "&7): &f"
                + (names.isEmpty() ? "None" : String.join(", ", names)));
            return;
        }
        Player target = Bukkit.getPlayerExact(args[2]);
        if (target == null) {
            send(sender, "%prefix% &cPlayer not found: &f" + args[2]);
            return;
        }
        Set<String> mods = plugin.getClientApiHookManager().getClientMods(platform, target.getUniqueId());
        send(sender, "%prefix% &f" + target.getName() + " &7" + platform.getDisplayName() + " mods: &e"
            + (mods.isEmpty() ? "None reported" : String.join(", ", mods)));
    }

    private void handleLogs(CommandSender sender, String[] args) {
        if (args.length < 2) {
            List<UUID> logged = plugin.getPlayerLogManager().listLoggedPlayers();
            send(sender, "%prefix% &7Logged players (&f" + logged.size() + "&7): use &f/antispoof logs <player>");
            return;
        }
        OfflinePlayer target = Bukkit.getOfflinePlayer(args[1]);
        List<LogEntry> entries = plugin.getPlayerLogManager().readEntries(target.getUniqueId());
        if (entries.isEmpty()) {
            send(sender, "%prefix% &eNo logs found for &f" + args[1]);
            return;
        }
        send(sender, "%prefix% &7Latest logs for &f" + args[1] + " &8(&7showing last 10 of " + entries.size() + "&8):");
        int start = Math.max(0, entries.size() - 10);
        for (int i = start; i < entries.size(); i++) {
            LogEntry e = entries.get(i);
            String ts = LOG_FMT.format(Instant.ofEpochMilli(e.getTimestamp()));
            send(sender, "&8[" + ts + "] &e[" + e.getLogType().name() + "] &f" + e.getMessage());
        }
    }

    private void handleListChannels(CommandSender sender) {
        ConfigManager cfg = plugin.getConfigManager();
        send(sender, "%prefix% &7Blocked channels (&c" + cfg.getBlockedChannels().size() + "&7): &f"
            + String.join(", ", cfg.getBlockedChannels()));
        send(sender, "%prefix% &7Whitelisted channels (&a" + cfg.getWhitelistedChannels().size() + "&7): &f"
            + String.join(", ", cfg.getWhitelistedChannels()));
    }

    private void handleListBrands(CommandSender sender) {
        Map<String, BrandRuleConfig> rules = plugin.getConfigManager().getBrandRules();
        send(sender, "%prefix% &7Configured brands (&f" + rules.size() + "&7):");
        for (BrandRuleConfig r : rules.values()) {
            send(sender, " &8- &b" + r.getId() + " &8| &7enabled=" + r.isEnabled()
                + " allowed=" + r.isAllowed() + " matchers=" + r.getBrandMatchers());
        }
    }

    private void handleReload(CommandSender sender) {
        if (!sender.hasPermission("antispoof.admin")) {
            send(sender, "%prefix% &cYou need antispoof.admin to reload.");
            return;
        }
        plugin.getConfigManager().reload();
        if (plugin.getProbeFreezeManager() != null) {
            plugin.getProbeFreezeManager().reloadPatterns();
        }
        send(sender, "%prefix% &aConfiguration reloaded cleanly.");
    }

    private void handleConfig(CommandSender sender, String[] args) {
        if (!sender.hasPermission("antispoof.admin")) {
            send(sender, "%prefix% &cYou need antispoof.admin to manage configuration.");
            return;
        }
        if (args.length < 2) {
            send(sender, "%prefix% &eUsage: /antispoof config <reset|update> [file]");
            return;
        }
        String action = args[1].toLowerCase(Locale.ROOT);
        if ("reset".equals(action)) {
            String target = args.length >= 3 ? args[2] : "config.yml";
            if ("all".equalsIgnoreCase(target)) {
                plugin.getConfigManager().resetFileToDefault("config.yml");
                plugin.getConfigManager().resetFileToDefault("brands-and-channels.yml");
                send(sender, "%prefix% &aReset config.yml and brands-and-channels.yml to defaults.");
            } else {
                String file = target.endsWith(".yml") ? target : target + ".yml";
                plugin.getConfigManager().resetFileToDefault(file);
                send(sender, "%prefix% &aReset &f" + file + " &ato defaults.");
            }
        } else if ("update".equals(action)) {
            int addedCfg = plugin.getConfigManager().mergeMissingDefaults("config.yml");
            int addedBrands = plugin.getConfigManager().mergeMissingDefaults("brands-and-channels.yml");
            plugin.getConfigManager().reload();
            send(sender, "%prefix% &aMerged missing defaults (&f" + addedCfg + " &ain config.yml, &f" + addedBrands + " &ain brands-and-channels.yml).");
        } else {
            send(sender, "%prefix% &eUsage: /antispoof config <reset|update> [file]");
        }
    }

    private void sendHelp(CommandSender sender, String label, int page) {
        int maxPages = (int) Math.ceil((double) SUBCOMMANDS.size() / HELP_PAGE_SIZE);
        int clamped = Math.max(1, Math.min(page, maxPages));
        send(sender, "%prefix% &bAntiSpoof Help &8(&fPage " + clamped + "&7/&f" + maxPages + "&8)");
        int start = (clamped - 1) * HELP_PAGE_SIZE;
        int end = Math.min(SUBCOMMANDS.size(), start + HELP_PAGE_SIZE);
        for (int i = start; i < end; i++) {
            SubcommandHelp h = SUBCOMMANDS.get(i);
            send(sender, " &b/" + label + " " + h.usage() + " &8- &7" + h.description());
        }
    }

    private Player requirePlayer(CommandSender sender, String[] args, int idx, String usage) {
        if (args.length <= idx) {
            send(sender, "%prefix% &eUsage: /antispoof " + usage);
            return null;
        }
        Player p = Bukkit.getPlayerExact(args[idx]);
        if (p == null) {
            send(sender, "%prefix% &cPlayer not found: &f" + args[idx]);
        }
        return p;
    }

    private Collection<Player> resolveTargetOrAll(CommandSender sender, String[] args, int idx) {
        if (args.length <= idx || "*".equals(args[idx])) {
            return new ArrayList<>(Bukkit.getOnlinePlayers());
        }
        Player p = Bukkit.getPlayerExact(args[idx]);
        if (p == null) {
            send(sender, "%prefix% &cPlayer not found: &f" + args[idx]);
            return List.of();
        }
        return List.of(p);
    }

    private void handleKeySpoofProbe(CommandSender sender, String[] args) {
        Player target = args.length >= 2 ? Bukkit.getPlayerExact(args[1]) : (sender instanceof Player p ? p : null);
        if (target == null) {
            send(sender, "%prefix% &cUsage: /antispoof keyspoof <player>");
            return;
        }
        if (plugin.getKeySpoofRpProbeManager() == null || !plugin.getKeySpoofRpProbeManager().isAvailable()) {
            send(sender, "%prefix% &cKeySpoof RP probe is disabled or HTTP server not running.");
            return;
        }
        plugin.getKeySpoofRpProbeManager().startProbe(target, sender);
    }

    private void handleAssetLab(CommandSender sender, String[] args) {
        Player target = args.length >= 2 ? Bukkit.getPlayerExact(args[1]) : (sender instanceof Player p ? p : null);
        if (target == null) {
            send(sender, "%prefix% &cUsage: /antispoof assetlab <player>");
            return;
        }
        if (plugin.getAssetProbeLabManager() == null || !plugin.getAssetProbeLabManager().isAvailable()) {
            send(sender, "%prefix% &cAssetLab HTTP server not running.");
            return;
        }
        plugin.getAssetProbeLabManager().startLab(target, sender);
    }

    private void handleRpSpoof(CommandSender sender, String[] args) {
        Player target = args.length >= 2 ? Bukkit.getPlayerExact(args[1]) : (sender instanceof Player p ? p : null);
        if (target == null) {
            send(sender, "%prefix% &cUsage: /antispoof rpspoof <player>");
            return;
        }
        if (plugin.getResourcePackSpoofDetector() == null || !plugin.getResourcePackSpoofDetector().isAvailable()) {
            send(sender, "%prefix% &cResource-Pack Spoof detector is disabled or HTTP server not running.");
            return;
        }
        plugin.getResourcePackSpoofDetector().startCheck(target, sender, null);
    }

    private void send(CommandSender sender, String msg) {
        sender.sendMessage(TextUtil.toComponent(plugin.getConfigManager().expandPrefixes(msg)));
    }

    private static int parseInt(String s, int fallback) {
        try {
            return Integer.parseInt(s);
        } catch (NumberFormatException ignored) {
            return fallback;
        }
    }

    @Override
    public @Nullable List<String> onTabComplete(@NotNull CommandSender sender, @NotNull Command command, @NotNull String alias, @NotNull String[] args) {
        if (args.length == 1) {
            String pref = args[0].toLowerCase(Locale.ROOT);
            return ROOT_SUBS.stream().filter(s -> s.startsWith(pref)).toList();
        }
        String sub = args[0].toLowerCase(Locale.ROOT);
        if (args.length == 2) {
            String pref = args[1].toLowerCase(Locale.ROOT);
            if ("guard".equals(sub)) return filter(List.of("status", "on", "off", "auto"), pref);
            if ("alerts".equals(sub)) return filter(List.of("consistent"), pref);
            if ("config".equals(sub)) return filter(List.of("reset", "update"), pref);
            if ("client".equals(sub)) return filter(List.of("lunar", "feather", "badlion", "labymod"), pref);
            if (Arrays.asList("channels", "brand", "host", "os", "mods", "translate", "keybind", "keyspoof", "assetlab", "rpspoof", "check", "proxy", "runcheck", "runmods", "runbook", "stopmods", "verify", "logs").contains(sub)) {
                List<String> out = new ArrayList<>();
                if (Arrays.asList("check", "runcheck", "runmods", "runbook", "stopmods").contains(sub)) {
                    out.add("*");
                }
                for (Player p : Bukkit.getOnlinePlayers()) {
                    out.add(p.getName());
                }
                return filter(out, pref);
            }
        }
        if (args.length == 3) {
            String pref = args[2].toLowerCase(Locale.ROOT);
            if ("verify".equals(sub)) {
                return filter(new ArrayList<>(plugin.getConfigManager().getModProbeRules().keySet()), pref);
            }
            if ("alerts".equals(sub) && "consistent".equalsIgnoreCase(args[1])) {
                return filter(List.of("on", "off"), pref);
            }
        }
        return List.of();
    }

    private static List<String> filter(List<String> list, String prefix) {
        return list.stream().filter(s -> s.toLowerCase(Locale.ROOT).startsWith(prefix)).toList();
    }
}
