package com.gigazelensky.antispoof.hook;

import com.gigazelensky.antispoof.core.AntiSpoofPlugin;
import com.gigazelensky.antispoof.data.OsInfo;
import com.gigazelensky.antispoof.data.PlayerProfile;
import com.gigazelensky.antispoof.data.ProxyEvaluation;
import java.util.Locale;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.bukkit.entity.Player;

/**
 * Resolves %antispoof_<key>% placeholders for both PlaceholderAPI and punishment/alert commands
 * (reconstructed from lIIIIIlIllIllIl).
 */
public final class PlaceholderFormatter {
    private static final Pattern PLACEHOLDER_PATTERN = Pattern.compile("%antispoof_([a-z0-9_]+)%");

    private PlaceholderFormatter() {
    }

    public static String resolveKey(AntiSpoofPlugin plugin, Player player, UUID uuid, String key) {
        if (plugin == null || key == null) {
            return "none";
        }
        UUID id = uuid != null ? uuid : (player != null ? player.getUniqueId() : null);
        if (id == null) {
            return "none";
        }
        PlayerProfile profile = plugin.getPlayerProfiles().get(id);
        return switch (key.toLowerCase(Locale.ROOT)) {
            case "brand", "client_brand" -> nonEmpty(plugin.getPlayerBrands().get(id), "Unknown");
            case "version", "client_version" -> nonEmpty(plugin.getPlayerVersions().get(id), "Unknown");
            case "locale" -> nonEmpty(plugin.getPlayerLocales().get(id), "Unknown");
            case "os", "operating_system" -> {
                OsInfo info = plugin.getOsInfo(id);
                yield info != null ? info.getOsName() : "Unknown";
            }
            case "os_confidence" -> {
                OsInfo info = plugin.getOsInfo(id);
                yield info != null ? String.format(Locale.ROOT, "%.0f%%", info.getConfidence() * 100.0) : "0%";
            }
            case "bedrock" -> String.valueOf(player != null && plugin.isBedrock(player));
            case "channels" -> profile == null || profile.getChannels().isEmpty() ? "none" : String.join(", ", profile.getChannels());
            case "mods", "detected_mods" -> profile == null || profile.getDetectedMods().isEmpty() ? "none" : String.join(", ", profile.getDetectedMods());
            case "violations" -> profile == null || profile.getViolations().isEmpty() ? "none" : String.join(", ", profile.getViolations());
            case "violation_count" -> String.valueOf(profile == null ? 0 : profile.getViolations().size());
            case "threat_level" -> String.valueOf(profile == null ? 0L : profile.getThreatLevel());
            case "host", "virtual_host" -> profile == null ? "Unknown" : nonEmpty(profile.getVirtualHost(), "Unknown");
            case "proxy_status" -> {
                if (profile == null || plugin.getProxyDetectionManager() == null) yield "Unknown";
                ProxyEvaluation eval = plugin.getProxyDetectionManager().evaluate(
                    profile.getProxyState().snapshot(plugin.getConfigManager().getProxySampleWindow()));
                yield eval.status();
            }
            case "fingerprint" -> plugin.getIdentityLinkerManager() != null
                ? plugin.getIdentityLinkerManager().getFingerprint(id).orElse("none")
                : "none";
            case "alts" -> plugin.getIdentityLinkerManager() != null
                ? plugin.getIdentityLinkerManager().getIdentityRecord(id)
                    .map(r -> r.getAltAccounts().isEmpty() ? "none" : String.join(", ", r.getAltAccounts()))
                    .orElse("none")
                : "none";
            default -> "none";
        };
    }

    public static String formatTemplate(AntiSpoofPlugin plugin, Player player, String template) {
        if (template == null || template.isEmpty()) {
            return "";
        }
        String out = plugin.getConfigManager().expandPrefixes(template);
        if (player != null) {
            out = out.replace("%player%", player.getName())
                     .replace("%uuid%", player.getUniqueId().toString())
                     .replace("%brand%", nonEmpty(plugin.getPlayerBrand(player), "Unknown"))
                     .replace("%version%", nonEmpty(plugin.getPlayerVersion(player), "Unknown"));
        }
        Matcher m = PLACEHOLDER_PATTERN.matcher(out);
        StringBuffer sb = new StringBuffer();
        while (m.find()) {
            String val = resolveKey(plugin, player, player != null ? player.getUniqueId() : null, m.group(1));
            m.appendReplacement(sb, Matcher.quoteReplacement(val));
        }
        m.appendTail(sb);
        return sb.toString();
    }

    private static String nonEmpty(String s, String fallback) {
        return s == null || s.isBlank() ? fallback : s;
    }
}
