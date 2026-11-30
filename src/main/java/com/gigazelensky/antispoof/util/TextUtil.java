package com.gigazelensky.antispoof.util;

import java.util.regex.Matcher;
import java.util.regex.Pattern;
import net.kyori.adventure.text.Component;
import net.kyori.adventure.text.minimessage.MiniMessage;
import net.kyori.adventure.text.serializer.legacy.LegacyComponentSerializer;
import net.kyori.adventure.text.serializer.plain.PlainTextComponentSerializer;
import net.md_5.bungee.api.chat.BaseComponent;
import net.md_5.bungee.api.chat.TextComponent;
import org.bukkit.ChatColor;

/**
 * Unified legacy-color, hex (&#RRGGBB / &x&R&R&G&G&B&B), and MiniMessage formatter.
 */
public final class TextUtil {
    private static final Pattern HEX_PATTERN = Pattern.compile("([&§]#[A-Fa-f0-9]{6})|([&§]x([&§][A-Fa-f0-9]){6})");
    private static final MiniMessage MINI_MESSAGE = MiniMessage.miniMessage();
    private static final LegacyComponentSerializer LEGACY_SECTION = LegacyComponentSerializer.builder()
        .character('§')
        .hexColors()
        .useUnusualXRepeatedCharacterHexFormat()
        .build();

    private TextUtil() {
        throw new UnsupportedOperationException("This is a utility class and cannot be instantiated");
    }

    public static String toMiniMessage(String input) {
        if (input == null || input.isEmpty()) {
            return "";
        }
        StringBuilder out = new StringBuilder(input.length() + 16);
        Matcher matcher = HEX_PATTERN.matcher(input);
        int last = 0;
        while (matcher.find()) {
            out.append(convertLegacyCodes(input.substring(last, matcher.start())));
            String match = matcher.group();
            String hex;
            if (match.charAt(1) == '#') {
                hex = match.substring(2);
            } else {
                StringBuilder h = new StringBuilder(6);
                for (int i = 3; i < match.length(); i += 2) {
                    h.append(match.charAt(i));
                }
                hex = h.toString();
            }
            out.append("<#").append(hex).append('>');
            last = matcher.end();
        }
        out.append(convertLegacyCodes(input.substring(last)));
        return out.toString();
    }

    private static String convertLegacyCodes(String s) {
        if (s.isEmpty()) {
            return s;
        }
        StringBuilder sb = new StringBuilder(s.length() + 8);
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if ((c == '&' || c == '§') && i + 1 < s.length()) {
                String tag = legacyCharToTag(Character.toLowerCase(s.charAt(i + 1)));
                if (tag != null) {
                    sb.append(tag);
                    i++;
                    continue;
                }
            }
            sb.append(c);
        }
        return sb.toString();
    }

    private static String legacyCharToTag(char code) {
        return switch (code) {
            case '0' -> "<black>";
            case '1' -> "<dark_blue>";
            case '2' -> "<dark_green>";
            case '3' -> "<dark_aqua>";
            case '4' -> "<dark_red>";
            case '5' -> "<dark_purple>";
            case '6' -> "<gold>";
            case '7' -> "<gray>";
            case '8' -> "<dark_gray>";
            case '9' -> "<blue>";
            case 'a' -> "<green>";
            case 'b' -> "<aqua>";
            case 'c' -> "<red>";
            case 'd' -> "<light_purple>";
            case 'e' -> "<yellow>";
            case 'f' -> "<white>";
            case 'k' -> "<obfuscated>";
            case 'l' -> "<bold>";
            case 'm' -> "<strikethrough>";
            case 'n' -> "<underlined>";
            case 'o' -> "<italic>";
            case 'r' -> "<reset>";
            default -> null;
        };
    }

    public static Component toComponent(String input) {
        if (input == null || input.isEmpty()) {
            return Component.empty();
        }
        try {
            return MINI_MESSAGE.deserialize(toMiniMessage(input)).compact();
        } catch (Exception ignored) {
            return LEGACY_SECTION.deserialize(ChatColor.translateAlternateColorCodes('&', input));
        }
    }

    public static String colorize(String input) {
        if (input == null || input.isEmpty()) {
            return "";
        }
        try {
            return LEGACY_SECTION.serialize(toComponent(input));
        } catch (Exception ignored) {
            return ChatColor.translateAlternateColorCodes('&', input);
        }
    }

    public static String stripColor(String input) {
        if (input == null || input.isEmpty()) {
            return "";
        }
        try {
            return PlainTextComponentSerializer.plainText().serialize(toComponent(input));
        } catch (Exception ignored) {
            return ChatColor.stripColor(ChatColor.translateAlternateColorCodes('&', input));
        }
    }

    public static BaseComponent[] toBungeeComponents(String input) {
        return TextComponent.fromLegacyText(colorize(input));
    }
}
