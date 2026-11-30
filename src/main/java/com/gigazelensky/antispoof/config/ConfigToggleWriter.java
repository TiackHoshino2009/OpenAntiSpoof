package com.gigazelensky.antispoof.config;

import java.io.File;
import java.io.IOException;
import java.util.logging.Level;
import java.util.logging.Logger;
import org.bukkit.configuration.file.YamlConfiguration;

/**
 * Persists targeted GUI/command toggle changes cleanly into config.yml or brands-and-channels.yml.
 */
public final class ConfigToggleWriter {
    private ConfigToggleWriter() {
    }

    public static boolean setValue(File file, String path, Object value, Logger logger) {
        if (file == null || path == null || path.isBlank()) {
            return false;
        }
        try {
            YamlConfiguration yaml = YamlConfiguration.loadConfiguration(file);
            yaml.set(path, value);
            yaml.save(file);
            return true;
        } catch (IOException e) {
            if (logger != null) {
                logger.log(Level.WARNING, "Failed to persist config value at " + path + " in " + file.getName(), e);
            }
            return false;
        }
    }
}
