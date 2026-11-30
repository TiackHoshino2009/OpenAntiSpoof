package com.gigazelensky.antispoof.util;

import io.papermc.paper.threadedregions.scheduler.ScheduledTask;
import java.util.concurrent.TimeUnit;
import org.bukkit.Bukkit;
import org.bukkit.entity.Entity;
import org.bukkit.plugin.Plugin;

/**
 * Folia-safe Paper scheduler utilities wrapping GlobalRegionScheduler, AsyncScheduler, and EntityScheduler.
 */
public final class SchedulerUtil {
    private SchedulerUtil() {
        throw new UnsupportedOperationException("This is a utility class and cannot be instantiated");
    }

    public static ScheduledTask runGlobal(Plugin plugin, Runnable task) {
        return Bukkit.getGlobalRegionScheduler().run(plugin, ignored -> task.run());
    }

    public static ScheduledTask runGlobalDelayed(Plugin plugin, Runnable task, long delayTicks) {
        return Bukkit.getGlobalRegionScheduler().runDelayed(plugin, ignored -> task.run(), Math.max(1L, delayTicks));
    }

    public static ScheduledTask runGlobalTimer(Plugin plugin, Runnable task, long delayTicks, long periodTicks) {
        return Bukkit.getGlobalRegionScheduler().runAtFixedRate(
            plugin,
            ignored -> task.run(),
            Math.max(1L, delayTicks),
            Math.max(1L, periodTicks)
        );
    }

    public static ScheduledTask runAsync(Plugin plugin, Runnable task) {
        return Bukkit.getAsyncScheduler().runNow(plugin, ignored -> task.run());
    }

    public static ScheduledTask runAsyncDelayed(Plugin plugin, Runnable task, long delay, TimeUnit unit) {
        return Bukkit.getAsyncScheduler().runDelayed(plugin, ignored -> task.run(), Math.max(1L, delay), unit);
    }

    public static ScheduledTask runAsyncTimer(Plugin plugin, Runnable task, long delay, long period, TimeUnit unit) {
        return Bukkit.getAsyncScheduler().runAtFixedRate(
            plugin,
            ignored -> task.run(),
            Math.max(1L, delay),
            Math.max(1L, period),
            unit
        );
    }

    public static ScheduledTask runEntity(Plugin plugin, Entity entity, Runnable task) {
        return entity.getScheduler().run(plugin, ignored -> task.run(), null);
    }

    public static ScheduledTask runEntityDelayed(Plugin plugin, Entity entity, Runnable task, long delayTicks) {
        return entity.getScheduler().runDelayed(plugin, ignored -> task.run(), null, Math.max(1L, delayTicks));
    }

    public static ScheduledTask runEntityTimer(Plugin plugin, Entity entity, Runnable task, long delayTicks, long periodTicks) {
        return entity.getScheduler().runAtFixedRate(
            plugin,
            ignored -> task.run(),
            null,
            Math.max(1L, delayTicks),
            Math.max(1L, periodTicks)
        );
    }

    public static void cancelQuietly(ScheduledTask task) {
        if (task != null) {
            try {
                task.cancel();
            } catch (Throwable ignored) {
            }
        }
    }
}
