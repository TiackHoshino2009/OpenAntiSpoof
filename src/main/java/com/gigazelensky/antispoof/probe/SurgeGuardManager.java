package com.gigazelensky.antispoof.probe;

import com.gigazelensky.antispoof.config.ConfigManager;
import com.gigazelensky.antispoof.data.SurgeGuardAction;
import java.util.ArrayDeque;
import java.util.Deque;

/**
 * Join-rate surge guard to throttle or bypass heavy probe traffic during bot/join storms.
 */
public final class SurgeGuardManager {
    private final ConfigManager config;
    private final Deque<Long> recentJoins = new ArrayDeque<>();
    private volatile Boolean manualOverride;

    public SurgeGuardManager(ConfigManager config) {
        this.config = config;
    }

    public synchronized void recordJoin() {
        long now = System.currentTimeMillis();
        recentJoins.addLast(now);
        prune(now);
    }

    public synchronized boolean isSurgeActive() {
        if (manualOverride != null) {
            return manualOverride;
        }
        if (!config.isSurgeGuardEnabled() || config.getSurgeGuardAction() == SurgeGuardAction.OFF) {
            return false;
        }
        prune(System.currentTimeMillis());
        return recentJoins.size() >= config.getSurgeGuardJoinsPerWindow();
    }

    public synchronized int getRecentJoinCount() {
        prune(System.currentTimeMillis());
        return recentJoins.size();
    }

    public void setManualOverride(Boolean active) {
        this.manualOverride = active;
    }

    public Boolean getManualOverride() {
        return manualOverride;
    }

    public SurgeGuardAction getAction() {
        return config.getSurgeGuardAction();
    }

    private void prune(long now) {
        long windowMs = Math.max(1000L, config.getSurgeGuardWindowSeconds() * 1000L);
        while (!recentJoins.isEmpty() && now - recentJoins.peekFirst() > windowMs) {
            recentJoins.removeFirst();
        }
    }
}
