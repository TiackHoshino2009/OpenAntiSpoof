package com.gigazelensky.antispoof.api;

import com.gigazelensky.antispoof.core.AntiSpoofPlugin;
import com.gigazelensky.antispoof.core.EventBus;

public final class ApiLifecycle {
    private ApiLifecycle() {
        throw new UnsupportedOperationException("This is a utility class and cannot be instantiated");
    }

    public static void initialize(AntiSpoofPlugin plugin, EventBus eventBus) {
        AntiSpoofAPI.initialize(plugin, eventBus);
    }

    public static void reset() {
        AntiSpoofAPI.reset();
    }
}
