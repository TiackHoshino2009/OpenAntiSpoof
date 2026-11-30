package com.gigazelensky.antispoof.core;

import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Consumer;

/**
 * Lightweight internal synchronous event bus bridging core detection events to AntiSpoofAPI.
 */
public final class EventBus {
    private final Map<Class<?>, List<Consumer<?>>> listeners = new ConcurrentHashMap<>();

    public <T> EventSubscription subscribe(Class<T> eventType, Consumer<T> consumer) {
        Objects.requireNonNull(eventType, "eventType");
        Objects.requireNonNull(consumer, "consumer");
        listeners.computeIfAbsent(eventType, k -> new CopyOnWriteArrayList<>()).add(consumer);
        return new EventSubscription(this, eventType, consumer);
    }

    <T> void unsubscribe(Class<T> eventType, Consumer<T> consumer) {
        List<Consumer<?>> list = listeners.get(eventType);
        if (list != null) {
            list.remove(consumer);
        }
    }

    @SuppressWarnings("unchecked")
    public <T> void publish(T event) {
        if (event == null) {
            return;
        }
        List<Consumer<?>> list = listeners.get(event.getClass());
        if (list == null || list.isEmpty()) {
            return;
        }
        for (Consumer<?> raw : list) {
            try {
                ((Consumer<T>) raw).accept(event);
            } catch (Throwable ignored) {
            }
        }
    }

    public void clear() {
        listeners.clear();
    }
}
