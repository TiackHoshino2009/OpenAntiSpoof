package com.gigazelensky.antispoof.core;

import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Consumer;

public final class EventSubscription implements AutoCloseable {
    private final EventBus bus;
    private final Class<?> eventType;
    private final Consumer<?> consumer;
    private final AtomicBoolean closed = new AtomicBoolean(false);

    EventSubscription(EventBus bus, Class<?> eventType, Consumer<?> consumer) {
        this.bus = bus;
        this.eventType = eventType;
        this.consumer = consumer;
    }

    @Override
    @SuppressWarnings({"unchecked", "rawtypes"})
    public void close() {
        if (closed.compareAndSet(false, true)) {
            bus.unsubscribe((Class) eventType, (Consumer) consumer);
        }
    }
}
