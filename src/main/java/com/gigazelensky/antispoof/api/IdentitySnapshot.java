package com.gigazelensky.antispoof.api;

import java.util.List;
import java.util.Objects;
import java.util.UUID;

public record IdentitySnapshot(
    UUID target,
    String targetName,
    List<String> allAccounts,
    List<String> altAccounts
) {
    public IdentitySnapshot {
        Objects.requireNonNull(target, "target");
        allAccounts = allAccounts == null ? List.of() : List.copyOf(allAccounts);
        altAccounts = altAccounts == null ? List.of() : List.copyOf(altAccounts);
    }

    public int accountCount() {
        return allAccounts.size();
    }

    public int altCount() {
        return altAccounts.size();
    }

    public boolean hasAlts() {
        return !altAccounts.isEmpty();
    }
}
