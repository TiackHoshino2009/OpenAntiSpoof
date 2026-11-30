package com.gigazelensky.antispoof.data;

import java.util.List;

public final class IdentityRecord {
    private final List<String> allAccounts;
    private final List<String> altAccounts;

    public IdentityRecord(List<String> allAccounts, List<String> altAccounts) {
        this.allAccounts = allAccounts == null ? List.of() : List.copyOf(allAccounts);
        this.altAccounts = altAccounts == null ? List.of() : List.copyOf(altAccounts);
    }

    public List<String> getAllAccounts() {
        return allAccounts;
    }

    public List<String> getAltAccounts() {
        return altAccounts;
    }
}
