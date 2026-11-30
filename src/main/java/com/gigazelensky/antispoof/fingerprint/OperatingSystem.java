package com.gigazelensky.antispoof.fingerprint;

public enum OperatingSystem {
    LINUX("Linux", OsSignaturePresets.LINUX),
    WINDOWS("Windows", OsSignaturePresets.WINDOWS),
    APPLE("macOS", OsSignaturePresets.APPLE);

    private final String displayName;
    private final TcpSignature referenceSignature;

    OperatingSystem(String displayName, TcpSignature referenceSignature) {
        this.displayName = displayName;
        this.referenceSignature = referenceSignature;
    }

    public String getDisplayName() {
        return displayName;
    }

    public TcpSignature getReferenceSignature() {
        return referenceSignature;
    }
}
