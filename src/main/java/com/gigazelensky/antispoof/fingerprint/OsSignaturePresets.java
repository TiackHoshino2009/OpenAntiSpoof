package com.gigazelensky.antispoof.fingerprint;

import java.util.EnumMap;

/**
 * Reference IPv4/TCP SYN signatures for Linux, Windows, and macOS (exact values from AntiSpoof 1.5.0).
 */
public final class OsSignaturePresets {
    public static final TcpSignature LINUX;
    public static final TcpSignature WINDOWS;
    public static final TcpSignature APPLE;

    static {
        EnumMap<TcpFingerprintFeature, Object> linux = new EnumMap<>(TcpFingerprintFeature.class);
        linux.put(TcpFingerprintFeature.IP_TOTAL_LEN, 60);
        linux.put(TcpFingerprintFeature.IP_IDENTIFICATION, 61394);
        linux.put(TcpFingerprintFeature.IP_TIME_TO_LIVE, 50);
        linux.put(TcpFingerprintFeature.TCP_OPTIONS, "Maximum Segment Size|SACK Permitted|Timestamps|No Operation|Window Scale");
        linux.put(TcpFingerprintFeature.TCP_OFFSET, 10);
        linux.put(TcpFingerprintFeature.TCP_WINDOW_SCALING, 7);
        linux.put(TcpFingerprintFeature.TCP_WINDOW_SIZE, 64240);
        linux.put(TcpFingerprintFeature.TCP_TIMESTAMP, 687336770);
        linux.put(TcpFingerprintFeature.TCP_TIMESTAMP_ECHO_REPLY, 0);
        linux.put(TcpFingerprintFeature.TCP_MAXIMUM_SEGMENT_SIZE, 1460);
        LINUX = new TcpSignature(linux);

        EnumMap<TcpFingerprintFeature, Object> windows = new EnumMap<>(TcpFingerprintFeature.class);
        windows.put(TcpFingerprintFeature.IP_TOTAL_LEN, 52);
        windows.put(TcpFingerprintFeature.IP_IDENTIFICATION, 44594);
        windows.put(TcpFingerprintFeature.IP_TIME_TO_LIVE, 111);
        windows.put(TcpFingerprintFeature.TCP_OPTIONS, "Maximum Segment Size|No Operation|Window Scale|No Operation|No Operation|SACK Permitted");
        windows.put(TcpFingerprintFeature.TCP_OFFSET, 8);
        windows.put(TcpFingerprintFeature.TCP_WINDOW_SCALING, 8);
        windows.put(TcpFingerprintFeature.TCP_WINDOW_SIZE, 64240);
        windows.put(TcpFingerprintFeature.TCP_MAXIMUM_SEGMENT_SIZE, 1452);
        WINDOWS = new TcpSignature(windows);

        EnumMap<TcpFingerprintFeature, Object> apple = new EnumMap<>(TcpFingerprintFeature.class);
        apple.put(TcpFingerprintFeature.IP_TOTAL_LEN, 64);
        apple.put(TcpFingerprintFeature.IP_IDENTIFICATION, 0);
        apple.put(TcpFingerprintFeature.IP_TIME_TO_LIVE, 50);
        apple.put(TcpFingerprintFeature.TCP_OPTIONS, "");
        apple.put(TcpFingerprintFeature.TCP_OFFSET, 11);
        apple.put(TcpFingerprintFeature.TCP_WINDOW_SCALING, 6);
        apple.put(TcpFingerprintFeature.TCP_WINDOW_SIZE, 65535);
        apple.put(TcpFingerprintFeature.TCP_TIMESTAMP, 661931028);
        apple.put(TcpFingerprintFeature.TCP_TIMESTAMP_ECHO_REPLY, 0);
        apple.put(TcpFingerprintFeature.TCP_MAXIMUM_SEGMENT_SIZE, 1460);
        APPLE = new TcpSignature(apple);
    }

    private OsSignaturePresets() {
    }
}
