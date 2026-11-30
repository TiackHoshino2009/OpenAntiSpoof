package com.gigazelensky.antispoof.fingerprint;

import java.net.Inet4Address;

public record Ipv4Endpoint(Inet4Address address, int port) {
}
