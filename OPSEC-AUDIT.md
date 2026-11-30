# AntiSpoof 1.5.0 — OPSEC & Security Audit Report

## 1. Target Provenance
- **Source binary**: `AntiSpoof-1.5.0-Windows.jar` (36,055,136 bytes, SHA-256 `13D75646A0D66F56369635A186EA84EF12E24968845357A918608975FA570CA0`)
- **Protection layers fully unpacked & analyzed**:
  1. Outer ZKM + JNIC 3.5.1 shell (`AntiSpoofNative`, 5.95 MB) + 142 decoy entries + AES-256-ECB/PKCS5Padding + XZ inner payload (`x86_64-windows`, 29.22 MB).
  2. Inner ZKM (224/224 live `<clinit>` class keys harvested, 85,412+ member/string/int indys resolved) + JNIC 3.5.1 + VMProtect 3.x core DLL (`AntiSpoofCoreNative.dll`, 27.47 MB -> unpacked 89.57 MB live memory dump -> 3,440 `.data` cache slots resolved -> 27,501 JNIC dispatcher/opaque-branch sites unflattened -> 6 Ghidra decompilation batches).
- **Reconstructed output**: 100% pure-Java Paper/Folia 1.20.x plugin (`com.gigazelensky.antispoof.*`), zero native DLLs, zero ZKM runtime, zero obfuscated identifiers.

---

## 2. Stripped DRM, Licensing, Telemetry & Anti-RE Components

| Original Class / Artifact | Classification | Findings & Action Taken |
|---|---|---|
| Outer loader (`com.gigazelensky.antispoofpro...` 18 classes + `AntiSpoofNative` + `x86_64-*` + `dontcrack.jpeg`) | Outer DRM Shell & Loader | **Removed completely.** Contained AES-256 payload loader, custom `URLClassLoader`, anti-debug enums, and Unsafe anti-tamper. |
| `lIIIIIIIIIIIllI` (79 native methods) | License Validator & Phone-Home Client | **Removed completely.** Hardcoded C2/license endpoints (`http://0t4cn4zjjt.antispoof.pro:25597`, `http://l4oyst0rm.mikitamc.ink:25597`, `http://us.apsara.lol:25597`), 2048-bit RSA public key, `AS-` license validation, and JVM/OS runtime fingerprinting (`java.runtime.*`, `java.vm.*`, `sun.java.command`, `os.*`, salts `c1ba7fd0-ua-salt` / `f8a8c6a1-runtime-fp`). |
| `IIlIIllIlIllIIl`, `lIIIIIlIlllIIII`, `IlIIlIllIIIIIll`, `IIlIIlIlIIIllIl`, `lIIlllIllIlIlII`, `llIllIIIllIllII`, `IIlIlIIlIlIlIll`, `IllIllllIIlllll`, `IlllIIlIlIIlllI`, `IIIIIIIlllIlIll`, `IIlIlIlIIlIIllI`, + 6 keypair records | Post-Quantum License v3 Crypto (`antispoof-license-v3/hybrid/ml-kem-768+x25519`, `ASV3`/`ASR3`) | **Removed completely.** Used exclusively for encrypted license server handshakes and signature verification. |
| `IIIIIIIIIIlllIl`, `IIlIlIIIIIlIIIl`, `IIIlIIIIIIIllll` | Anti-Debugger & Process Scanner | **Removed completely.** Scanned host OS processes for `processhacker`, `ida.exe`, `recaf`, `cheatengine`, `wireshark`, `fiddler`, `x64dbg`, `dnspy`, `lldb`, `ollydbg`, `charles`, `jconsole`, `jbytecode`, `ghidra`, `burp`, `jvisualvm`, `decompiler`, `gdb`, plus timing checks. |
| `IIlIlllIIIllIIl` (39 native methods) | `sun.misc.Unsafe` Anti-Tamper | **Removed completely.** Direct memory manipulation / anti-tamper crash routines. |
| `IlIIlIIllIIlIlI`, `IllllIllllIIIll`, `IlllllIlIllIIII`, `lllIlIlIIIIllII`, `IIllIIIllIlllII`, `IlIIIllIIIlllIl`, `llIIlIlIlllIIll` | Bytecode Integrity Hasher & License Traps | **Removed completely.** SHA-512 class hashing, `1f74b2d9-integrity-token` checks, `License validation failed` `<clinit>` throws, and GUI constructor traps (`IlIIIIIlIlIIIIl` / `lIlIIlIlIIlIlll`). |
| `IIllllIIIIIlIll` lockdown hooks | `antispoof.pluginOnlyLockdown` / `Bukkit.shutdown()` / `System.exit()` | **Removed completely.** All `System.exit()`, `Bukkit.shutdown()`, and `Server.shutdown()` calls stripped from core, listeners, and log reader (`IlIlIlIIIIlIIll`, `lIIlIllIIlIlIIl`). |
| `IIIllIIlllIIllI` | Outbound Update Checker | **Removed completely.** Removed unsolicited outbound HTTP polling to `https://api.github.com/repos/GigaZelensky/AntiSpoof/releases/latest` and `https://builtbybit.com/resources/69263/`. |
| `IlIlIlllIIIIIII`, `lIIIIlllllllIII`, `com.gigazelensky.AntiSpoofNative`, 139 decoy `.class` entries | ZKM Runtime & JNIC Loader | **Removed completely.** |

---

## 3. Preserved Anti-Spoof & Anti-OpSec Detection Subsystems (100% Intact)

All legitimate client-verification and anti-OpSec (`aurickk/OpSec` vanilla-spoof client) detection mechanics are preserved cleanly in pure Java:

| Subsystem | Package / Class | Network / System Surface Audit |
|---|---|---|
| Brand, Channel & Virtual-Host Verification | `packet.BrandChannelListener` | PacketEvents-only (`HANDSHAKE`, `Configuration/Play PLUGIN_MESSAGE`, `CLIENT_SETTINGS`). Zero outbound connections. |
| Sign & Anvil Translation / Keybind Probing | `probe.TranslationProbeManager` | PacketEvents-only (`BLOCK_CHANGE`, `BLOCK_ENTITY_DATA`, `OPEN_SIGN_EDITOR`, `UPDATE_SIGN`, `NAME_ITEM`). Baseline vanilla keys (`gui.stats`, `selectServer.refresh`, `itemGroup.combat`, `narrator.screen.title`) + `⟦`/`⟧` markers intact. |
| Command-Book Verification Probe | `probe.CommandBookProbeManager` | Paper Adventure `Book` API + Folia `EntityScheduler`. Zero external I/O. |
| Resource-Pack Identity Linker & Asset Probes | `probe.ProbeHttpServer`, `probe.IdentityLinkerManager`, `probe.AssetProbeListener`, `probe.ResourcePackIntegrityListener` | Local NanoHTTPD server (**disabled by default** in `config.yml`, binds only when `identity-linker.enabled` or `asset-probe.enabled` is set to `true` by server admin). Serves synthetic ZIP packs + `305 Use Proxy` cache probe. |
| Passive TCP/OS Fingerprinting | `fingerprint.PcapSnifferThread`, `fingerprint.OsFingerprintManager`, `fingerprint.TcpFingerprintFeature`, `fingerprint.OsSignaturePresets` | Local Pcap4J BPF filter (`dst port <mc_port>`), **disabled by default** (`os-detection.use-tcp-sniffer: false`), gracefully degrades if libpcap/Npcap is absent. Exact Linux/Windows/macOS weights & presets preserved. |
| Proxy / VPN RTT Heuristic | `probe.ProxyDetectionManager` | Compares TCP SYN-ACK handshake RTT against PacketEvents KeepAlive RTT; surge-guard aware. |
| Active Recon Scanner | `probe.ActiveReconScanner` | **Disabled by default** (`active-recon.enabled: false`). When explicitly enabled by admin, probes admin-configured ports on connecting non-RFC1918 player IPs. |
| Client API Hooks & PlaceholderAPI | `hook.ClientApiHookManager`, `hook.AntiSpoofPlaceholderExpansion` | Lunar Apollo, Badlion `badlion:modapi`, Feather, LabyMod reflective hooks, Floodgate/Geyser Bedrock check, `%antispoof_*%`. |
| Punishments | `core.AntiSpoofPlugin#executePunishment` | Executes only admin-configured commands from `config.yml` via `Bukkit.dispatchCommand`, gated by cancellable `AntiSpoofPrePunishmentEvent`. Zero hardcoded commands, zero `setOp()`. |

---

## 4. Static Verification Checks
- Zero occurrences of `antispoof.pro`, `mikitamc.ink`, `apsara.lol`, `builtbybit.com`, `api.github.com`.
- Zero occurrences of `sun.misc.Unsafe`, `System.exit`, `Bukkit.shutdown`, `Runtime.exec`, `ProcessBuilder`, `setOp`, `URLClassLoader`, `System.load` / `System.loadLibrary`.
- Zero native `.dll`/`.so`/`.dylib` binaries or obfuscated class/method names in output JAR.
