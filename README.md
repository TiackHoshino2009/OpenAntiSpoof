# OpenAntiSpoof
- **Paper / Folia 1.20.6** + **PacketEvents 2.7.0+**

## Hướng dẫn Build

### Yêu cầu môi trường
- **JDK**: Java 21 trở lên (khuyến nghị JDK 21 LTS).
- Dự án đã tích hợp sẵn Gradle Wrapper, không cần cài đặt Gradle riêng.

### Các bước build

- **Trên Windows**:
  ```cmd
  .\gradlew.bat build
  ```

- **Trên Linux / macOS**:
  ```bash
  chmod +x gradlew
  ./gradlew build
  ```

Sau khi quá trình biên dịch hoàn tất (`BUILD SUCCESSFUL`), file mod thành phẩm sẽ nằm tại:
```text
build/libs/vcore-Release.jar
```

---

## Hướng dẫn Sử dụng

1. **Cài đặt môi trường:**
   - Cài đặt **Minecraft 1.21** hoặc **1.21.1**.
   - Cài đặt **Paper** Và **packetevents**

2. **Cài đặt Plugin:**
   - Copy file `OpenAntiSpoof-1.5.0.jar` (nằm trong thư mục `build/libs/`) vào thư mục `Plugin`.
   - Khởi động Server.

### 5. Commands, GUI & Placeholders
- **Commands** (`AntiSpoofCommand`, 30 subcommands): `/antispoof <gui|alerts|guard|channels|brand|host|os|mods|translate|keybind|keyspoof|assetlab|rpspoof|check|proxy|runcheck|runmods|runbook|stopmods|verify|search|client|logs|listchannels|listbrands|reload|config|help>`.
- **Staff GUI**: `MainMenuGui`, `ConfigGui`, `ClientBrandsGui`, `PlayerListGui`, `PlayerInfoGui`, and `LogSnapshotGui` for live inspection and live config toggling.
- **PlaceholderAPI** (`AntiSpoofPlaceholderExpansion`): `%antispoof_brand%`, `%antispoof_version%`, `%antispoof_locale%`, `%antispoof_os%`, `%antispoof_proxy%`, `%antispoof_threat%`, `%antispoof_mods%`, `%antispoof_channels%`, `%antispoof_bedrock%`, `%antispoof_flagged%`.
