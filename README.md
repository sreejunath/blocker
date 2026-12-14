# Crosopide Blocker

**Windows Entertainment & Distraction Control System**  
**Crosopide Technologies • Developed by Sreejunath**

Crosopide Blocker is a persistent, administrator-controlled Windows 10/11 application and background protection service designed to block distracting websites, mirrors, desktop apps, and local-network traffic.

---

## Key Features

- **Two Independent Blocking Modes**
  - **Option 1 – Block on This Device:** Blocks websites across all browsers (Chrome, Edge, Firefox, Brave, Opera), desktop apps, `hosts` rules with tamper protection, Windows Firewall outbound rules, local IPv4/IPv6 DNS filtering, browser DoH policies, and QUIC/DoT anti-bypass rules.
  - **Option 2 – Block on Network:** Runs your Windows PC as a dedicated Network DNS Filtering Server (`0.0.0.0:53`) or integrates with a compatible router/gateway API so phones, tablets, and other LAN devices receive restrictions.
- **Priority Platforms Quick Access:** One-click blocking for **YouTube**, **YouTube Mirrors & Unofficial Streaming**, **Instagram**, **WhatsApp**, **Netflix**, and **JioCinema / JioHotstar**, plus full categorized platform and custom domain/executable management.
- **Persistent Background Protection (`SysDiagHostSvc`):** Closing the GUI window does **not** disable blocking. The service starts automatically with Windows, restores your last blocking state on boot/wake, and restricts ordinary users from stopping it.
- **Administrator Security:** PBKDF2-HMAC-SHA512 password hashing (initial password: `Admin*26`), auto-lock on activation, password-verified **Stop Blocking**, and an **authenticated uninstaller** (`CrosopideBlockerUninstaller.exe`).

---

## Easy Install on Any Windows 10 / 11 Device

### Option A: One-Step Source Install (PowerShell)
1. Clone this repository:
   ```powershell
   git clone https://github.com/sreejunath/blocker.git
   cd blocker
   ```
2. Run the easy installer script (automatically installs .NET 8 SDK if needed, builds, tests, and launches the elevated setup):
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\install-from-source.ps1
   ```
3. Launch **Crosopide Blocker** from the **Start Menu** and unlock with the initial password `Admin*26` (change it in **Settings** immediately).

### Option B: Pre-Built Release Installer
1. Download the release package (`CrosopideBlockerSetup.exe` + `payload\`).
2. Right-click **`CrosopideBlockerSetup.exe`** → **Run as administrator**.

---

## Updating on an Already Installed Device

Your existing administrator password, platform selections, custom rules, and activity logs (stored in `%ProgramData%\CrosopideBlocker\crosopide.db`) are **preserved** during updates.

### Option A: One-Step Update (PowerShell)
1. Close any open **Crosopide Blocker** GUI window.
2. In your cloned `blocker` folder, run:
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\update-from-source.ps1
   ```
   This pulls the latest changes from GitHub, rebuilds and runs tests, and launches `CrosopideBlockerSetup.exe` as Administrator to update `SysDiagHostSvc` (`sysdiaghost.exe`) and the GUI.

### Option B: Manual Update
1. Close any open **Crosopide Blocker** GUI window.
2. Pull and rebuild:
   ```powershell
   git pull origin main
   powershell -ExecutionPolicy Bypass -File .\build-release.ps1
   ```
3. Right-click **`dist\CrosopideBlockerSetup.exe`** → **Run as administrator**.
4. Open **Crosopide Blocker** from the **Start Menu**, unlock, and click **Start Blocking & Auto-Lock** if you want to immediately re-apply updated rules.

---

## Documentation

- [Setup Guide](docs/SETUP_GUIDE.md)
- [Network Blocking & Router Configuration Guide](docs/NETWORK_BLOCKING_GUIDE.md)
- [Troubleshooting Guide](docs/TROUBLESHOOTING_GUIDE.md)

---

**Developer:** Sreejunath  
**Organization:** Crosopide Technologies
