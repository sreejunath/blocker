# Crosopide Blocker — Setup Guide

**Developed by Sreejunath**  
**Platform:** Windows 10 / Windows 11 (x64)

## 1. System Requirements
- Windows 10 (version 1809 or later) or Windows 11 (x64).
- Administrator privileges for installation, service registration, and uninstallation.
- Port `53` (UDP/TCP) available if using the built-in DNS Filtering Server.

## 2. Installation
1. Build or obtain the release package in `dist\` containing `CrosopideBlockerSetup.exe` and the `payload\` directory.
2. Right-click `CrosopideBlockerSetup.exe` and select **Run as administrator**.
3. The installer performs the following:
   - Installs application binaries to `C:\Program Files\Crosopide Blocker`.
   - Creates `%ProgramData%\CrosopideBlocker` with restricted NTFS permissions (standard users cannot modify `crosopide.db`).
   - Registers `CrosopideBlockerService` with **Automatic** startup, crash recovery, and a hardened service DACL so standard users cannot stop or delete the service.
   - Starts `CrosopideBlockerService` and registers the Start Menu shortcut and Add/Remove Programs uninstaller.

## 3. First-Time Login & Security
1. Open **Crosopide Blocker** from the Start Menu.
2. Enter the initial administrator password: `Admin*26`
3. Open **Settings** -> **Change Administrator Password** and set a strong personal administrator password immediately.

## 4. Activating Blocking
1. Open **Platform Management** and select the platforms, categories, or custom domains/executables to block.
2. On the **Dashboard**, choose **Option 1 – Block on This Device**, **Option 2 – Block on Network**, or both.
3. Click **Start Blocking & Auto-Lock**.
   - Restrictions are applied by the background service.
   - The GUI automatically locks back to the password screen.
   - Closing the GUI or restarting Windows keeps all restrictions active.

## 5. Authenticated Uninstallation
- Open **Installed Apps / Programs and Features** -> **Crosopide Blocker** -> **Uninstall** (or run `C:\Program Files\Crosopide Blocker\CrosopideBlockerUninstaller.exe` as Administrator).
- Enter the current administrator password when prompted.
- The uninstaller stops and removes the service, strips Crosopide Blocker hosts entries, deletes `CrosopideBlocker_*` firewall rules, removes browser DoH policies, and restores network adapter DNS settings cleanly.
