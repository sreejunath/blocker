# Crosopide Blocker — Troubleshooting Guide

**Developed by Sreejunath**

## 1. "Cannot reach Crosopide Blocker Background Service"
- **Cause:** The Windows service (`CrosopideBlockerService`) is not installed or is stopped.
- **Fix:** Run `CrosopideBlockerSetup.exe` as **Administrator**, or open an elevated PowerShell/CMD and run:
  `sc.exe start CrosopideBlockerService`

## 2. "Failed to bind local DNS Filtering Server on port 53"
- **Cause:** Another process is already listening on UDP/TCP port 53 (such as Windows Internet Connection Sharing `SharedAccess`, Hyper-V DNS, or another local DNS server like AdGuard/Pi-hole).
- **Fix:** Identify the process using port 53 with `netstat -ano | findstr :53` in an elevated terminal, disable conflicting local DNS services, or use **Compatible Router / Gateway API Integration** mode.

## 3. Websites Still Open in Browser After Activating Blocking
- **Browser DNS Cache / DoH:** Restart the browser or clear `chrome://net-internals/#dns` / `edge://net-internals/#dns`. Ensure **Block DNS-over-HTTPS (DoH)** is enabled in **Settings**.
- **IPv6 / VPN:** If a third-party VPN is active on the device, traffic bypasses local hosts/DNS rules. Disable the VPN.

## 4. Administrator Privileges Required Error
- **Cause:** Modifying `hosts`, Windows Firewall, adapter DNS, and Windows Services requires elevation.
- **Fix:** Install via `CrosopideBlockerSetup.exe` as Administrator so the background service runs as `LocalSystem` and handles all privileged operations automatically even when the GUI is launched by a standard user.

## 5. Restoring Network Settings Manually (Emergency)
If the system was shut down abnormally while blocking was active, running the authenticated uninstaller (`CrosopideBlockerUninstaller.exe`) cleanly removes all rules. You can also reset adapter DNS to automatic via Windows Settings -> Network & Internet -> DNS server assignment -> Automatic (DHCP).
