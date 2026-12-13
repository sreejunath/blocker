# Crosopide Blocker — Network Blocking Configuration Guide

**Developed by Sreejunath**

Option 2 (**Block on Network**) extends distraction control to phones, tablets, smart TVs, and other computers on your local network. Crosopide Blocker never claims network-wide blocking is active unless the DNS filtering server or gateway integration is verified.

---

## Mode A: Windows PC as Dedicated Network DNS Filtering Server (Recommended)

When selected in **Settings -> Network Blocking Mode**:
1. Crosopide Blocker binds its built-in RFC-1035 DNS Filtering Server on `0.0.0.0:53` (UDP & TCP).
2. It opens inbound Windows Firewall rules (`CrosopideBlocker_NetDNS_UDP` and `CrosopideBlocker_NetDNS_TCP`) on Private/Domain networks.
3. Check **Security Status** in the app to note your **Local LAN IP** (e.g., `192.168.1.50`).

### Router DHCP Configuration (Required for Other Devices)
To make phones, tablets, and other PCs use this Windows PC for DNS filtering:
1. Open your router admin panel (typically `http://192.168.1.1` or `http://192.168.0.1`).
2. Assign a **Static IP / DHCP Reservation** to this Windows PC so its LAN IP does not change.
3. Go to **LAN / DHCP Settings** and set **Primary DNS** to this Windows PC's LAN IP (e.g., `192.168.1.50`). Leave Secondary DNS blank (or point to a filtered DNS) so devices do not bypass filtering.
4. Save and reconnect client devices (or renew DHCP leases).

> **Important Note:** If this Windows PC is powered off or asleep while acting as the network DNS server, LAN devices configured to use it as their sole DNS will lose DNS resolution until it wakes or a compatible always-on router/gateway is used.

---

## Mode B: Compatible Router / DNS Gateway API Integration

If you run an always-on filtering gateway (such as AdGuard Home on a router or Raspberry Pi):
1. In **Settings**, choose **Compatible Router / DNS Gateway API Integration**.
2. Enter the **Router / Gateway API URL** (e.g., `http://192.168.1.1:3000`) and optional **API Token**.
3. Click **Test Gateway Connection** to verify reachability.
4. When you click **Start Blocking**, Crosopide Blocker pushes the active domain ruleset to the gateway and verifies HTTP 2xx success before reporting Network Blocking as **ACTIVE**.

---

## Technical Limitations (VPNs & Encrypted DNS)
- On devices outside your control (e.g., phones using mobile data or a third-party VPN/Private DNS), local network DNS rules cannot inspect or block encrypted tunnels.
- On the local Windows PC (Option 1), Crosopide Blocker mitigates encrypted DNS bypasses by disabling DoH in Chrome/Edge/Firefox via policy and blocking port 853 (DoT) and major public DoH IP endpoints.
