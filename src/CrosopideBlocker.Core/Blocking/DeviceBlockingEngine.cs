using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using CrosopideBlocker.Core.Data;
using CrosopideBlocker.Core.Models;
using CrosopideBlocker.Core.Security;
using Microsoft.Win32;

namespace CrosopideBlocker.Core.Blocking;

/// <summary>
/// Implements Option 1 (Block on This Device):
/// - Windows hosts-file domain blocking
/// - Windows Firewall outbound blocking for desktop apps, DoT (853), and public DoH endpoints
/// - Browser enterprise DoH policy enforcement (Chrome, Edge, Firefox)
/// - Local adapter DNS redirection to local DNS filtering sinkhole (127.0.0.1)
/// - Running process termination for blocked desktop applications
/// </summary>
public sealed class DeviceBlockingEngine
{
    private readonly ConfigurationManager _configManager;
    private static readonly string HostsFilePath =
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "drivers", "etc", "hosts");

    private static string DnsBackupPath =>
        Path.Combine(AppConstants.ProgramDataDirectory, "dns_backup.json");

    private static readonly string[] PublicDohIps =
    {
        "1.1.1.1", "1.0.0.1",           // Cloudflare DoH
        "8.8.8.8", "8.8.4.4",           // Google DoH
        "9.9.9.9", "149.112.112.112",   // Quad9 DoH
        "208.67.222.222", "208.67.220.220", // OpenDNS DoH
        "2606:4700:4700::1111", "2606:4700:4700::1001", // Cloudflare IPv6 DoH
        "2001:4860:4860::8888", "2001:4860:4860::8844", // Google IPv6 DoH
        "2620:fe::fe", "2620:fe::9"                     // Quad9 IPv6 DoH
    };

    public DeviceBlockingEngine(ConfigurationManager configManager)
    {
        _configManager = configManager;
    }

    public OperationResult ApplyDeviceBlocking(
        IReadOnlyList<string> blockedDomains,
        IReadOnlyList<string> blockedExecutables,
        BlockingConfig config,
        bool localDnsActive)
    {
        if (!PrivilegeHelper.IsElevated())
        {
            return OperationResult.Fail(
                "Administrator privileges are required to apply device-level hosts, firewall, and DNS restrictions. " +
                "Please install/run the Crosopide Blocker Windows Service or launch as Administrator.",
                requiresElevation: true);
        }

        int ruleCount = 0;

        // 1. Apply hosts file rules
        ruleCount += ApplyHostsRules(blockedDomains);

        // 2. Remove previous CrosopideBlocker firewall rules before applying fresh set
        RemoveAllFirewallRules();

        // 3. Apply executable firewall rules
        var resolvedPaths = ResolveExecutablePaths(blockedExecutables);
        int appRuleIdx = 0;
        foreach (string exePath in resolvedPaths)
        {
            appRuleIdx++;
            string ruleName = $"{AppConstants.FirewallRulePrefix}App_{appRuleIdx}";
            var (code, _, _) = PrivilegeHelper.RunProcess("netsh",
                $"advfirewall firewall add rule name=\"{ruleName}\" dir=out action=block program=\"{exePath}\" enable=yes profile=any");
            if (code == 0) ruleCount++;
        }

        // 4. Anti-bypass: DoT/DoH blocking + Browser DoH policies + Adapter DNS redirection
        if (config.BlockDoHAndEncryptedDns && localDnsActive)
        {
            var (dotCode, _, _) = PrivilegeHelper.RunProcess("netsh",
                $"advfirewall firewall add rule name=\"{AppConstants.FirewallRulePrefix}Block_DoT_853\" dir=out action=block protocol=TCP remoteport=853 enable=yes profile=any");
            if (dotCode == 0) ruleCount++;

            string dohIps = string.Join(",", PublicDohIps);
            var (dohCode, _, _) = PrivilegeHelper.RunProcess("netsh",
                $"advfirewall firewall add rule name=\"{AppConstants.FirewallRulePrefix}Block_DoH_443\" dir=out action=block protocol=TCP remoteport=443 remoteip={dohIps} enable=yes profile=any");
            if (dohCode == 0) ruleCount++;

            // Block QUIC (UDP 443) so browsers fall back to TCP HTTPS and cannot bypass DNS/hosts over cached QUIC streams
            var (quicCode, _, _) = PrivilegeHelper.RunProcess("netsh",
                $"advfirewall firewall add rule name=\"{AppConstants.FirewallRulePrefix}Block_QUIC_443\" dir=out action=block protocol=UDP remoteport=443 enable=yes profile=any");
            if (quicCode == 0) ruleCount++;

            SetBrowserDohPolicies(disableDoh: true);
            ruleCount += 3;
        }
        else
        {
            SetBrowserDohPolicies(disableDoh: false);
        }

        if (localDnsActive)
        {
            RedirectAdaptersToLocalhostDns();
            ruleCount++;
        }
        else
        {
            EnsureAdaptersNotStuckOnLoopbackDns();
        }

        // 5. Terminate currently running blocked apps
        EnforceBlockedProcesses(blockedExecutables);

        // 6. Flush DNS cache
        PrivilegeHelper.RunProcess("ipconfig", "/flushdns");

        return OperationResult.Ok($"Device blocking applied ({ruleCount} active rules).", ruleCount);
    }

    public OperationResult RemoveDeviceBlocking()
    {
        if (!PrivilegeHelper.IsElevated())
        {
            return OperationResult.Fail(
                "Administrator privileges are required to remove device-level restrictions.",
                requiresElevation: true);
        }

        RemoveHostsRules();
        RemoveAllFirewallRules();
        SetBrowserDohPolicies(disableDoh: false);
        RestoreAdapterDnsSettings();
        PrivilegeHelper.RunProcess("ipconfig", "/flushdns");

        return OperationResult.Ok("All device-level restrictions removed cleanly.");
    }

    public int ApplyHostsRules(IReadOnlyList<string> blockedDomains)
    {
        var existingLines = File.Exists(HostsFilePath)
            ? File.ReadAllLines(HostsFilePath).ToList()
            : new List<string>();

        var cleaned = StripCrosopideSection(existingLines);
        var entries = new List<string>();

        if (blockedDomains.Count > 0)
        {
            cleaned.Add(string.Empty);
            cleaned.Add(AppConstants.HostsStartMarker);
            foreach (string domain in blockedDomains.Distinct(StringComparer.OrdinalIgnoreCase))
            {
                string d = ConfigurationManager.NormalizeDomain(domain);
                if (string.IsNullOrEmpty(d)) continue;
                entries.Add($"0.0.0.0 {d}");
                entries.Add($"::1 {d}");
                if (!d.StartsWith("www.", StringComparison.OrdinalIgnoreCase))
                {
                    entries.Add($"0.0.0.0 www.{d}");
                    entries.Add($"::1 www.{d}");
                }
            }
            cleaned.AddRange(entries);
            cleaned.Add(AppConstants.HostsEndMarker);
        }

        File.WriteAllLines(HostsFilePath, cleaned, Encoding.UTF8);
        return entries.Count;
    }

    public void RemoveHostsRules()
    {
        if (!File.Exists(HostsFilePath)) return;
        var existingLines = File.ReadAllLines(HostsFilePath).ToList();
        var cleaned = StripCrosopideSection(existingLines);
        File.WriteAllLines(HostsFilePath, cleaned, Encoding.UTF8);
    }

    public bool VerifyHostsIntegrity(IReadOnlyList<string> blockedDomains)
    {
        if (blockedDomains.Count == 0 || !File.Exists(HostsFilePath)) return true;
        string content = File.ReadAllText(HostsFilePath);
        if (!content.Contains(AppConstants.HostsStartMarker, StringComparison.Ordinal) ||
            !content.Contains(AppConstants.HostsEndMarker, StringComparison.Ordinal))
        {
            ApplyHostsRules(blockedDomains);
            PrivilegeHelper.RunProcess("ipconfig", "/flushdns");
            return false;
        }
        return true;
    }

    private static List<string> StripCrosopideSection(List<string> lines)
    {
        var result = new List<string>(lines.Count);
        bool inside = false;
        foreach (string line in lines)
        {
            if (line.Trim() == AppConstants.HostsStartMarker)
            {
                inside = true;
                continue;
            }
            if (line.Trim() == AppConstants.HostsEndMarker)
            {
                inside = false;
                continue;
            }
            if (!inside)
                result.Add(line);
        }

        while (result.Count > 0 && string.IsNullOrWhiteSpace(result[^1]))
            result.RemoveAt(result.Count - 1);

        return result;
    }

    public static void RemoveAllFirewallRules()
    {
        // Query all rules and delete any prefixed with CrosopideBlocker_
        var (code, stdout, _) = PrivilegeHelper.RunProcess("netsh", "advfirewall firewall show rule name=all");
        if (code == 0 && !string.IsNullOrEmpty(stdout))
        {
            var ruleNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (string line in stdout.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
            {
                if (line.StartsWith("Rule Name:", StringComparison.OrdinalIgnoreCase))
                {
                    string name = line["Rule Name:".Length..].Trim();
                    if (name.StartsWith(AppConstants.FirewallRulePrefix, StringComparison.OrdinalIgnoreCase))
                        ruleNames.Add(name);
                }
            }

            foreach (string rule in ruleNames)
            {
                PrivilegeHelper.RunProcess("netsh", $"advfirewall firewall delete rule name=\"{rule}\"");
            }
        }
    }

    public static int CountActiveFirewallRules()
    {
        var (code, stdout, _) = PrivilegeHelper.RunProcess("netsh", "advfirewall firewall show rule name=all");
        if (code != 0 || string.IsNullOrEmpty(stdout)) return 0;

        int count = 0;
        foreach (string line in stdout.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
        {
            if (line.StartsWith("Rule Name:", StringComparison.OrdinalIgnoreCase))
            {
                string name = line["Rule Name:".Length..].Trim();
                if (name.StartsWith(AppConstants.FirewallRulePrefix, StringComparison.OrdinalIgnoreCase))
                    count++;
            }
        }
        return count;
    }

    public int EnforceBlockedProcesses(IReadOnlyList<string> blockedExecutables)
    {
        if (blockedExecutables.Count == 0) return 0;

        var targetNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (string exe in blockedExecutables)
        {
            string name = Path.GetFileNameWithoutExtension(exe);
            if (!string.IsNullOrWhiteSpace(name))
                targetNames.Add(name);
        }

        int killed = 0;
        foreach (var proc in Process.GetProcesses())
        {
            try
            {
                if (targetNames.Contains(proc.ProcessName))
                {
                    string procName = proc.ProcessName;
                    proc.Kill(entireProcessTree: true);
                    killed++;
                    _configManager.LogEvent("APP_TERMINATED", "Info", $"Terminated blocked desktop application '{procName}'.", "ProtectionService");
                }
            }
            catch
            {
                // Process may have exited or require higher privilege
            }
            finally
            {
                proc.Dispose();
            }
        }
        return killed;
    }

    private static List<string> ResolveExecutablePaths(IReadOnlyList<string> executables)
    {
        var found = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var searchRoots = new List<string>
        {
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData)
        }.Where(p => !string.IsNullOrWhiteSpace(p) && Directory.Exists(p)).Distinct().ToList();

        // Also check user profile directories when running as SYSTEM
        string usersRoot = Path.Combine(Path.GetPathRoot(Environment.SystemDirectory) ?? "C:\\", "Users");
        if (Directory.Exists(usersRoot))
        {
            foreach (string userDir in Directory.GetDirectories(usersRoot))
            {
                string localApp = Path.Combine(userDir, "AppData", "Local");
                string roamingApp = Path.Combine(userDir, "AppData", "Roaming");
                if (Directory.Exists(localApp)) searchRoots.Add(localApp);
                if (Directory.Exists(roamingApp)) searchRoots.Add(roamingApp);
            }
        }

        foreach (string item in executables)
        {
            if (Path.IsPathRooted(item) && File.Exists(item))
            {
                found.Add(item);
                continue;
            }

            string exeName = Path.GetFileName(item);
            foreach (string root in searchRoots.Distinct(StringComparer.OrdinalIgnoreCase))
            {
                try
                {
                    foreach (string match in SafeFindExe(root, exeName, maxDepth: 3))
                    {
                        found.Add(match);
                    }
                }
                catch { }
            }
        }

        return found.ToList();
    }

    private static IEnumerable<string> SafeFindExe(string dir, string exeName, int maxDepth)
    {
        if (maxDepth < 0) yield break;

        string direct = Path.Combine(dir, exeName);
        if (File.Exists(direct))
            yield return direct;

        if (maxDepth == 0) yield break;

        string[] subDirs;
        try { subDirs = Directory.GetDirectories(dir); }
        catch { yield break; }

        foreach (string sub in subDirs)
        {
            string folder = Path.GetFileName(sub);
            if (folder.Equals("Windows", StringComparison.OrdinalIgnoreCase) ||
                folder.Equals("Temp", StringComparison.OrdinalIgnoreCase) ||
                folder.Equals("Cache", StringComparison.OrdinalIgnoreCase))
                continue;

            foreach (string match in SafeFindExe(sub, exeName, maxDepth - 1))
                yield return match;
        }
    }

    private static void SetBrowserDohPolicies(bool disableDoh)
    {
        try
        {
            if (disableDoh)
            {
                using var chrome = Registry.LocalMachine.CreateSubKey(@"SOFTWARE\Policies\Google\Chrome");
                chrome?.SetValue("DnsOverHttpsMode", "off", RegistryValueKind.String);

                using var edge = Registry.LocalMachine.CreateSubKey(@"SOFTWARE\Policies\Microsoft\Edge");
                edge?.SetValue("DnsOverHttpsMode", "off", RegistryValueKind.String);

                using var firefox = Registry.LocalMachine.CreateSubKey(@"SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS");
                firefox?.SetValue("Enabled", 0, RegistryValueKind.DWord);
                firefox?.SetValue("Locked", 1, RegistryValueKind.DWord);
            }
            else
            {
                using var chrome = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Policies\Google\Chrome", writable: true);
                chrome?.DeleteValue("DnsOverHttpsMode", throwOnMissingValue: false);

                using var edge = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Policies\Microsoft\Edge", writable: true);
                edge?.DeleteValue("DnsOverHttpsMode", throwOnMissingValue: false);

                Registry.LocalMachine.DeleteSubKeyTree(@"SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS", throwOnMissingSubKey: false);
            }
        }
        catch { }
    }

    private static void RedirectAdaptersToLocalhostDns()
    {
        var activeAdapters = NetworkInterface.GetAllNetworkInterfaces()
            .Where(n => n.OperationalStatus == OperationalStatus.Up &&
                        n.NetworkInterfaceType != NetworkInterfaceType.Loopback &&
                        n.NetworkInterfaceType != NetworkInterfaceType.Tunnel)
            .ToList();

        var backup = LoadDnsBackup();
        foreach (var nic in activeAdapters)
        {
            if (!backup.ContainsKey(nic.Name))
            {
                var props = nic.GetIPProperties();
                var ipv4Dns = props.DnsAddresses
                    .Where(a => a.AddressFamily == AddressFamily.InterNetwork && !a.ToString().Equals("127.0.0.1"))
                    .Select(a => a.ToString())
                    .ToList();
                backup[nic.Name] = ipv4Dns;
            }

            PrivilegeHelper.RunProcess("netsh", $"interface ip set dns name=\"{nic.Name}\" static 127.0.0.1");
            PrivilegeHelper.RunProcess("netsh", $"interface ipv6 set dns name=\"{nic.Name}\" static ::1");
        }

        SaveDnsBackup(backup);
    }

    public static void EnsureAdaptersNotStuckOnLoopbackDns()
    {
        if (!PrivilegeHelper.IsElevated()) return;
        try
        {
            var adapters = NetworkInterface.GetAllNetworkInterfaces()
                .Where(n => n.NetworkInterfaceType != NetworkInterfaceType.Loopback &&
                            n.NetworkInterfaceType != NetworkInterfaceType.Tunnel);

            foreach (var nic in adapters)
            {
                var dnsList = nic.GetIPProperties().DnsAddresses.Select(a => a.ToString()).ToList();
                if (dnsList.Contains("127.0.0.1"))
                    PrivilegeHelper.RunProcess("netsh", $"interface ip set dns name=\"{nic.Name}\" source=dhcp");
                if (dnsList.Contains("::1"))
                    PrivilegeHelper.RunProcess("netsh", $"interface ipv6 set dns name=\"{nic.Name}\" source=dhcp");
            }
        }
        catch { }
    }

    private static void RestoreAdapterDnsSettings()
    {
        var backup = LoadDnsBackup();
        foreach (var kvp in backup)
        {
            string adapter = kvp.Key;
            var servers = kvp.Value;
            // Restore IPv4 & IPv6 DNS cleanly
            PrivilegeHelper.RunProcess("netsh", $"interface ipv6 set dns name=\"{adapter}\" source=dhcp");
            if (servers == null || servers.Count == 0)
            {
                PrivilegeHelper.RunProcess("netsh", $"interface ip set dns name=\"{adapter}\" source=dhcp");
            }
            else
            {
                PrivilegeHelper.RunProcess("netsh", $"interface ip set dns name=\"{adapter}\" static {servers[0]}");
                for (int i = 1; i < servers.Count; i++)
                {
                    PrivilegeHelper.RunProcess("netsh", $"interface ip add dns name=\"{adapter}\" {servers[i]} index={i + 1}");
                }
            }
        }

        try { File.Delete(DnsBackupPath); } catch { }
        // Safety net: ensure no adapter remains pointed to 127.0.0.1 / ::1 even if backup was missing
        EnsureAdaptersNotStuckOnLoopbackDns();
    }

    private static Dictionary<string, List<string>> LoadDnsBackup()
    {
        try
        {
            if (File.Exists(DnsBackupPath))
            {
                string json = File.ReadAllText(DnsBackupPath);
                return JsonSerializer.Deserialize<Dictionary<string, List<string>>>(json) ?? new();
            }
        }
        catch { }
        return new();
    }

    private static void SaveDnsBackup(Dictionary<string, List<string>> backup)
    {
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(DnsBackupPath)!);
            File.WriteAllText(DnsBackupPath, JsonSerializer.Serialize(backup));
        }
        catch { }
    }
}
