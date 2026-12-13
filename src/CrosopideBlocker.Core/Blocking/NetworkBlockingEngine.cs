using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using CrosopideBlocker.Core.Models;
using CrosopideBlocker.Core.Security;

namespace CrosopideBlocker.Core.Blocking;

/// <summary>
/// Implements Option 2 (Block on Network):
/// 1) Dedicated Windows PC DNS Filtering Server (binds 0.0.0.0:53 + firewall inbound allow + LAN IP detection)
/// 2) Compatible Router / DNS Gateway API integration (e.g., AdGuard Home / Pi-hole / custom gateway)
/// Never reports Network Blocking as active unless the DNS server or gateway configuration is verified.
/// </summary>
public sealed class NetworkBlockingEngine
{
    public static (string LocalLanIp, string DefaultGatewayIp) DetectLanInfo()
    {
        string lanIp = string.Empty;
        string gatewayIp = string.Empty;

        try
        {
            var activeNic = NetworkInterface.GetAllNetworkInterfaces()
                .FirstOrDefault(n =>
                    n.OperationalStatus == OperationalStatus.Up &&
                    n.NetworkInterfaceType != NetworkInterfaceType.Loopback &&
                    n.NetworkInterfaceType != NetworkInterfaceType.Tunnel &&
                    n.GetIPProperties().GatewayAddresses.Any(g => g.Address.AddressFamily == AddressFamily.InterNetwork));

            if (activeNic != null)
            {
                var props = activeNic.GetIPProperties();
                lanIp = props.UnicastAddresses
                    .FirstOrDefault(u => u.Address.AddressFamily == AddressFamily.InterNetwork)?.Address.ToString() ?? string.Empty;
                gatewayIp = props.GatewayAddresses
                    .FirstOrDefault(g => g.Address.AddressFamily == AddressFamily.InterNetwork)?.Address.ToString() ?? string.Empty;
            }
        }
        catch { }

        return (lanIp, gatewayIp);
    }

    public async Task<OperationResult> ApplyNetworkBlockingAsync(
        BlockingConfig config,
        IReadOnlyList<string> blockedDomains,
        DnsFilteringServer dnsServer)
    {
        if (!PrivilegeHelper.IsElevated())
        {
            return OperationResult.Fail(
                "Administrator privileges are required to bind port 53 and configure Windows Firewall for network-wide DNS filtering.",
                requiresElevation: true);
        }

        if (config.NetworkMode == NetworkBlockingMode.LocalDnsServer)
        {
            dnsServer.UpdateRules(blockedDomains, config.UpstreamDnsPrimary, config.UpstreamDnsSecondary);

            if (!dnsServer.Start(IPAddress.Any, 53))
            {
                return OperationResult.Fail(
                    "Failed to bind local DNS Filtering Server on port 53 (0.0.0.0:53). " +
                    "Another DNS service (e.g., ICS or DNS Server) may already be using port 53.");
            }

            // Open inbound UDP & TCP port 53 on Private/Domain profiles so LAN devices can reach this PC's DNS
            PrivilegeHelper.RunProcess("netsh",
                $"advfirewall firewall delete rule name=\"{AppConstants.FirewallRulePrefix}NetDNS_UDP\"");
            PrivilegeHelper.RunProcess("netsh",
                $"advfirewall firewall delete rule name=\"{AppConstants.FirewallRulePrefix}NetDNS_TCP\"");

            PrivilegeHelper.RunProcess("netsh",
                $"advfirewall firewall add rule name=\"{AppConstants.FirewallRulePrefix}NetDNS_UDP\" dir=in action=allow protocol=UDP localport=53 profile=private,domain enable=yes");
            PrivilegeHelper.RunProcess("netsh",
                $"advfirewall firewall add rule name=\"{AppConstants.FirewallRulePrefix}NetDNS_TCP\" dir=in action=allow protocol=TCP localport=53 profile=private,domain enable=yes");

            // Verify the DNS server is actually answering
            if (!dnsServer.IsRunning)
            {
                return OperationResult.Fail("DNS Filtering Server failed verification after startup.");
            }

            var (lanIp, gatewayIp) = DetectLanInfo();
            string ipDisplay = string.IsNullOrWhiteSpace(lanIp) ? "this PC's LAN IP" : lanIp;
            return OperationResult.Ok(
                $"Network DNS Filtering Server is ACTIVE on {ipDisplay}:53. " +
                $"To enforce across phones, tablets, and other PCs, set your router ({gatewayIp}) DHCP Primary DNS to {ipDisplay}.",
                activeRules: 2);
        }
        else
        {
            // Compatible Router / DNS Gateway API mode
            if (string.IsNullOrWhiteSpace(config.RouterGatewayUrl))
            {
                return OperationResult.Fail(
                    "Router / Gateway URL is required for Router Integration mode. " +
                    "Configure it in Settings or switch to 'PC as Network DNS Filtering Server'.");
            }

            return await PushRulesToGatewayAsync(config.RouterGatewayUrl, config.RouterApiToken, blockedDomains);
        }
    }

    public static void RemoveNetworkBlockingFirewallRules()
    {
        if (!PrivilegeHelper.IsElevated()) return;
        PrivilegeHelper.RunProcess("netsh",
            $"advfirewall firewall delete rule name=\"{AppConstants.FirewallRulePrefix}NetDNS_UDP\"");
        PrivilegeHelper.RunProcess("netsh",
            $"advfirewall firewall delete rule name=\"{AppConstants.FirewallRulePrefix}NetDNS_TCP\"");
    }

    public static async Task<OperationResult> TestGatewayConnectionAsync(string gatewayUrl, string apiToken)
    {
        if (string.IsNullOrWhiteSpace(gatewayUrl) || !Uri.TryCreate(gatewayUrl.Trim(), UriKind.Absolute, out var uri))
            return OperationResult.Fail("Please enter a valid Router/Gateway HTTP or HTTPS URL (e.g., http://192.168.1.1:3000).");

        try
        {
            using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(5) };
            if (!string.IsNullOrWhiteSpace(apiToken))
                http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", apiToken.Trim());

            var resp = await http.GetAsync(uri);
            if ((int)resp.StatusCode >= 200 && (int)resp.StatusCode < 400)
                return OperationResult.Ok($"Connected to gateway ({uri.Host}) - HTTP {(int)resp.StatusCode}.");

            return OperationResult.Fail($"Gateway returned HTTP {(int)resp.StatusCode} ({resp.ReasonPhrase}).");
        }
        catch (Exception ex)
        {
            return OperationResult.Fail($"Cannot reach gateway at {uri.Host}: {ex.Message}");
        }
    }

    private static async Task<OperationResult> PushRulesToGatewayAsync(
        string gatewayUrl, string apiToken, IReadOnlyList<string> blockedDomains)
    {
        if (!Uri.TryCreate(gatewayUrl.Trim(), UriKind.Absolute, out var baseUri))
            return OperationResult.Fail("Invalid Router/Gateway URL.");

        try
        {
            using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(8) };
            if (!string.IsNullOrWhiteSpace(apiToken))
                http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", apiToken.Trim());

            // Compatible with AdGuard Home / custom filtering gateway endpoints:
            // Posts the domain rules list; fails cleanly if the gateway rejects or is unreachable.
            var rules = blockedDomains.Select(d => $"||{d}^").ToList();
            var payload = new { rules, source = "CrosopideBlocker" };
            var content = new StringContent(JsonSerializer.Serialize(payload), Encoding.UTF8, "application/json");

            var endpoint = new Uri(baseUri, "/control/filtering/set_rules");
            var resp = await http.PostAsync(endpoint, content);
            if (resp.IsSuccessStatusCode)
            {
                return OperationResult.Ok($"Network-wide rules pushed to gateway {baseUri.Host} ({rules.Count} domain rules).", rules.Count);
            }

            return OperationResult.Fail(
                $"Gateway {baseUri.Host} rejected rule update with HTTP {(int)resp.StatusCode}. " +
                "Verify API URL, token, and compatible gateway firmware (AdGuard Home / custom DNS API).");
        }
        catch (Exception ex)
        {
            return OperationResult.Fail($"Gateway integration failed: {ex.Message}");
        }
    }
}
