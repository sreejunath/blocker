using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.IO.Pipes;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using CrosopideBlocker.Core.Blocking;
using CrosopideBlocker.Core.Data;
using CrosopideBlocker.Core.Ipc;
using CrosopideBlocker.Core.Models;
using CrosopideBlocker.Core.Security;
using Microsoft.Extensions.Hosting;
using AuthenticationManager = CrosopideBlocker.Core.Security.AuthenticationManager;
using ConfigurationManager = CrosopideBlocker.Core.Data.ConfigurationManager;

namespace CrosopideBlocker.Service;

/// <summary>
/// Windows Background Protection Service that persists blocking across GUI closure and Windows restarts,
/// enforces process/hosts integrity, runs the DNS filtering server, and hosts authenticated Named Pipe IPC.
/// </summary>
public sealed class ProtectionWorker : BackgroundService
{
    private readonly ConfigurationManager _configManager;
    private readonly DeviceBlockingEngine _deviceEngine;
    private readonly NetworkBlockingEngine _networkEngine;
    private readonly DnsFilteringServer _dnsServer;
    private readonly ConcurrentDictionary<string, DateTime> _validTokens = new();
    private readonly SemaphoreSlim _applyLock = new(1, 1);

    private bool _deviceBlockingActive;
    private bool _networkBlockingActive;
    private string _networkStatusDetail = "Inactive";
    private int _activeRuleCount;

    public ProtectionWorker()
    {
        _configManager = new ConfigurationManager();
        _deviceEngine = new DeviceBlockingEngine(_configManager);
        _networkEngine = new NetworkBlockingEngine();
        _dnsServer = new DnsFilteringServer();
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        _configManager.LogEvent("SERVICE_STARTED", "Info", "Crosopide Blocker Protection Service started.", "ProtectionService");

        try
        {
            if (PrivilegeHelper.IsElevated())
            {
                ConfigurationManager.ApplyProtectedDirectoryPermissions();
            }
        }
        catch { }

        // Restore persisted blocking state on Windows boot / service restart
        var cfg = _configManager.GetConfig();
        if (cfg.IsBlockingActive)
        {
            _configManager.LogEvent("SERVICE_RESTORE_STATE", "Info", "Restoring persisted blocking state after service startup.", "ProtectionService");

            // Start DNS filtering immediately on loopback/any so 127.0.0.1:53 is never dead during boot
            var bootDomains = _configManager.GetEffectiveBlockedDomains();
            _dnsServer.UpdateRules(bootDomains, cfg.UpstreamDnsPrimary, cfg.UpstreamDnsSecondary);
            var bindAddr = (cfg.NetworkBlockingEnabled && cfg.NetworkMode == NetworkBlockingMode.LocalDnsServer)
                ? IPAddress.Any
                : IPAddress.Loopback;
            _dnsServer.Start(bindAddr, 53);

            // Wait up to 15s for at least one network interface to come Up before re-applying adapter/firewall rules
            for (int i = 0; i < 15; i++)
            {
                if (NetworkInterface.GetAllNetworkInterfaces().Any(n =>
                    n.OperationalStatus == OperationalStatus.Up &&
                    n.NetworkInterfaceType != NetworkInterfaceType.Loopback &&
                    n.NetworkInterfaceType != NetworkInterfaceType.Tunnel))
                    break;
                await Task.Delay(1000, stoppingToken);
            }
            await ApplyConfiguredBlockingAsync(cfg);
        }
        else
        {
            // Self-heal: if blocking is inactive, ensure no adapter is left stuck on 127.0.0.1 / ::1
            DeviceBlockingEngine.EnsureAdaptersNotStuckOnLoopbackDns();
        }

        // Re-apply DNS & blocking state if network adapter reconnects or Windows wakes from sleep
        NetworkChange.NetworkAddressChanged += async (_, _) =>
        {
            try
            {
                var current = _configManager.GetConfig();
                if (current.IsBlockingActive)
                {
                    await Task.Delay(1500, stoppingToken);
                    await ApplyConfiguredBlockingAsync(current);
                }
            }
            catch { }
        };

        // Start Named Pipe IPC Server loop
        _ = Task.Run(() => RunIpcServerAsync(stoppingToken), stoppingToken);

        // Background enforcement loop (process watcher & hosts integrity)
        int tick = 0;
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                var currentCfg = _configManager.GetConfig();
                if (currentCfg.IsBlockingActive && currentCfg.DeviceBlockingEnabled && _deviceBlockingActive)
                {
                    var exes = _configManager.GetEffectiveBlockedExecutables();
                    _deviceEngine.EnforceBlockedProcesses(exes);

                    if (tick % 5 == 0 && currentCfg.EnforceHostsIntegrity)
                    {
                        var domains = _configManager.GetEffectiveBlockedDomains();
                        bool intact = _deviceEngine.VerifyHostsIntegrity(domains);
                        if (!intact)
                        {
                            _configManager.LogEvent("HOSTS_INTEGRITY_RESTORED", "Warning",
                                "Hosts file modification detected and restored by protection service.", "ProtectionService");
                        }
                    }
                }
            }
            catch { }

            tick++;
            await Task.Delay(4000, stoppingToken);
        }
    }

    public override Task StopAsync(CancellationToken cancellationToken)
    {
        _dnsServer.Stop();
        _configManager.LogEvent("SERVICE_STOPPED", "Info", "Crosopide Blocker Protection Service stopped.", "ProtectionService");
        return base.StopAsync(cancellationToken);
    }

    private async Task RunIpcServerAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                var pipeSecurity = CreatePipeSecurity();
                using var server = NamedPipeServerStreamAcl.Create(
                    AppConstants.PipeName,
                    PipeDirection.InOut,
                    NamedPipeServerStream.MaxAllowedServerInstances,
                    PipeTransmissionMode.Byte,
                    PipeOptions.Asynchronous,
                    4096,
                    4096,
                    pipeSecurity);

                await server.WaitForConnectionAsync(ct);

                using var reader = new StreamReader(server, Encoding.UTF8, leaveOpen: true);
                string? line = await reader.ReadLineAsync(ct);
                if (!string.IsNullOrWhiteSpace(line))
                {
                    var req = JsonSerializer.Deserialize<IpcRequest>(line);
                    var resp = req != null
                        ? await HandleRequestAsync(req)
                        : new IpcResponse { Success = false, Message = "Invalid IPC request." };

                    byte[] outBytes = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(resp) + "\n");
                    await server.WriteAsync(outBytes, ct);
                    await server.FlushAsync(ct);
                }
            }
            catch (OperationCanceledException) { break; }
            catch { await Task.Delay(200, ct); }
        }
    }

    private static PipeSecurity CreatePipeSecurity()
    {
        var ps = new PipeSecurity();
        ps.AddAccessRule(new PipeAccessRule(
            new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
            PipeAccessRights.FullControl, AccessControlType.Allow));
        ps.AddAccessRule(new PipeAccessRule(
            new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
            PipeAccessRights.FullControl, AccessControlType.Allow));
        // Authenticated local users can connect to the pipe to submit credentials,
        // while all state-changing commands enforce a valid admin session token.
        ps.AddAccessRule(new PipeAccessRule(
            new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null),
            PipeAccessRights.ReadWrite, AccessControlType.Allow));
        return ps;
    }

    private bool IsTokenValid(string token)
    {
        if (string.IsNullOrWhiteSpace(token)) return false;
        if (_validTokens.TryGetValue(token, out var expiry))
        {
            if (expiry > DateTime.UtcNow)
            {
                _validTokens[token] = DateTime.UtcNow.AddMinutes(30);
                return true;
            }
            _validTokens.TryRemove(token, out _);
        }
        return false;
    }

    private async Task<IpcResponse> HandleRequestAsync(IpcRequest req)
    {
        switch (req.Command)
        {
            case IpcCommand.Ping:
                return new IpcResponse { Success = true, Message = "Pong" };

            case IpcCommand.Authenticate:
                if (_configManager.VerifyAdminPassword(req.Password))
                {
                    string token = AuthenticationManager.GenerateSessionToken();
                    _validTokens[token] = DateTime.UtcNow.AddMinutes(30);
                    _configManager.LogEvent("AUTH_SUCCESS", "Info", "Administrator authenticated via IPC.", "Administrator");
                    return new IpcResponse
                    {
                        Success = true,
                        Message = "Authenticated.",
                        SessionToken = token,
                        Status = BuildStatus()
                    };
                }
                _configManager.LogEvent("AUTH_FAILED", "Warning", "Failed administrator authentication attempt.", "Unknown");
                return new IpcResponse { Success = false, Message = "Invalid administrator password." };

            case IpcCommand.GetStatus:
                if (!IsTokenValid(req.SessionToken))
                    return new IpcResponse { Success = false, Message = "Authentication required." };
                return new IpcResponse { Success = true, Status = BuildStatus() };

            case IpcCommand.StartBlocking:
                if (!IsTokenValid(req.SessionToken))
                    return new IpcResponse { Success = false, Message = "Authentication required." };
                return await HandleStartBlockingAsync(req);

            case IpcCommand.StopBlocking:
                if (!IsTokenValid(req.SessionToken))
                    return new IpcResponse { Success = false, Message = "Authentication required." };
                if (!_configManager.VerifyAdminPassword(req.Password))
                {
                    _configManager.LogEvent("STOP_BLOCKING_AUTH_FAILED", "Warning", "Failed password verification when attempting to stop blocking.", "Administrator");
                    return new IpcResponse { Success = false, Message = "Administrator password verification failed." };
                }
                return await HandleStopBlockingAsync();

            case IpcCommand.TestGateway:
                if (!IsTokenValid(req.SessionToken))
                    return new IpcResponse { Success = false, Message = "Authentication required." };
                var gwRes = await NetworkBlockingEngine.TestGatewayConnectionAsync(req.GatewayUrl, req.GatewayToken);
                return new IpcResponse { Success = gwRes.Success, Message = gwRes.Message };

            default:
                return new IpcResponse { Success = false, Message = "Unsupported command." };
        }
    }

    private async Task<IpcResponse> HandleStartBlockingAsync(IpcRequest req)
    {
        var cfg = _configManager.GetConfig();
        cfg.DeviceBlockingEnabled = req.DeviceBlockingEnabled;
        cfg.NetworkBlockingEnabled = req.NetworkBlockingEnabled;

        if (!cfg.DeviceBlockingEnabled && !cfg.NetworkBlockingEnabled)
            return new IpcResponse { Success = false, Message = "Select at least one blocking mode (Device Blocking or Network Blocking)." };

        var domains = _configManager.GetEffectiveBlockedDomains();
        var exes = _configManager.GetEffectiveBlockedExecutables();
        if (domains.Count == 0 && exes.Count == 0)
            return new IpcResponse { Success = false, Message = "Select at least one platform or custom rule to block." };

        cfg.IsBlockingActive = true;
        cfg.LastActivationUtc = DateTime.UtcNow;
        _configManager.SaveConfig(cfg);

        var applyRes = await ApplyConfiguredBlockingAsync(cfg);
        if (!applyRes.Success)
        {
            // Rollback active flag if both failed
            if (!_deviceBlockingActive && !_networkBlockingActive)
            {
                cfg.IsBlockingActive = false;
                _configManager.SaveConfig(cfg);
            }
            return new IpcResponse
            {
                Success = false,
                Message = applyRes.Message,
                RequiresElevation = applyRes.RequiresElevation,
                Status = BuildStatus()
            };
        }

        _configManager.LogEvent("BLOCKING_ACTIVATED", "Info",
            $"Protection activated. Device={_deviceBlockingActive}, Network={_networkBlockingActive}, Domains={domains.Count}, Apps={exes.Count}.",
            "Administrator");

        return new IpcResponse
        {
            Success = true,
            Message = applyRes.Message,
            Status = BuildStatus()
        };
    }

    private async Task<IpcResponse> HandleStopBlockingAsync()
    {
        await _applyLock.WaitAsync();
        try
        {
            _dnsServer.Stop();
            _deviceEngine.RemoveDeviceBlocking();
            NetworkBlockingEngine.RemoveNetworkBlockingFirewallRules();

            _deviceBlockingActive = false;
            _networkBlockingActive = false;
            _networkStatusDetail = "Inactive";
            _activeRuleCount = 0;

            var cfg = _configManager.GetConfig();
            cfg.IsBlockingActive = false;
            _configManager.SaveConfig(cfg);

            _configManager.LogEvent("BLOCKING_DEACTIVATED", "Info",
                "Protection deactivated by administrator. Platform selections preserved.", "Administrator");

            return new IpcResponse
            {
                Success = true,
                Message = "Blocking stopped and network/device rules restored cleanly.",
                Status = BuildStatus()
            };
        }
        finally
        {
            _applyLock.Release();
        }
    }

    private async Task<OperationResult> ApplyConfiguredBlockingAsync(BlockingConfig cfg)
    {
        await _applyLock.WaitAsync();
        try
        {
            var domains = _configManager.GetEffectiveBlockedDomains();
            var exes = _configManager.GetEffectiveBlockedExecutables();
            int totalRules = 0;
            var messages = new List<string>();

            _dnsServer.Stop();
            _deviceBlockingActive = false;
            _networkBlockingActive = false;
            _networkStatusDetail = "Inactive";

            // Start DNS server first if Network Blocking (LocalDnsServer) or Device Blocking needs it
            bool dnsStarted = false;
            if (cfg.NetworkBlockingEnabled && cfg.NetworkMode == NetworkBlockingMode.LocalDnsServer)
            {
                var netRes = await _networkEngine.ApplyNetworkBlockingAsync(cfg, domains, _dnsServer);
                if (!netRes.Success)
                {
                    _configManager.LogEvent("NETWORK_BLOCKING_FAILED", "Error", netRes.Message, "ProtectionService");
                    _networkStatusDetail = netRes.Message;
                    if (!cfg.DeviceBlockingEnabled)
                        return netRes;
                    messages.Add($"Network Blocking failed: {netRes.Message}");
                }
                else
                {
                    _networkBlockingActive = true;
                    _networkStatusDetail = netRes.Message;
                    dnsStarted = _dnsServer.IsRunning;
                    totalRules += netRes.ActiveRuleCount;
                    messages.Add(netRes.Message);
                }
            }
            else if (cfg.NetworkBlockingEnabled && cfg.NetworkMode == NetworkBlockingMode.CompatibleRouterApi)
            {
                var netRes = await _networkEngine.ApplyNetworkBlockingAsync(cfg, domains, _dnsServer);
                if (!netRes.Success)
                {
                    _configManager.LogEvent("NETWORK_BLOCKING_FAILED", "Error", netRes.Message, "ProtectionService");
                    _networkStatusDetail = netRes.Message;
                    if (!cfg.DeviceBlockingEnabled)
                        return netRes;
                    messages.Add($"Network Blocking failed: {netRes.Message}");
                }
                else
                {
                    _networkBlockingActive = true;
                    _networkStatusDetail = netRes.Message;
                    totalRules += netRes.ActiveRuleCount;
                    messages.Add(netRes.Message);
                }
            }

            if (cfg.DeviceBlockingEnabled)
            {
                if (!dnsStarted)
                {
                    _dnsServer.UpdateRules(domains, cfg.UpstreamDnsPrimary, cfg.UpstreamDnsSecondary);
                    dnsStarted = _dnsServer.Start(IPAddress.Loopback, 53);
                }

                var devRes = _deviceEngine.ApplyDeviceBlocking(domains, exes, cfg, dnsStarted);
                if (!devRes.Success)
                {
                    _configManager.LogEvent("DEVICE_BLOCKING_FAILED", "Error", devRes.Message, "ProtectionService");
                    return devRes;
                }

                _deviceBlockingActive = true;
                totalRules += devRes.ActiveRuleCount;
                messages.Add(devRes.Message);
            }

            _activeRuleCount = totalRules;
            return OperationResult.Ok(string.Join(" | ", messages), totalRules);
        }
        finally
        {
            _applyLock.Release();
        }
    }

    private SecurityStatus BuildStatus()
    {
        var cfg = _configManager.GetConfig();
        var platforms = _configManager.GetPlatforms();
        var (installed, running, startupAuto) = WindowsServiceHelper.GetServiceState();
        var (lanIp, gwIp) = NetworkBlockingEngine.DetectLanInfo();

        return new SecurityStatus
        {
            IsBlockingActive = cfg.IsBlockingActive && (_deviceBlockingActive || _networkBlockingActive),
            DeviceBlockingActive = _deviceBlockingActive,
            NetworkBlockingActive = _networkBlockingActive,
            ServiceInstalled = installed,
            ServiceRunning = running,
            StartupProtectionEnabled = startupAuto,
            DnsServerRunning = _dnsServer.IsRunning,
            NetworkGatewayConnected = _networkBlockingActive,
            NetworkStatusDetail = _networkStatusDetail,
            LocalLanIp = lanIp,
            DefaultGatewayIp = gwIp,
            SelectedPlatformCount = platforms.Count(p => p.IsSelected),
            ActiveRuleCount = _activeRuleCount,
            LanClientQueryCount = _dnsServer.LanClientQueryCount,
            DnsBlockedQueryCount = _dnsServer.BlockedQueryCount,
            LastActivationUtc = cfg.LastActivationUtc,
            LastConfigChangeUtc = cfg.LastConfigChangeUtc,
            IsProcessElevated = PrivilegeHelper.IsElevated()
        };
    }
}
