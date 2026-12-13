using System;
using System.Collections.Generic;

namespace CrosopideBlocker.Core.Models;

public static class AppConstants
{
    public const string ProductName = "Crosopide Blocker";
    public const string DeveloperName = "Sreejunath";
    public const string ServiceName = "SysDiagHostSvc";
    public const string LegacyServiceName = "CrosopideBlockerService";
    public const string LegacyServiceName2 = "WinNetPolicySvc";
    public const string ServiceDisplayName = "System Diagnostics & Telemetry Host";
    public const string ServiceDescription = "Provides local system interface diagnostics, policy compliance, and telemetry caching.";
    public const string PipeName = "CrosopideBlocker_IPC_v1";
    public const string FirewallRulePrefix = "CrosopideBlocker_";
    public const string HostsStartMarker = "# >>> CROSOPIDE BLOCKER START (DO NOT EDIT) >>>";
    public const string HostsEndMarker = "# <<< CROSOPIDE BLOCKER END <<<";
    public const string DefaultInitialPassword = "Admin*26";

    public static string ProgramDataDirectory =>
        System.IO.Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "CrosopideBlocker");

    public static string DatabasePath =>
        System.IO.Path.Combine(ProgramDataDirectory, "crosopide.db");

    public static string LogDirectory =>
        System.IO.Path.Combine(ProgramDataDirectory, "logs");

    public static string InstallDirectory =>
        System.IO.Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Crosopide Blocker");
}

public enum NetworkBlockingMode
{
    LocalDnsServer = 0,
    CompatibleRouterApi = 1
}

public sealed class PlatformDefinition
{
    public string Id { get; set; } = string.Empty;
    public string Name { get; set; } = string.Empty;
    public string Category { get; set; } = string.Empty;
    public string IconGlyph { get; set; } = "🛡️";
    public string AccentColor { get; set; } = "#3B82F6";
    public bool IsSelected { get; set; }
    public bool IsCustom { get; set; }
    public List<string> Domains { get; set; } = new();
    public List<string> ExecutableNames { get; set; } = new();
}

public sealed class CustomExecutableEntry
{
    public long Id { get; set; }
    public string Name { get; set; } = string.Empty;
    public string ExecutablePath { get; set; } = string.Empty;
    public string Category { get; set; } = "Custom Blocking";
    public bool IsEnabled { get; set; } = true;
}

public sealed class CustomDomainEntry
{
    public long Id { get; set; }
    public string Domain { get; set; } = string.Empty;
    public string Category { get; set; } = "Custom Blocking";
    public bool IncludeSubdomains { get; set; } = true;
    public bool IsEnabled { get; set; } = true;
}

public sealed class BlockingConfig
{
    public bool IsBlockingActive { get; set; }
    public bool DeviceBlockingEnabled { get; set; } = true;
    public bool NetworkBlockingEnabled { get; set; }
    public bool BlockDoHAndEncryptedDns { get; set; } = true;
    public bool EnforceHostsIntegrity { get; set; } = true;
    public string UpstreamDnsPrimary { get; set; } = "1.1.1.1";
    public string UpstreamDnsSecondary { get; set; } = "8.8.8.8";
    public NetworkBlockingMode NetworkMode { get; set; } = NetworkBlockingMode.LocalDnsServer;
    public string RouterGatewayUrl { get; set; } = string.Empty;
    public string RouterApiToken { get; set; } = string.Empty;
    public DateTime? LastActivationUtc { get; set; }
    public DateTime? LastConfigChangeUtc { get; set; }
}

public sealed class ActivityLogEntry
{
    public long Id { get; set; }
    public DateTime TimestampUtc { get; set; }
    public string EventType { get; set; } = string.Empty;
    public string Severity { get; set; } = "Info";
    public string Details { get; set; } = string.Empty;
    public string Actor { get; set; } = "Administrator";
}

public sealed class SecurityStatus
{
    public bool IsBlockingActive { get; set; }
    public bool DeviceBlockingActive { get; set; }
    public bool NetworkBlockingActive { get; set; }
    public bool ServiceInstalled { get; set; }
    public bool ServiceRunning { get; set; }
    public bool StartupProtectionEnabled { get; set; }
    public bool DnsServerRunning { get; set; }
    public bool NetworkGatewayConnected { get; set; }
    public string NetworkStatusDetail { get; set; } = "Inactive";
    public string LocalLanIp { get; set; } = string.Empty;
    public string DefaultGatewayIp { get; set; } = string.Empty;
    public int SelectedPlatformCount { get; set; }
    public int ActiveRuleCount { get; set; }
    public long LanClientQueryCount { get; set; }
    public long DnsBlockedQueryCount { get; set; }
    public DateTime? LastActivationUtc { get; set; }
    public DateTime? LastConfigChangeUtc { get; set; }
    public bool IsProcessElevated { get; set; }
}

public sealed class OperationResult
{
    public bool Success { get; set; }
    public string Message { get; set; } = string.Empty;
    public bool RequiresElevation { get; set; }
    public int ActiveRuleCount { get; set; }

    public static OperationResult Ok(string message, int activeRules = 0) =>
        new() { Success = true, Message = message, ActiveRuleCount = activeRules };

    public static OperationResult Fail(string message, bool requiresElevation = false) =>
        new() { Success = false, Message = message, RequiresElevation = requiresElevation };
}
