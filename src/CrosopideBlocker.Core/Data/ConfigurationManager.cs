using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json;
using CrosopideBlocker.Core.Logging;
using CrosopideBlocker.Core.Models;
using CrosopideBlocker.Core.Security;
using Microsoft.Data.Sqlite;

namespace CrosopideBlocker.Core.Data;

/// <summary>
/// Manages persistent SQLite configuration, platform selections, custom rules,
/// administrator credentials, and restriction-management activity logs.
/// </summary>
public sealed class ConfigurationManager
{
    private readonly string _databasePath;
    private readonly string _connectionString;
    private readonly ActivityLogger _fileLogger;

    public string DatabasePath => _databasePath;

    public ConfigurationManager(string? databasePath = null, string? logDirectory = null)
    {
        _databasePath = databasePath ?? AppConstants.DatabasePath;
        string? dir = Path.GetDirectoryName(_databasePath);
        if (!string.IsNullOrEmpty(dir))
        {
            Directory.CreateDirectory(dir);
        }

        _connectionString = new SqliteConnectionStringBuilder
        {
            DataSource = _databasePath,
            Mode = SqliteOpenMode.ReadWriteCreate,
            Cache = SqliteCacheMode.Shared
        }.ToString();

        _fileLogger = new ActivityLogger(logDirectory);
        Initialize();
    }

    private SqliteConnection OpenConnection()
    {
        var conn = new SqliteConnection(_connectionString);
        conn.Open();
        using var pragma = conn.CreateCommand();
        pragma.CommandText = "PRAGMA journal_mode=WAL; PRAGMA busy_timeout=5000;";
        pragma.ExecuteNonQuery();
        return conn;
    }

    private void Initialize()
    {
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = @"
CREATE TABLE IF NOT EXISTS AuthSettings (
    Id INTEGER PRIMARY KEY CHECK (Id = 1),
    PasswordHash TEXT NOT NULL,
    Salt TEXT NOT NULL,
    Iterations INTEGER NOT NULL,
    IsDefaultPassword INTEGER NOT NULL DEFAULT 1,
    UpdatedUtc TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS AppConfig (
    Id INTEGER PRIMARY KEY CHECK (Id = 1),
    IsBlockingActive INTEGER NOT NULL DEFAULT 0,
    DeviceBlockingEnabled INTEGER NOT NULL DEFAULT 1,
    NetworkBlockingEnabled INTEGER NOT NULL DEFAULT 0,
    BlockDoHAndEncryptedDns INTEGER NOT NULL DEFAULT 1,
    EnforceHostsIntegrity INTEGER NOT NULL DEFAULT 1,
    UpstreamDnsPrimary TEXT NOT NULL DEFAULT '1.1.1.1',
    UpstreamDnsSecondary TEXT NOT NULL DEFAULT '8.8.8.8',
    NetworkMode INTEGER NOT NULL DEFAULT 0,
    RouterGatewayUrl TEXT NOT NULL DEFAULT '',
    RouterApiToken TEXT NOT NULL DEFAULT '',
    LastActivationUtc TEXT NULL,
    LastConfigChangeUtc TEXT NULL
);

CREATE TABLE IF NOT EXISTS Platforms (
    Id TEXT PRIMARY KEY,
    Name TEXT NOT NULL,
    Category TEXT NOT NULL,
    IconGlyph TEXT NOT NULL,
    AccentColor TEXT NOT NULL,
    IsSelected INTEGER NOT NULL DEFAULT 0,
    IsCustom INTEGER NOT NULL DEFAULT 0,
    DomainsJson TEXT NOT NULL,
    ExecutablesJson TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS CustomDomains (
    Id INTEGER PRIMARY KEY AUTOINCREMENT,
    Domain TEXT NOT NULL UNIQUE,
    Category TEXT NOT NULL DEFAULT 'Custom Blocking',
    IncludeSubdomains INTEGER NOT NULL DEFAULT 1,
    IsEnabled INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS CustomExecutables (
    Id INTEGER PRIMARY KEY AUTOINCREMENT,
    Name TEXT NOT NULL,
    ExecutablePath TEXT NOT NULL UNIQUE,
    Category TEXT NOT NULL DEFAULT 'Custom Blocking',
    IsEnabled INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS ActivityLogs (
    Id INTEGER PRIMARY KEY AUTOINCREMENT,
    TimestampUtc TEXT NOT NULL,
    EventType TEXT NOT NULL,
    Severity TEXT NOT NULL,
    Details TEXT NOT NULL,
    Actor TEXT NOT NULL
);";
        cmd.ExecuteNonQuery();

        // Seed initial admin password hash (Admin*26) if not already initialized
        using var authCheck = conn.CreateCommand();
        authCheck.CommandText = "SELECT COUNT(*) FROM AuthSettings WHERE Id = 1;";
        long authCount = (long)(authCheck.ExecuteScalar() ?? 0L);
        if (authCount == 0)
        {
            var (hash, salt, iterations) = AuthenticationManager.HashPassword(AppConstants.DefaultInitialPassword);
            using var insertAuth = conn.CreateCommand();
            insertAuth.CommandText = @"
INSERT INTO AuthSettings (Id, PasswordHash, Salt, Iterations, IsDefaultPassword, UpdatedUtc)
VALUES (1, $hash, $salt, $iter, 1, $now);";
            insertAuth.Parameters.AddWithValue("$hash", hash);
            insertAuth.Parameters.AddWithValue("$salt", salt);
            insertAuth.Parameters.AddWithValue("$iter", iterations);
            insertAuth.Parameters.AddWithValue("$now", DateTime.UtcNow.ToString("O"));
            insertAuth.ExecuteNonQuery();
        }

        // Seed AppConfig
        using var cfgCheck = conn.CreateCommand();
        cfgCheck.CommandText = "SELECT COUNT(*) FROM AppConfig WHERE Id = 1;";
        if ((long)(cfgCheck.ExecuteScalar() ?? 0L) == 0)
        {
            using var insertCfg = conn.CreateCommand();
            insertCfg.CommandText = "INSERT INTO AppConfig (Id) VALUES (1);";
            insertCfg.ExecuteNonQuery();
        }

        // Seed default platforms (preserving existing selections) and sync category/domain updates
        foreach (var p in PlatformCatalog.GetDefaultPlatforms())
        {
            using var upsert = conn.CreateCommand();
            upsert.CommandText = @"
INSERT INTO Platforms (Id, Name, Category, IconGlyph, AccentColor, IsSelected, IsCustom, DomainsJson, ExecutablesJson)
VALUES ($id, $name, $cat, $glyph, $color, 0, 0, $domains, $exes)
ON CONFLICT(Id) DO UPDATE SET
    Name = excluded.Name,
    Category = excluded.Category,
    IconGlyph = excluded.IconGlyph,
    AccentColor = excluded.AccentColor,
    DomainsJson = excluded.DomainsJson,
    ExecutablesJson = excluded.ExecutablesJson;";
            upsert.Parameters.AddWithValue("$id", p.Id);
            upsert.Parameters.AddWithValue("$name", p.Name);
            upsert.Parameters.AddWithValue("$cat", p.Category);
            upsert.Parameters.AddWithValue("$glyph", p.IconGlyph);
            upsert.Parameters.AddWithValue("$color", p.AccentColor);
            upsert.Parameters.AddWithValue("$domains", JsonSerializer.Serialize(p.Domains));
            upsert.Parameters.AddWithValue("$exes", JsonSerializer.Serialize(p.ExecutableNames));
            upsert.ExecuteNonQuery();
        }
    }

    public static void ApplyProtectedDirectoryPermissions(string? directoryPath = null)
    {
        string targetDir = directoryPath ?? AppConstants.ProgramDataDirectory;
        if (!Directory.Exists(targetDir))
            Directory.CreateDirectory(targetDir);

        var dirInfo = new DirectoryInfo(targetDir);
        var security = dirInfo.GetAccessControl();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);

        var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        var adminsSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        var usersSid = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);

        security.ResetAccessRule(new FileSystemAccessRule(
            systemSid, FileSystemRights.FullControl,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
            PropagationFlags.None, AccessControlType.Allow));

        security.ResetAccessRule(new FileSystemAccessRule(
            adminsSid, FileSystemRights.FullControl,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
            PropagationFlags.None, AccessControlType.Allow));

        // Standard users can read only if needed, or no write/modify/delete at all.
        // We deny write/delete to standard Users so they cannot tamper with crosopide.db.
        security.ResetAccessRule(new FileSystemAccessRule(
            usersSid, FileSystemRights.ReadAndExecute,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
            PropagationFlags.None, AccessControlType.Allow));

        dirInfo.SetAccessControl(security);
    }

    public bool VerifyAdminPassword(string password)
    {
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT PasswordHash, Salt, Iterations FROM AuthSettings WHERE Id = 1;";
        using var reader = cmd.ExecuteReader();
        if (!reader.Read()) return false;

        string hash = reader.GetString(0);
        string salt = reader.GetString(1);
        int iterations = reader.GetInt32(2);
        return AuthenticationManager.VerifyPassword(password, hash, salt, iterations);
    }

    public bool IsUsingDefaultPassword()
    {
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT IsDefaultPassword FROM AuthSettings WHERE Id = 1;";
        var result = cmd.ExecuteScalar();
        return result != null && Convert.ToInt32(result) == 1;
    }

    public OperationResult ChangeAdminPassword(string currentPassword, string newPassword)
    {
        if (string.IsNullOrWhiteSpace(newPassword) || newPassword.Length < 6)
            return OperationResult.Fail("New password must be at least 6 characters long.");

        if (!VerifyAdminPassword(currentPassword))
        {
            LogEvent("AUTH_CHANGE_FAILED", "Warning", "Failed password change attempt: incorrect current password.", "Administrator");
            return OperationResult.Fail("Current administrator password is incorrect.");
        }

        var (hash, salt, iterations) = AuthenticationManager.HashPassword(newPassword);
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = @"
UPDATE AuthSettings
SET PasswordHash = $hash, Salt = $salt, Iterations = $iter, IsDefaultPassword = 0, UpdatedUtc = $now
WHERE Id = 1;";
        cmd.Parameters.AddWithValue("$hash", hash);
        cmd.Parameters.AddWithValue("$salt", salt);
        cmd.Parameters.AddWithValue("$iter", iterations);
        cmd.Parameters.AddWithValue("$now", DateTime.UtcNow.ToString("O"));
        cmd.ExecuteNonQuery();

        LogEvent("AUTH_PASSWORD_CHANGED", "Info", "Administrator password was updated.", "Administrator");
        return OperationResult.Ok("Administrator password updated successfully.");
    }

    public BlockingConfig GetConfig()
    {
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = @"
SELECT IsBlockingActive, DeviceBlockingEnabled, NetworkBlockingEnabled,
       BlockDoHAndEncryptedDns, EnforceHostsIntegrity,
       UpstreamDnsPrimary, UpstreamDnsSecondary,
       NetworkMode, RouterGatewayUrl, RouterApiToken,
       LastActivationUtc, LastConfigChangeUtc
FROM AppConfig WHERE Id = 1;";
        using var reader = cmd.ExecuteReader();
        if (!reader.Read()) return new BlockingConfig();

        return new BlockingConfig
        {
            IsBlockingActive = reader.GetInt32(0) == 1,
            DeviceBlockingEnabled = reader.GetInt32(1) == 1,
            NetworkBlockingEnabled = reader.GetInt32(2) == 1,
            BlockDoHAndEncryptedDns = reader.GetInt32(3) == 1,
            EnforceHostsIntegrity = reader.GetInt32(4) == 1,
            UpstreamDnsPrimary = reader.GetString(5),
            UpstreamDnsSecondary = reader.GetString(6),
            NetworkMode = (NetworkBlockingMode)reader.GetInt32(7),
            RouterGatewayUrl = reader.GetString(8),
            RouterApiToken = reader.GetString(9),
            LastActivationUtc = reader.IsDBNull(10) ? null : DateTime.Parse(reader.GetString(10)).ToUniversalTime(),
            LastConfigChangeUtc = reader.IsDBNull(11) ? null : DateTime.Parse(reader.GetString(11)).ToUniversalTime()
        };
    }

    public void SaveConfig(BlockingConfig config)
    {
        config.LastConfigChangeUtc = DateTime.UtcNow;
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = @"
UPDATE AppConfig SET
    IsBlockingActive = $active,
    DeviceBlockingEnabled = $dev,
    NetworkBlockingEnabled = $net,
    BlockDoHAndEncryptedDns = $doh,
    EnforceHostsIntegrity = $hosts,
    UpstreamDnsPrimary = $dns1,
    UpstreamDnsSecondary = $dns2,
    NetworkMode = $netMode,
    RouterGatewayUrl = $routerUrl,
    RouterApiToken = $routerToken,
    LastActivationUtc = $lastAct,
    LastConfigChangeUtc = $lastChg
WHERE Id = 1;";
        cmd.Parameters.AddWithValue("$active", config.IsBlockingActive ? 1 : 0);
        cmd.Parameters.AddWithValue("$dev", config.DeviceBlockingEnabled ? 1 : 0);
        cmd.Parameters.AddWithValue("$net", config.NetworkBlockingEnabled ? 1 : 0);
        cmd.Parameters.AddWithValue("$doh", config.BlockDoHAndEncryptedDns ? 1 : 0);
        cmd.Parameters.AddWithValue("$hosts", config.EnforceHostsIntegrity ? 1 : 0);
        cmd.Parameters.AddWithValue("$dns1", config.UpstreamDnsPrimary);
        cmd.Parameters.AddWithValue("$dns2", config.UpstreamDnsSecondary);
        cmd.Parameters.AddWithValue("$netMode", (int)config.NetworkMode);
        cmd.Parameters.AddWithValue("$routerUrl", config.RouterGatewayUrl ?? string.Empty);
        cmd.Parameters.AddWithValue("$routerToken", config.RouterApiToken ?? string.Empty);
        cmd.Parameters.AddWithValue("$lastAct", config.LastActivationUtc.HasValue ? config.LastActivationUtc.Value.ToString("O") : DBNull.Value);
        cmd.Parameters.AddWithValue("$lastChg", config.LastConfigChangeUtc.Value.ToString("O"));
        cmd.ExecuteNonQuery();
    }

    public List<PlatformDefinition> GetPlatforms()
    {
        var list = new List<PlatformDefinition>();
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = @"
SELECT Id, Name, Category, IconGlyph, AccentColor, IsSelected, IsCustom, DomainsJson, ExecutablesJson
FROM Platforms
ORDER BY CASE Category
    WHEN 'Priority Platforms' THEN 0
    WHEN 'Video & Entertainment' THEN 1
    WHEN 'Social Media' THEN 2
    WHEN 'Messaging & Communication' THEN 3
    WHEN 'Gaming & Entertainment' THEN 4
    ELSE 5 END, Name;";
        using var reader = cmd.ExecuteReader();
        while (reader.Read())
        {
            list.Add(new PlatformDefinition
            {
                Id = reader.GetString(0),
                Name = reader.GetString(1),
                Category = reader.GetString(2),
                IconGlyph = reader.GetString(3),
                AccentColor = reader.GetString(4),
                IsSelected = reader.GetInt32(5) == 1,
                IsCustom = reader.GetInt32(6) == 1,
                Domains = JsonSerializer.Deserialize<List<string>>(reader.GetString(7)) ?? new(),
                ExecutableNames = JsonSerializer.Deserialize<List<string>>(reader.GetString(8)) ?? new()
            });
        }
        return list;
    }

    public void SetPlatformSelection(string platformId, bool isSelected)
    {
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "UPDATE Platforms SET IsSelected = $sel WHERE Id = $id;";
        cmd.Parameters.AddWithValue("$sel", isSelected ? 1 : 0);
        cmd.Parameters.AddWithValue("$id", platformId);
        cmd.ExecuteNonQuery();
    }

    public void SetCategorySelection(string category, bool isSelected)
    {
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "UPDATE Platforms SET IsSelected = $sel WHERE Category = $cat;";
        cmd.Parameters.AddWithValue("$sel", isSelected ? 1 : 0);
        cmd.Parameters.AddWithValue("$cat", category);
        cmd.ExecuteNonQuery();
    }

    public void SetAllPlatformsSelection(bool isSelected)
    {
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "UPDATE Platforms SET IsSelected = $sel;";
        cmd.Parameters.AddWithValue("$sel", isSelected ? 1 : 0);
        cmd.ExecuteNonQuery();
    }

    public void AddCustomPlatform(string name, string category, List<string> domains, List<string> executables)
    {
        string id = "custom_" + Guid.NewGuid().ToString("N")[..10];
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = @"
INSERT INTO Platforms (Id, Name, Category, IconGlyph, AccentColor, IsSelected, IsCustom, DomainsJson, ExecutablesJson)
VALUES ($id, $name, $cat, 'CB', '#3B82F6', 1, 1, $domains, $exes);";
        cmd.Parameters.AddWithValue("$id", id);
        cmd.Parameters.AddWithValue("$name", name.Trim());
        cmd.Parameters.AddWithValue("$cat", string.IsNullOrWhiteSpace(category) ? PlatformCatalog.Categories.CustomBlocking : category.Trim());
        cmd.Parameters.AddWithValue("$domains", JsonSerializer.Serialize(domains.Select(NormalizeDomain).Where(d => !string.IsNullOrEmpty(d)).Distinct().ToList()));
        cmd.Parameters.AddWithValue("$exes", JsonSerializer.Serialize(executables.Where(e => !string.IsNullOrWhiteSpace(e)).Distinct().ToList()));
        cmd.ExecuteNonQuery();

        LogEvent("CUSTOM_PLATFORM_ADDED", "Info", $"Added custom platform '{name}' in category '{category}'.", "Administrator");
    }

    public void RemoveCustomPlatform(string platformId)
    {
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "DELETE FROM Platforms WHERE Id = $id AND IsCustom = 1;";
        cmd.Parameters.AddWithValue("$id", platformId);
        cmd.ExecuteNonQuery();
        LogEvent("CUSTOM_PLATFORM_REMOVED", "Info", $"Removed custom platform '{platformId}'.", "Administrator");
    }

    public List<CustomDomainEntry> GetCustomDomains()
    {
        var list = new List<CustomDomainEntry>();
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT Id, Domain, Category, IncludeSubdomains, IsEnabled FROM CustomDomains ORDER BY Domain;";
        using var reader = cmd.ExecuteReader();
        while (reader.Read())
        {
            list.Add(new CustomDomainEntry
            {
                Id = reader.GetInt64(0),
                Domain = reader.GetString(1),
                Category = reader.GetString(2),
                IncludeSubdomains = reader.GetInt32(3) == 1,
                IsEnabled = reader.GetInt32(4) == 1
            });
        }
        return list;
    }

    public OperationResult AddCustomDomain(string domain, string category = "Custom Blocking", bool includeSubdomains = true)
    {
        string normalized = NormalizeDomain(domain);
        if (string.IsNullOrEmpty(normalized) || !normalized.Contains('.'))
            return OperationResult.Fail("Please enter a valid domain name (e.g., example.com).");

        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = @"
INSERT OR IGNORE INTO CustomDomains (Domain, Category, IncludeSubdomains, IsEnabled)
VALUES ($dom, $cat, $sub, 1);";
        cmd.Parameters.AddWithValue("$dom", normalized);
        cmd.Parameters.AddWithValue("$cat", string.IsNullOrWhiteSpace(category) ? PlatformCatalog.Categories.CustomBlocking : category.Trim());
        cmd.Parameters.AddWithValue("$sub", includeSubdomains ? 1 : 0);
        cmd.ExecuteNonQuery();

        LogEvent("CUSTOM_DOMAIN_ADDED", "Info", $"Added custom domain '{normalized}'.", "Administrator");
        return OperationResult.Ok($"Added domain {normalized}.");
    }

    public void RemoveCustomDomain(long id)
    {
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "DELETE FROM CustomDomains WHERE Id = $id;";
        cmd.Parameters.AddWithValue("$id", id);
        cmd.ExecuteNonQuery();
        LogEvent("CUSTOM_DOMAIN_REMOVED", "Info", $"Removed custom domain entry #{id}.", "Administrator");
    }

    public List<CustomExecutableEntry> GetCustomExecutables()
    {
        var list = new List<CustomExecutableEntry>();
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT Id, Name, ExecutablePath, Category, IsEnabled FROM CustomExecutables ORDER BY Name;";
        using var reader = cmd.ExecuteReader();
        while (reader.Read())
        {
            list.Add(new CustomExecutableEntry
            {
                Id = reader.GetInt64(0),
                Name = reader.GetString(1),
                ExecutablePath = reader.GetString(2),
                Category = reader.GetString(3),
                IsEnabled = reader.GetInt32(4) == 1
            });
        }
        return list;
    }

    public OperationResult AddCustomExecutable(string executablePath, string? displayName = null)
    {
        if (string.IsNullOrWhiteSpace(executablePath))
            return OperationResult.Fail("Executable path cannot be empty.");

        string trimmed = executablePath.Trim().Trim('"');
        string name = string.IsNullOrWhiteSpace(displayName) ? Path.GetFileNameWithoutExtension(trimmed) : displayName.Trim();

        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = @"
INSERT OR IGNORE INTO CustomExecutables (Name, ExecutablePath, Category, IsEnabled)
VALUES ($name, $path, 'Custom Blocking', 1);";
        cmd.Parameters.AddWithValue("$name", name);
        cmd.Parameters.AddWithValue("$path", trimmed);
        cmd.ExecuteNonQuery();

        LogEvent("CUSTOM_APP_ADDED", "Info", $"Added custom executable '{trimmed}'.", "Administrator");
        return OperationResult.Ok($"Added executable {name}.");
    }

    public void RemoveCustomExecutable(long id)
    {
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "DELETE FROM CustomExecutables WHERE Id = $id;";
        cmd.Parameters.AddWithValue("$id", id);
        cmd.ExecuteNonQuery();
        LogEvent("CUSTOM_APP_REMOVED", "Info", $"Removed custom executable entry #{id}.", "Administrator");
    }

    public List<string> GetEffectiveBlockedDomains()
    {
        var domains = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var p in GetPlatforms().Where(p => p.IsSelected))
        {
            foreach (var d in p.Domains)
            {
                string norm = NormalizeDomain(d);
                if (!string.IsNullOrEmpty(norm))
                    domains.Add(norm);
            }
        }

        foreach (var cd in GetCustomDomains().Where(c => c.IsEnabled))
        {
            string norm = NormalizeDomain(cd.Domain);
            if (!string.IsNullOrEmpty(norm))
                domains.Add(norm);
        }

        return domains.OrderBy(d => d).ToList();
    }

    public List<string> GetEffectiveBlockedExecutables()
    {
        var exes = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var p in GetPlatforms().Where(p => p.IsSelected))
        {
            foreach (var exe in p.ExecutableNames)
            {
                if (!string.IsNullOrWhiteSpace(exe))
                    exes.Add(exe.Trim());
            }
        }

        foreach (var ce in GetCustomExecutables().Where(c => c.IsEnabled))
        {
            if (!string.IsNullOrWhiteSpace(ce.ExecutablePath))
                exes.Add(ce.ExecutablePath.Trim());
        }

        return exes.OrderBy(e => e).ToList();
    }

    public void LogEvent(string eventType, string severity, string details, string actor = "System")
    {
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = @"
INSERT INTO ActivityLogs (TimestampUtc, EventType, Severity, Details, Actor)
VALUES ($ts, $type, $sev, $det, $act);";
        cmd.Parameters.AddWithValue("$ts", DateTime.UtcNow.ToString("O"));
        cmd.Parameters.AddWithValue("$type", eventType);
        cmd.Parameters.AddWithValue("$sev", severity);
        cmd.Parameters.AddWithValue("$det", details);
        cmd.Parameters.AddWithValue("$act", actor);
        cmd.ExecuteNonQuery();

        _fileLogger.WriteFileLog(eventType, severity, details, actor);
    }

    public List<ActivityLogEntry> GetActivityLogs(int limit = 250)
    {
        var logs = new List<ActivityLogEntry>();
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT Id, TimestampUtc, EventType, Severity, Details, Actor FROM ActivityLogs ORDER BY Id DESC LIMIT $limit;";
        cmd.Parameters.AddWithValue("$limit", limit);
        using var reader = cmd.ExecuteReader();
        while (reader.Read())
        {
            logs.Add(new ActivityLogEntry
            {
                Id = reader.GetInt64(0),
                TimestampUtc = DateTime.Parse(reader.GetString(1)).ToUniversalTime(),
                EventType = reader.GetString(2),
                Severity = reader.GetString(3),
                Details = reader.GetString(4),
                Actor = reader.GetString(5)
            });
        }
        return logs;
    }

    public static string NormalizeDomain(string input)
    {
        if (string.IsNullOrWhiteSpace(input)) return string.Empty;
        string d = input.Trim().ToLowerInvariant();
        if (d.StartsWith("https://")) d = d[8..];
        else if (d.StartsWith("http://")) d = d[7..];
        int slash = d.IndexOf('/');
        if (slash >= 0) d = d[..slash];
        int colon = d.IndexOf(':');
        if (colon >= 0) d = d[..colon];
        if (d.StartsWith("*.")) d = d[2..];
        return d.Trim('.');
    }
}
