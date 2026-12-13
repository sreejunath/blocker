using System;
using System.IO;
using CrosopideBlocker.Core.Models;

namespace CrosopideBlocker.Core.Logging;

/// <summary>
/// Writes structured local restriction-management logs to disk alongside SQLite activity logs.
/// Never records browsing history or personal communications.
/// </summary>
public sealed class ActivityLogger
{
    private readonly string _logFilePath;
    private readonly object _lock = new();

    public ActivityLogger(string? logDirectory = null)
    {
        string dir = logDirectory ?? AppConstants.LogDirectory;
        try
        {
            Directory.CreateDirectory(dir);
        }
        catch
        {
            dir = Path.Combine(Path.GetTempPath(), "CrosopideBlocker", "logs");
            Directory.CreateDirectory(dir);
        }
        _logFilePath = Path.Combine(dir, "crosopide.log");
    }

    public void WriteFileLog(string eventType, string severity, string details, string actor = "System")
    {
        string line = $"{DateTime.UtcNow:O} | {severity.ToUpperInvariant()} | {eventType} | {actor} | {details}";
        lock (_lock)
        {
            try
            {
                File.AppendAllText(_logFilePath, line + Environment.NewLine);
            }
            catch
            {
                // Ignore file lock or non-elevated permission errors on secondary log file
            }
        }
    }
}
