using System;
using System.IO;
using System.Text;
using System.Threading;
using CrosopideBlocker.Core.Blocking;
using CrosopideBlocker.Core.Data;
using CrosopideBlocker.Core.Models;
using CrosopideBlocker.Core.Security;
using Microsoft.Win32;

namespace CrosopideBlocker.Uninstaller;

internal static class Program
{
    private static int Main(string[] args)
    {
        Console.Title = "Crosopide Blocker Uninstaller — Developed by Sreejunath";
        Console.WriteLine("============================================================");
        Console.WriteLine("  CROSOPIDE BLOCKER — Authenticated Uninstaller");
        Console.WriteLine("  Developed by Sreejunath");
        Console.WriteLine("============================================================");
        Console.WriteLine();

        if (!PrivilegeHelper.IsElevated())
        {
            Console.Error.WriteLine("[ERROR] Administrator privileges are required to uninstall Crosopide Blocker.");
            return 1;
        }

        var cfg = new ConfigurationManager();
        Console.Write("Enter Crosopide Blocker administrator password to uninstall: ");
        string password = ReadMaskedPassword();
        Console.WriteLine();

        if (!cfg.VerifyAdminPassword(password))
        {
            cfg.LogEvent("UNINSTALL_AUTH_FAILED", "Warning", "Unauthorized uninstallation attempt blocked (invalid password).", "Unknown");
            Console.Error.WriteLine("[ERROR] Authentication failed. Uninstallation aborted.");
            return 2;
        }

        cfg.LogEvent("UNINSTALL_STARTED", "Info", "Authenticated uninstallation started.", "Administrator");

        Console.WriteLine("[1/5] Stopping and removing Windows Background Protection Service...");
        PrivilegeHelper.RunProcess("sc.exe", $"stop {AppConstants.ServiceName}");
        PrivilegeHelper.RunProcess("sc.exe", $"stop {AppConstants.LegacyServiceName}");
        PrivilegeHelper.RunProcess("sc.exe", $"stop {AppConstants.LegacyServiceName2}");
        Thread.Sleep(1500);
        PrivilegeHelper.RunProcess("sc.exe", $"delete {AppConstants.ServiceName}");
        PrivilegeHelper.RunProcess("sc.exe", $"delete {AppConstants.LegacyServiceName}");
        PrivilegeHelper.RunProcess("sc.exe", $"delete {AppConstants.LegacyServiceName2}");

        Console.WriteLine("[2/5] Removing firewall rules, hosts entries, DoH policies, and restoring DNS...");
        var deviceEngine = new DeviceBlockingEngine(cfg);
        deviceEngine.RemoveDeviceBlocking();
        NetworkBlockingEngine.RemoveNetworkBlockingFirewallRules();

        Console.WriteLine("[3/5] Removing Start Menu shortcut and Uninstall registry entry...");
        try
        {
            string shortcut = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms), "Crosopide Blocker.lnk");
            if (File.Exists(shortcut)) File.Delete(shortcut);
        }
        catch { }

        try
        {
            Registry.LocalMachine.DeleteSubKeyTree(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\CrosopideBlocker", throwOnMissingSubKey: false);
        }
        catch { }

        Console.WriteLine("[4/5] Resetting active blocking state in database...");
        var appCfg = cfg.GetConfig();
        appCfg.IsBlockingActive = false;
        cfg.SaveConfig(appCfg);
        cfg.LogEvent("APP_UNINSTALLED", "Info", "Crosopide Blocker uninstalled cleanly.", "Administrator");

        Console.WriteLine("[5/5] Scheduling installation folder cleanup...");
        string installDir = AppConstants.InstallDirectory;
        if (Directory.Exists(installDir))
        {
            PrivilegeHelper.RunProcess("cmd.exe", $"/c timeout /t 2 /nobreak >nul & rmdir /s /q \"{installDir}\"", timeoutMs: 3000);
        }

        Console.WriteLine();
        Console.WriteLine("Crosopide Blocker has been cleanly uninstalled without leaving broken network settings.");
        return 0;
    }

    private static string ReadMaskedPassword()
    {
        var sb = new StringBuilder();
        while (true)
        {
            var key = Console.ReadKey(intercept: true);
            if (key.Key == ConsoleKey.Enter) break;
            if (key.Key == ConsoleKey.Backspace)
            {
                if (sb.Length > 0)
                {
                    sb.Remove(sb.Length - 1, 1);
                    Console.Write("\b \b");
                }
            }
            else if (!char.IsControl(key.KeyChar))
            {
                sb.Append(key.KeyChar);
                Console.Write('*');
            }
        }
        return sb.ToString();
    }
}
