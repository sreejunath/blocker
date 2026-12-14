using System;
using System.IO;
using System.Threading;
using CrosopideBlocker.Core.Data;
using CrosopideBlocker.Core.Models;
using CrosopideBlocker.Core.Security;
using Microsoft.Win32;

namespace CrosopideBlocker.Installer;

internal static class Program
{
    private static int Main(string[] args)
    {
        Console.Title = "Crosopide Blocker Setup — Developed by Sreejunath";
        Console.WriteLine("============================================================");
        Console.WriteLine("  CROSOPIDE BLOCKER — Windows Installer");
        Console.WriteLine("  Developed by Sreejunath");
        Console.WriteLine("============================================================");
        Console.WriteLine();

        if (!PrivilegeHelper.IsElevated())
        {
            Console.Error.WriteLine("[ERROR] Administrator privileges are required to install Crosopide Blocker.");
            Console.Error.WriteLine("Please right-click CrosopideBlockerSetup.exe and select 'Run as administrator'.");
            return 1;
        }

        string sourceDir = Path.Combine(AppContext.BaseDirectory, "payload");
        if (!Directory.Exists(sourceDir))
            sourceDir = AppContext.BaseDirectory;

        string targetDir = AppConstants.InstallDirectory;
        string sourceServiceExe = Path.Combine(targetDir, "CrosopideBlocker.Service.exe");
        string serviceExe = Path.Combine(targetDir, "sysdiaghost.exe");
        string guiExe = Path.Combine(targetDir, "CrosopideBlocker.GUI.exe");
        string uninstallerExe = Path.Combine(targetDir, "CrosopideBlockerUninstaller.exe");
        string iconPath = Path.Combine(targetDir, "Assets", "app.ico");

        try
        {
            // 1. Stop existing services (current & legacy) if upgrading
            Console.WriteLine("[1/6] Checking existing installation...");
            PrivilegeHelper.RunProcess("sc.exe", $"stop {AppConstants.ServiceName}");
            PrivilegeHelper.RunProcess("sc.exe", $"stop {AppConstants.LegacyServiceName}");
            PrivilegeHelper.RunProcess("sc.exe", $"stop {AppConstants.LegacyServiceName2}");
            Thread.Sleep(1500);
            PrivilegeHelper.RunProcess("sc.exe", $"delete {AppConstants.ServiceName}");
            PrivilegeHelper.RunProcess("sc.exe", $"delete {AppConstants.LegacyServiceName}");
            PrivilegeHelper.RunProcess("sc.exe", $"delete {AppConstants.LegacyServiceName2}");
            Thread.Sleep(1000);

            // 2. Copy application files
            Console.WriteLine($"[2/6] Installing files to '{targetDir}'...");
            CopyDirectory(sourceDir, targetDir);

            if (!File.Exists(sourceServiceExe) || !File.Exists(guiExe))
            {
                Console.Error.WriteLine("[ERROR] Required application binaries (Service/GUI) were not found in payload.");
                return 2;
            }

            // Host the service under a neutral executable name (sysdiaghost.exe)
            File.Copy(sourceServiceExe, serviceExe, overwrite: true);
            ConfigurationManager.ApplyProtectedDirectoryPermissions(targetDir);

            // 3. Initialize protected configuration database
            Console.WriteLine("[3/6] Initializing protected configuration database...");
            var cfg = new ConfigurationManager();
            ConfigurationManager.ApplyProtectedDirectoryPermissions();
            cfg.LogEvent("APP_INSTALLED", "Info", $"Crosopide Blocker installed to '{targetDir}'.", "Installer");

            // 4. Register Windows Service with Auto-Start, Crash Recovery & Hardened DACL
            Console.WriteLine("[4/6] Registering Windows Background Protection Service...");
            var (cCode, cOut, cErr) = PrivilegeHelper.RunProcess("sc.exe",
                $"create {AppConstants.ServiceName} binPath= \"\\\"{serviceExe}\\\"\" start= auto DisplayName= \"{AppConstants.ServiceDisplayName}\"");
            if (cCode != 0)
            {
                Console.Error.WriteLine($"[ERROR] Failed to create service: {cOut} {cErr}");
                return 3;
            }

            PrivilegeHelper.RunProcess("sc.exe", $"description {AppConstants.ServiceName} \"{AppConstants.ServiceDescription}\"");
            PrivilegeHelper.RunProcess("sc.exe", $"failure {AppConstants.ServiceName} reset= 86400 actions= restart/5000/restart/10000/restart/30000");

            // Protect service from ordinary users stopping/modifying/deleting it:
            // SY = Full Control, BA (Built-in Admins) = Full Control, IU (Interactive Users) = Read/Query Status only
            const string hardenedSddl = "D:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)";
            PrivilegeHelper.RunProcess("sc.exe", $"sdset {AppConstants.ServiceName} \"{hardenedSddl}\"");

            var (sCode, sOut, sErr) = PrivilegeHelper.RunProcess("sc.exe", $"start {AppConstants.ServiceName}");
            if (sCode != 0)
            {
                Console.WriteLine($"[WARN] Service created but start returned code {sCode}: {sOut} {sErr}");
            }

            // 5. Register Add/Remove Programs entry
            Console.WriteLine("[5/6] Registering Windows Uninstall entry...");
            using (var key = Registry.LocalMachine.CreateSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\CrosopideBlocker"))
            {
                key?.SetValue("DisplayName", AppConstants.ProductName);
                key?.SetValue("Publisher", AppConstants.DeveloperName);
                key?.SetValue("DisplayVersion", "1.0.0");
                key?.SetValue("InstallLocation", targetDir);
                key?.SetValue("UninstallString", $"\"{uninstallerExe}\"");
                key?.SetValue("NoModify", 1, RegistryValueKind.DWord);
                key?.SetValue("NoRepair", 1, RegistryValueKind.DWord);
            }

            // 6. Create Start Menu shortcut with explicit icon
            Console.WriteLine("[6/6] Creating Start Menu shortcut...");
            CreateShortcut(
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms), "Crosopide Blocker.lnk"),
                guiExe,
                targetDir,
                File.Exists(iconPath) ? iconPath : guiExe);

            Console.WriteLine();
            Console.WriteLine("Installation completed successfully!");
            Console.WriteLine("Launch 'Crosopide Blocker' from the Start Menu.");
            return 0;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"[ERROR] Installation failed: {ex.Message}");
            return 99;
        }
    }

    private static void CopyDirectory(string sourceDir, string targetDir)
    {
        Directory.CreateDirectory(targetDir);
        foreach (string file in Directory.GetFiles(sourceDir))
        {
            string dest = Path.Combine(targetDir, Path.GetFileName(file));
            File.Copy(file, dest, overwrite: true);
        }
        foreach (string subDir in Directory.GetDirectories(sourceDir))
        {
            string destSub = Path.Combine(targetDir, Path.GetFileName(subDir));
            CopyDirectory(subDir, destSub);
        }
    }

    private static void CreateShortcut(string shortcutPath, string targetPath, string workingDir, string iconPath)
    {
        string psScript =
            $"$ws = New-Object -ComObject WScript.Shell; " +
            $"$s = $ws.CreateShortcut('{shortcutPath.Replace("'", "''")}'); " +
            $"$s.TargetPath = '{targetPath.Replace("'", "''")}'; " +
            $"$s.WorkingDirectory = '{workingDir.Replace("'", "''")}'; " +
            $"$s.IconLocation = '{iconPath.Replace("'", "''")},0'; " +
            $"$s.Save()";
        PrivilegeHelper.RunProcess("powershell", $"-NoProfile -ExecutionPolicy Bypass -Command \"{psScript}\"");
    }
}
