using System;
using System.ServiceProcess;
using CrosopideBlocker.Core.Models;
using Microsoft.Win32;

namespace CrosopideBlocker.Core.Security;

public static class WindowsServiceHelper
{
    public static (bool Installed, bool Running, bool StartupAuto) GetServiceState()
    {
        bool installed = false;
        bool running = false;
        bool startupAuto = false;

        try
        {
            using var sc = new ServiceController(AppConstants.ServiceName);
            var status = sc.Status;
            installed = true;
            running = status == ServiceControllerStatus.Running;
        }
        catch
        {
            installed = false;
            running = false;
        }

        if (installed)
        {
            try
            {
                using var key = Registry.LocalMachine.OpenSubKey($@"SYSTEM\CurrentControlSet\Services\{AppConstants.ServiceName}");
                if (key != null)
                {
                    object? startVal = key.GetValue("Start");
                    if (startVal != null && Convert.ToInt32(startVal) == 2)
                        startupAuto = true;
                }
            }
            catch { }
        }

        return (installed, running, startupAuto);
    }
}
