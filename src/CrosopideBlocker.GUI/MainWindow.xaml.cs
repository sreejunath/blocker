using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using CrosopideBlocker.Core.Blocking;
using CrosopideBlocker.Core.Data;
using CrosopideBlocker.Core.Ipc;
using CrosopideBlocker.Core.Models;
using CrosopideBlocker.Core.Security;
using Microsoft.Win32;

namespace CrosopideBlocker.GUI;

public partial class MainWindow : Window
{
    private readonly ConfigurationManager _configManager;
    private string _sessionToken = string.Empty;
    private bool _suppressModeEvents;

    public MainWindow()
    {
        InitializeComponent();
        _configManager = new ConfigurationManager();
        Loaded += async (_, _) => await RunStartupSplashAsync();
    }

    private async Task RunStartupSplashAsync()
    {
        LoadingOverlay.Visibility = Visibility.Visible;
        LoadingProgressBar.Value = 25;
        LoadingStatusText.Text = "Initializing Crosopide Protection Engine...";
        await Task.Delay(450);

        LoadingProgressBar.Value = 65;
        LoadingStatusText.Text = "Connecting to Background Service...";
        await RefreshLockBannerAsync();
        await Task.Delay(500);

        LoadingProgressBar.Value = 100;
        LoadingStatusText.Text = "Ready";
        await Task.Delay(250);

        var fadeOut = new System.Windows.Media.Animation.DoubleAnimation(1.0, 0.0, TimeSpan.FromMilliseconds(280));
        fadeOut.Completed += (_, _) =>
        {
            LoadingOverlay.Visibility = Visibility.Collapsed;
            LoginPasswordBox.Focus();
        };
        LoadingOverlay.BeginAnimation(OpacityProperty, fadeOut);
    }

    private async Task RefreshLockBannerAsync()
    {
        var (installed, running, startup) = WindowsServiceHelper.GetServiceState();
        if (running)
        {
            LockServiceBannerText.Text = "Background Protection Service: RUNNING  •  Enter administrator password to unlock.";
            LockStatusBanner.Background = BrushFromHex("#ECFDF5");
            LockStatusBanner.BorderBrush = BrushFromHex("#10B981");
        }
        else if (installed)
        {
            LockServiceBannerText.Text = "Background Protection Service: STOPPED  •  Start the service or run as Administrator.";
            LockStatusBanner.Background = BrushFromHex("#FFFBEB");
            LockStatusBanner.BorderBrush = BrushFromHex("#F59E0B");
        }
        else
        {
            LockServiceBannerText.Text = "Background Service not installed yet  •  Run CrosopideBlockerSetup.exe as Administrator for persistent protection.";
            LockStatusBanner.Background = BrushFromHex("#FEF2F2");
            LockStatusBanner.BorderBrush = BrushFromHex("#DC2626");
        }
        await Task.CompletedTask;
    }

    // ================= AUTHENTICATION & LOCKING =================

    private async void Unlock_Click(object sender, RoutedEventArgs e)
    {
        await AttemptUnlockAsync();
    }

    private async void LoginPasswordBox_KeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Enter)
            await AttemptUnlockAsync();
    }

    private async Task AttemptUnlockAsync()
    {
        string password = LoginPasswordBox.Password;
        LoginErrorText.Visibility = Visibility.Collapsed;

        if (string.IsNullOrEmpty(password))
        {
            ShowLoginError("Please enter the administrator password.");
            return;
        }

        // Prefer authenticating via the Windows Background Service IPC
        var ipcResp = await IpcClient.SendAsync(new IpcRequest
        {
            Command = IpcCommand.Authenticate,
            Password = password
        });

        if (ipcResp != null)
        {
            if (!ipcResp.Success)
            {
                ShowLoginError(ipcResp.Message);
                LoginPasswordBox.Clear();
                return;
            }
            _sessionToken = ipcResp.SessionToken;
        }
        else
        {
            // Service not running: verify against local SQLite DB
            if (!_configManager.VerifyAdminPassword(password))
            {
                _configManager.LogEvent("AUTH_FAILED", "Warning", "Failed GUI administrator login attempt (local).", "Unknown");
                ShowLoginError("Invalid administrator password.");
                LoginPasswordBox.Clear();
                return;
            }
            _configManager.LogEvent("AUTH_SUCCESS", "Info", "Administrator unlocked GUI (service offline).", "Administrator");
        }

        LoginPasswordBox.Clear();
        LockScreenGrid.Visibility = Visibility.Collapsed;
        MainAppGrid.Visibility = Visibility.Visible;

        ShowView(DashboardView);
        await RefreshAllDataAsync(ipcResp?.Status);
    }

    private void ShowLoginError(string msg)
    {
        LoginErrorText.Text = msg;
        LoginErrorText.Visibility = Visibility.Visible;
    }

    private void Lock_Click(object sender, RoutedEventArgs e)
    {
        LockApplication("Control panel locked. Background protection remains active.");
    }

    private void LockApplication(string? bannerMessage = null)
    {
        _sessionToken = string.Empty;
        MainAppGrid.Visibility = Visibility.Collapsed;
        LockScreenGrid.Visibility = Visibility.Visible;
        LoginErrorText.Visibility = Visibility.Collapsed;
        LoginPasswordBox.Clear();
        LoginPasswordBox.Focus();

        if (!string.IsNullOrEmpty(bannerMessage))
            LockServiceBannerText.Text = bannerMessage;
        else
            _ = RefreshLockBannerAsync();
    }

    // ================= NAVIGATION =================

    private void ShowView(UIElement target)
    {
        DashboardView.Visibility = Visibility.Collapsed;
        PlatformsView.Visibility = Visibility.Collapsed;
        SecurityView.Visibility = Visibility.Collapsed;
        LogsView.Visibility = Visibility.Collapsed;
        SettingsView.Visibility = Visibility.Collapsed;
        target.Visibility = Visibility.Visible;
    }

    private async void NavDashboard_Click(object sender, RoutedEventArgs e)
    {
        ShowView(DashboardView);
        await RefreshAllDataAsync();
    }

    private void NavPlatforms_Click(object sender, RoutedEventArgs e)
    {
        ShowView(PlatformsView);
        RenderPlatformCategories();
        LoadCustomLists();
    }

    private async void NavSecurity_Click(object sender, RoutedEventArgs e)
    {
        ShowView(SecurityView);
        await RefreshAllDataAsync();
    }

    private void NavLogs_Click(object sender, RoutedEventArgs e)
    {
        ShowView(LogsView);
        LoadLogs();
    }

    private void NavSettings_Click(object sender, RoutedEventArgs e)
    {
        ShowView(SettingsView);
        LoadSettings();
    }

    private async void RefreshAll_Click(object sender, RoutedEventArgs e)
    {
        await RefreshAllDataAsync();
        ShowToast("Status refreshed.");
    }

    // ================= DATA REFRESH =================

    private async Task RefreshAllDataAsync(SecurityStatus? preloadedStatus = null)
    {
        SecurityStatus? status = preloadedStatus;
        if (status == null && !string.IsNullOrEmpty(_sessionToken))
        {
            var resp = await IpcClient.SendAsync(new IpcRequest
            {
                Command = IpcCommand.GetStatus,
                SessionToken = _sessionToken
            });
            if (resp?.Success == true)
                status = resp.Status;
        }

        var cfg = _configManager.GetConfig();
        var platforms = _configManager.GetPlatforms();
        var (installed, running, startupAuto) = WindowsServiceHelper.GetServiceState();
        var (lanIp, gwIp) = NetworkBlockingEngine.DetectLanInfo();

        if (status == null)
        {
            status = new SecurityStatus
            {
                IsBlockingActive = cfg.IsBlockingActive && running,
                DeviceBlockingActive = cfg.IsBlockingActive && cfg.DeviceBlockingEnabled && running,
                NetworkBlockingActive = cfg.IsBlockingActive && cfg.NetworkBlockingEnabled && running,
                ServiceInstalled = installed,
                ServiceRunning = running,
                StartupProtectionEnabled = startupAuto,
                SelectedPlatformCount = platforms.Count(p => p.IsSelected),
                ActiveRuleCount = 0,
                LastActivationUtc = cfg.LastActivationUtc,
                LastConfigChangeUtc = cfg.LastConfigChangeUtc,
                LocalLanIp = lanIp,
                DefaultGatewayIp = gwIp,
                NetworkStatusDetail = running ? "Inactive" : "Background service is not running"
            };
        }

        // Dashboard KPIs
        DashProtectionStatus.Text = status.IsBlockingActive ? "ACTIVE" : "INACTIVE";
        DashProtectionStatus.Foreground = BrushFromHex(status.IsBlockingActive ? "#16A34A" : "#DC2626");

        DashDeviceStatus.Text = status.DeviceBlockingActive ? "ON" : "OFF";
        DashDeviceStatus.Foreground = BrushFromHex(status.DeviceBlockingActive ? "#16A34A" : "#64748B");

        DashNetworkStatus.Text = status.NetworkBlockingActive ? "ON" : "OFF";
        DashNetworkStatus.Foreground = BrushFromHex(status.NetworkBlockingActive ? "#16A34A" : "#64748B");

        DashServiceStatus.Text = status.ServiceRunning ? "RUNNING" : "STOPPED";
        DashServiceStatus.Foreground = BrushFromHex(status.ServiceRunning ? "#16A34A" : "#DC2626");

        DashStartupStatus.Text = status.StartupProtectionEnabled ? "ENABLED" : "DISABLED";
        DashStartupStatus.Foreground = BrushFromHex(status.StartupProtectionEnabled ? "#16A34A" : "#D97706");

        DashSelectedCount.Text = status.SelectedPlatformCount.ToString();
        DashActiveRulesCount.Text = status.ActiveRuleCount.ToString();

        _suppressModeEvents = true;
        DeviceBlockingCheckBox.IsChecked = cfg.DeviceBlockingEnabled;
        NetworkBlockingCheckBox.IsChecked = cfg.NetworkBlockingEnabled;
        _suppressModeEvents = false;

        RenderDashboardPriorityPlatforms(platforms, status.IsBlockingActive);

        string lanIpDisplay = string.IsNullOrEmpty(status.LocalLanIp) ? "N/A" : status.LocalLanIp;
        string gwDisplay = string.IsNullOrEmpty(status.DefaultGatewayIp) ? "N/A" : status.DefaultGatewayIp;
        DashNetworkGuideTitle.Text = $"PC LAN DNS IP: {lanIpDisplay}:53  |  Router: {gwDisplay}  |  LAN Queries: {status.LanClientQueryCount}  |  Blocked: {status.DnsBlockedQueryCount}";
        if (status.NetworkBlockingActive && status.LanClientQueryCount == 0)
        {
            DashNetworkGuideHint.Text = $"Network DNS Server is listening, but 0 LAN device queries received yet. Set your router ({gwDisplay}) DHCP Primary DNS to {lanIpDisplay} so phones and other computers use this PC's filter.";
            DashNetworkGuideHint.Foreground = BrushFromHex("#F59E0B");
        }
        else if (status.NetworkBlockingActive && status.LanClientQueryCount > 0)
        {
            DashNetworkGuideHint.Text = $"Receiving DNS queries from LAN devices ({status.LanClientQueryCount} queries, {status.DnsBlockedQueryCount} blocked). Remind mobile users to keep Private DNS / Browser Secure DNS off.";
            DashNetworkGuideHint.Foreground = BrushFromHex("#10B981");
        }
        else
        {
            DashNetworkGuideHint.Text = $"When Option 2 is active, set your router ({gwDisplay}) DHCP Primary DNS to {lanIpDisplay} so phones, tablets, and other PCs on the same Wi-Fi/LAN receive blocking.";
            DashNetworkGuideHint.Foreground = BrushFromHex("#94A3B8");
        }

        // Security Status View
        SecServiceText.Text = $"Background Service: {(status.ServiceRunning ? "RUNNING" : (status.ServiceInstalled ? "STOPPED" : "NOT INSTALLED"))}";
        SecStartupText.Text = $"Windows Startup Protection: {(status.StartupProtectionEnabled ? "ENABLED (Automatic)" : "DISABLED")}";
        SecLastActivationText.Text = $"Last Protection Activation: {(status.LastActivationUtc.HasValue ? status.LastActivationUtc.Value.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss") : "Never")}";
        SecLastConfigText.Text = $"Last Configuration Change: {(status.LastConfigChangeUtc.HasValue ? status.LastConfigChangeUtc.Value.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss") : "Never")}";
        SecActiveRulesText.Text = $"Active Blocking Rules: {status.ActiveRuleCount}";
        SecNetworkStatusText.Text = $"Network Gateway / DNS Server: {status.NetworkStatusDetail}";
        SecLanInfoText.Text = $"Local LAN IP: {(string.IsNullOrEmpty(status.LocalLanIp) ? "N/A" : status.LocalLanIp)}  |  Default Gateway: {(string.IsNullOrEmpty(status.DefaultGatewayIp) ? "N/A" : status.DefaultGatewayIp)}";
    }

    private void ModeCheckChanged(object sender, RoutedEventArgs e)
    {
        if (_suppressModeEvents) return;
        var cfg = _configManager.GetConfig();
        cfg.DeviceBlockingEnabled = DeviceBlockingCheckBox.IsChecked == true;
        cfg.NetworkBlockingEnabled = NetworkBlockingCheckBox.IsChecked == true;
        _configManager.SaveConfig(cfg);
        _configManager.LogEvent("BLOCKING_MODES_CHANGED", "Info",
            $"Blocking modes updated: Device={cfg.DeviceBlockingEnabled}, Network={cfg.NetworkBlockingEnabled}.", "Administrator");
    }

    private void RenderDashboardPriorityPlatforms(List<PlatformDefinition> platforms, bool blockingActive)
    {
        DashboardPriorityWrap.Children.Clear();
        var priorityPlatforms = platforms.Where(p => p.Category == PlatformCatalog.Categories.PriorityPlatforms).ToList();
        foreach (var p in priorityPlatforms)
        {
            DashboardPriorityWrap.Children.Add(CreatePlatformCard(p, blockingActive));
        }
    }

    private async void SelectAllPriority_Click(object sender, RoutedEventArgs e)
    {
        _configManager.SetCategorySelection(PlatformCatalog.Categories.PriorityPlatforms, true);
        _configManager.LogEvent("PRIORITY_SELECT_ALL", "Info", "Selected all Priority Platforms.", "Administrator");
        await RefreshAllDataAsync();
        ShowToast("All Priority Platforms selected (YouTube, Mirrors, Instagram, WhatsApp, Netflix, Hotstar).");
    }

    private void OpenRouterAdmin_Click(object sender, RoutedEventArgs e)
    {
        var (_, gwIp) = NetworkBlockingEngine.DetectLanInfo();
        if (string.IsNullOrWhiteSpace(gwIp))
        {
            ShowToast("Could not detect default router gateway IP on active network adapter.", isError: true);
            return;
        }

        try
        {
            System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo
            {
                FileName = $"http://{gwIp}",
                UseShellExecute = true
            });
        }
        catch (Exception ex)
        {
            ShowToast($"Unable to open router page http://{gwIp}: {ex.Message}", isError: true);
        }
    }

    // ================= START / STOP BLOCKING =================

    private async void StartBlocking_Click(object sender, RoutedEventArgs e)
    {
        bool dev = DeviceBlockingCheckBox.IsChecked == true;
        bool net = NetworkBlockingCheckBox.IsChecked == true;

        if (!dev && !net)
        {
            ShowToast("Select at least one blocking mode (Device Blocking or Network Blocking).", isError: true);
            return;
        }

        var domains = _configManager.GetEffectiveBlockedDomains();
        var exes = _configManager.GetEffectiveBlockedExecutables();
        if (domains.Count == 0 && exes.Count == 0)
        {
            ShowToast("Select at least one platform or add a custom domain/app before starting.", isError: true);
            return;
        }

        StartBlockingBtn.IsEnabled = false;
        try
        {
            var resp = await IpcClient.SendAsync(new IpcRequest
            {
                Command = IpcCommand.StartBlocking,
                SessionToken = _sessionToken,
                DeviceBlockingEnabled = dev,
                NetworkBlockingEnabled = net
            }, timeoutMs: 15000);

            if (resp == null)
            {
                ShowToast("Cannot reach Crosopide Blocker Background Service. Install and start the Windows Service via CrosopideBlockerSetup.exe (Administrator required).", isError: true);
                return;
            }

            if (!resp.Success)
            {
                ShowToast(resp.Message, isError: true);
                return;
            }

            // Requirement: Automatically lock the control panel after blocking services have been started.
            LockApplication($"Blocking ACTIVE ({resp.Status?.ActiveRuleCount ?? 0} rules). Control panel auto-locked.");
        }
        finally
        {
            StartBlockingBtn.IsEnabled = true;
        }
    }

    private async void StopBlocking_Click(object sender, RoutedEventArgs e)
    {
        var dialog = new PasswordConfirmDialog { Owner = this };
        if (dialog.ShowDialog() != true) return;

        var resp = await IpcClient.SendAsync(new IpcRequest
        {
            Command = IpcCommand.StopBlocking,
            SessionToken = _sessionToken,
            Password = dialog.EnteredPassword
        }, timeoutMs: 15000);

        if (resp == null)
        {
            ShowToast("Background Service is not running. Cannot verify or stop service-managed rules.", isError: true);
            return;
        }

        if (!resp.Success)
        {
            ShowToast(resp.Message, isError: true);
            return;
        }

        ShowToast(resp.Message);
        await RefreshAllDataAsync(resp.Status);
    }

    // ================= PLATFORM MANAGEMENT =================

    private void RenderPlatformCategories()
    {
        PlatformCategoriesHost.Children.Clear();
        var cfg = _configManager.GetConfig();
        var platforms = _configManager.GetPlatforms();
        var groups = platforms.GroupBy(p => p.Category);

        foreach (var group in groups)
        {
            var card = new Border
            {
                Background = BrushFromHex("#FFFFFF"),
                BorderBrush = BrushFromHex(group.Key == PlatformCatalog.Categories.PriorityPlatforms ? "#FECACA" : "#E2E8F0"),
                BorderThickness = new Thickness(1.5),
                CornerRadius = new CornerRadius(12),
                Padding = new Thickness(18),
                Margin = new Thickness(0, 0, 0, 14)
            };

            var stack = new StackPanel();
            var header = new DockPanel { Margin = new Thickness(0, 0, 0, 12) };

            var title = new TextBlock
            {
                Text = group.Key,
                FontSize = 16,
                FontWeight = FontWeights.Bold,
                Foreground = BrushFromHex(group.Key == PlatformCatalog.Categories.PriorityPlatforms ? "#DC2626" : "#0F172A"),
                VerticalAlignment = VerticalAlignment.Center
            };
            DockPanel.SetDock(title, Dock.Left);
            header.Children.Add(title);

            var btnPanel = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right };
            string categoryName = group.Key;

            var selCatBtn = new Button { Content = "Select Category", Style = (Style)FindResource("SecondaryButton"), Padding = new Thickness(10, 5, 10, 5), Margin = new Thickness(0, 0, 6, 0) };
            selCatBtn.Click += (_, _) => { _configManager.SetCategorySelection(categoryName, true); RenderPlatformCategories(); };

            var deselCatBtn = new Button { Content = "Clear", Style = (Style)FindResource("SecondaryButton"), Padding = new Thickness(10, 5, 10, 5) };
            deselCatBtn.Click += (_, _) => { _configManager.SetCategorySelection(categoryName, false); RenderPlatformCategories(); };

            btnPanel.Children.Add(selCatBtn);
            btnPanel.Children.Add(deselCatBtn);
            DockPanel.SetDock(btnPanel, Dock.Right);
            header.Children.Add(btnPanel);
            stack.Children.Add(header);

            var wrap = new WrapPanel();
            foreach (var p in group)
            {
                wrap.Children.Add(CreatePlatformCard(p, cfg.IsBlockingActive));
            }
            stack.Children.Add(wrap);

            card.Child = stack;
            PlatformCategoriesHost.Children.Add(card);
        }
    }

    private Border CreatePlatformCard(PlatformDefinition platform, bool blockingActive)
    {
        var itemBorder = new Border
        {
            Width = 250,
            Background = BrushFromHex(platform.IsSelected ? "#FEF2F2" : "#FFFFFF"),
            BorderBrush = BrushFromHex(platform.IsSelected ? "#DC2626" : "#E2E8F0"),
            BorderThickness = new Thickness(1.5),
            CornerRadius = new CornerRadius(10),
            Padding = new Thickness(12),
            Margin = new Thickness(0, 0, 10, 10)
        };

        var dock = new DockPanel();

        var badge = new Border
        {
            Width = 34,
            Height = 34,
            CornerRadius = new CornerRadius(8),
            Background = BrushFromHex(platform.AccentColor),
            Margin = new Thickness(0, 0, 10, 0),
            Child = new TextBlock
            {
                Text = platform.IconGlyph,
                Foreground = Brushes.White,
                FontWeight = FontWeights.Bold,
                FontSize = 12,
                HorizontalAlignment = HorizontalAlignment.Center,
                VerticalAlignment = VerticalAlignment.Center
            }
        };
        DockPanel.SetDock(badge, Dock.Left);
        dock.Children.Add(badge);

        var cb = new CheckBox
        {
            IsChecked = platform.IsSelected,
            VerticalAlignment = VerticalAlignment.Center
        };
        cb.Checked += (_, _) =>
        {
            _configManager.SetPlatformSelection(platform.Id, true);
            _configManager.LogEvent("PLATFORM_SELECTED", "Info", $"Selected '{platform.Name}' for blocking.", "Administrator");
            itemBorder.Background = BrushFromHex("#FEF2F2");
            itemBorder.BorderBrush = BrushFromHex("#DC2626");
        };
        cb.Unchecked += (_, _) =>
        {
            _configManager.SetPlatformSelection(platform.Id, false);
            _configManager.LogEvent("PLATFORM_DESELECTED", "Info", $"Deselected '{platform.Name}'.", "Administrator");
            itemBorder.Background = BrushFromHex("#FFFFFF");
            itemBorder.BorderBrush = BrushFromHex("#E2E8F0");
        };
        DockPanel.SetDock(cb, Dock.Right);
        dock.Children.Add(cb);

        var info = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
        info.Children.Add(new TextBlock
        {
            Text = platform.Name,
            Foreground = BrushFromHex("#0F172A"),
            FontWeight = FontWeights.SemiBold,
            FontSize = 13,
            TextTrimming = TextTrimming.CharacterEllipsis
        });

        string statusLabel = platform.IsSelected
            ? (blockingActive ? "BLOCKED" : "SELECTED")
            : "INACTIVE";
        info.Children.Add(new TextBlock
        {
            Text = $"{statusLabel} • {platform.Domains.Count} domains",
            Foreground = BrushFromHex(platform.IsSelected ? (blockingActive ? "#16A34A" : "#DC2626") : "#64748B"),
            FontSize = 11,
            FontWeight = FontWeights.SemiBold
        });
        dock.Children.Add(info);

        itemBorder.Child = dock;
        return itemBorder;
    }

    private void SelectAllPlatforms_Click(object sender, RoutedEventArgs e)
    {
        _configManager.SetAllPlatformsSelection(true);
        _configManager.LogEvent("PLATFORMS_SELECT_ALL", "Info", "Selected all platforms.", "Administrator");
        RenderPlatformCategories();
    }

    private void DeselectAllPlatforms_Click(object sender, RoutedEventArgs e)
    {
        _configManager.SetAllPlatformsSelection(false);
        _configManager.LogEvent("PLATFORMS_DESELECT_ALL", "Info", "Deselected all platforms.", "Administrator");
        RenderPlatformCategories();
    }

    private void LoadCustomLists()
    {
        CustomDomainsList.ItemsSource = _configManager.GetCustomDomains();
        CustomExesList.ItemsSource = _configManager.GetCustomExecutables();
    }

    private void AddCustomDomain_Click(object sender, RoutedEventArgs e)
    {
        var res = _configManager.AddCustomDomain(CustomDomainInput.Text);
        if (!res.Success)
        {
            ShowToast(res.Message, isError: true);
            return;
        }
        CustomDomainInput.Clear();
        LoadCustomLists();
        ShowToast(res.Message);
    }

    private void RemoveCustomDomain_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button btn && btn.Tag is long id)
        {
            _configManager.RemoveCustomDomain(id);
            LoadCustomLists();
        }
    }

    private void BrowseCustomExe_Click(object sender, RoutedEventArgs e)
    {
        var dlg = new OpenFileDialog
        {
            Filter = "Windows Executables (*.exe)|*.exe|All Files (*.*)|*.*",
            Title = "Select Application Executable to Block"
        };
        if (dlg.ShowDialog() == true)
            CustomExeInput.Text = dlg.FileName;
    }

    private void AddCustomExe_Click(object sender, RoutedEventArgs e)
    {
        var res = _configManager.AddCustomExecutable(CustomExeInput.Text);
        if (!res.Success)
        {
            ShowToast(res.Message, isError: true);
            return;
        }
        CustomExeInput.Clear();
        LoadCustomLists();
        ShowToast(res.Message);
    }

    private void RemoveCustomExe_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button btn && btn.Tag is long id)
        {
            _configManager.RemoveCustomExecutable(id);
            LoadCustomLists();
        }
    }

    // ================= LOGS & SETTINGS =================

    private void LoadLogs()
    {
        var logs = _configManager.GetActivityLogs(300);
        foreach (var l in logs)
            l.TimestampUtc = l.TimestampUtc.ToLocalTime();
        LogsDataGrid.ItemsSource = logs;
    }

    private void RefreshLogs_Click(object sender, RoutedEventArgs e) => LoadLogs();

    private void LoadSettings()
    {
        var cfg = _configManager.GetConfig();
        BlockDohCheckBox.IsChecked = cfg.BlockDoHAndEncryptedDns;
        EnforceHostsCheckBox.IsChecked = cfg.EnforceHostsIntegrity;
        NetworkModeCombo.SelectedIndex = (int)cfg.NetworkMode;
        RouterUrlInput.Text = cfg.RouterGatewayUrl;
        RouterTokenBox.Password = cfg.RouterApiToken;
    }

    private void ChangePassword_Click(object sender, RoutedEventArgs e)
    {
        if (NewPassBox.Password != ConfirmNewPassBox.Password)
        {
            ShowToast("New password and confirmation do not match.", isError: true);
            return;
        }

        var res = _configManager.ChangeAdminPassword(CurPassBox.Password, NewPassBox.Password);
        if (!res.Success)
        {
            ShowToast(res.Message, isError: true);
            return;
        }

        CurPassBox.Clear();
        NewPassBox.Clear();
        ConfirmNewPassBox.Clear();
        ShowToast(res.Message);
    }

    private void SaveSettings_Click(object sender, RoutedEventArgs e)
    {
        var cfg = _configManager.GetConfig();
        cfg.BlockDoHAndEncryptedDns = BlockDohCheckBox.IsChecked == true;
        cfg.EnforceHostsIntegrity = EnforceHostsCheckBox.IsChecked == true;
        cfg.NetworkMode = NetworkModeCombo.SelectedIndex == 1
            ? NetworkBlockingMode.CompatibleRouterApi
            : NetworkBlockingMode.LocalDnsServer;
        cfg.RouterGatewayUrl = RouterUrlInput.Text.Trim();
        cfg.RouterApiToken = RouterTokenBox.Password.Trim();

        _configManager.SaveConfig(cfg);
        _configManager.LogEvent("SETTINGS_UPDATED", "Info", "Administrator updated network and anti-bypass settings.", "Administrator");
        ShowToast("Settings saved. Re-apply blocking to activate changes.");
    }

    private async void TestGateway_Click(object sender, RoutedEventArgs e)
    {
        var res = await NetworkBlockingEngine.TestGatewayConnectionAsync(RouterUrlInput.Text.Trim(), RouterTokenBox.Password.Trim());
        ShowToast(res.Message, isError: !res.Success);
    }

    // ================= HELPERS =================

    private void ShowToast(string message, bool isError = false)
    {
        TopToastText.Text = message;
        TopToastBanner.Background = BrushFromHex(isError ? "#FEF2F2" : "#ECFDF5");
        TopToastBanner.BorderBrush = BrushFromHex(isError ? "#DC2626" : "#16A34A");
        TopToastBanner.Visibility = Visibility.Visible;
    }

    private void CloseToast_Click(object sender, RoutedEventArgs e)
    {
        TopToastBanner.Visibility = Visibility.Collapsed;
    }

    private static SolidColorBrush BrushFromHex(string hex) =>
        new((Color)ColorConverter.ConvertFromString(hex));
}
