using System;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading.Tasks;
using CrosopideBlocker.Core.Blocking;
using CrosopideBlocker.Core.Data;
using CrosopideBlocker.Core.Models;
using CrosopideBlocker.Core.Security;
using Xunit;

namespace CrosopideBlocker.Tests;

public sealed class CoreTests : IDisposable
{
    private readonly string _tempDir;
    private readonly string _dbPath;

    public CoreTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), "CrosopideTests_" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(_tempDir);
        _dbPath = Path.Combine(_tempDir, "test_crosopide.db");
    }

    public void Dispose()
    {
        try { Directory.Delete(_tempDir, recursive: true); } catch { }
    }

    [Fact]
    public void Auth_InitialPasswordIsHashedAndVerified()
    {
        var mgr = new ConfigurationManager(_dbPath, _tempDir);
        Assert.True(mgr.IsUsingDefaultPassword());
        Assert.True(mgr.VerifyAdminPassword(AppConstants.DefaultInitialPassword));
        Assert.False(mgr.VerifyAdminPassword("WrongPass123"));
    }

    [Fact]
    public void Auth_PasswordChangeUpdatesHashAndRejectsOldPassword()
    {
        var mgr = new ConfigurationManager(_dbPath, _tempDir);
        var res = mgr.ChangeAdminPassword(AppConstants.DefaultInitialPassword, "StrongPass#2026");
        Assert.True(res.Success);
        Assert.False(mgr.IsUsingDefaultPassword());
        Assert.False(mgr.VerifyAdminPassword(AppConstants.DefaultInitialPassword));
        Assert.True(mgr.VerifyAdminPassword("StrongPass#2026"));
    }

    [Fact]
    public void Config_DefaultPlatformsAreSeededAndSelectable()
    {
        var mgr = new ConfigurationManager(_dbPath, _tempDir);
        var platforms = mgr.GetPlatforms();
        Assert.True(platforms.Count >= 25);
        Assert.Equal(PlatformCatalog.Categories.PriorityPlatforms, platforms[0].Category);

        mgr.SetPlatformSelection("youtube", true);
        mgr.SetPlatformSelection("youtube_mirrors", true);
        mgr.SetPlatformSelection("discord", true);
        var domains = mgr.GetEffectiveBlockedDomains();
        var exes = mgr.GetEffectiveBlockedExecutables();

        Assert.Contains("youtube.com", domains);
        Assert.Contains("googlevideo.com", domains);
        Assert.Contains("yewtu.be", domains);
        Assert.Contains("piped.video", domains);
        Assert.Contains("y2mate.com", domains);
        Assert.Contains("discord.com", domains);
        Assert.Contains("Discord.exe", exes);
    }

    [Fact]
    public void Config_CustomDomainsAndExecutablesWork()
    {
        var mgr = new ConfigurationManager(_dbPath, _tempDir);
        var domRes = mgr.AddCustomDomain("https://www.example-distraction.com/watch");
        Assert.True(domRes.Success);
        var exeRes = mgr.AddCustomExecutable(@"C:\Games\DistractionGame.exe", "Distraction Game");
        Assert.True(exeRes.Success);

        Assert.Contains("www.example-distraction.com", mgr.GetEffectiveBlockedDomains());
        Assert.Contains(@"C:\Games\DistractionGame.exe", mgr.GetEffectiveBlockedExecutables());
    }

    [Fact]
    public void DnsServer_BlocksExactAndSubdomainsAndParsesPacket()
    {
        using var dns = new DnsFilteringServer();
        dns.UpdateRules(new[] { "youtube.com", "tiktok.com" }, "1.1.1.1", "8.8.8.8");

        Assert.True(dns.IsDomainBlocked("youtube.com"));
        Assert.True(dns.IsDomainBlocked("m.youtube.com"));
        Assert.True(dns.IsDomainBlocked("www.tiktok.com"));
        Assert.False(dns.IsDomainBlocked("notyoutube.com"));
        Assert.False(dns.IsDomainBlocked("microsoft.com"));
    }

    [Fact]
    public async Task DnsServer_LiveUdpQueryReturnsNxDomainForBlockedDomain()
    {
        using var dns = new DnsFilteringServer();
        dns.UpdateRules(new[] { "youtube.com" }, "1.1.1.1", "8.8.8.8");

        int testPort = 15353;
        bool started = dns.Start(IPAddress.Loopback, testPort);
        Assert.True(started);

        byte[] query = BuildDnsAQuery(0x1234, "www.youtube.com");
        using var client = new UdpClient();
        await client.SendAsync(query, query.Length, new IPEndPoint(IPAddress.Loopback, testPort));
        var respTask = client.ReceiveAsync();
        var completed = await Task.WhenAny(respTask, Task.Delay(3000));
        Assert.Same(respTask, completed);

        byte[] resp = (await respTask).Buffer;
        Assert.True(resp.Length >= 12);
        Assert.Equal(0x12, resp[0]);
        Assert.Equal(0x34, resp[1]);
        // QR=1 (0x80) and RCODE=3 (NXDOMAIN)
        Assert.True((resp[2] & 0x80) != 0);
        Assert.Equal(3, resp[3] & 0x0F);
        Assert.Equal(1, dns.BlockedQueryCount);
    }

    private static byte[] BuildDnsAQuery(ushort id, string domain)
    {
        using var ms = new MemoryStream();
        ms.WriteByte((byte)(id >> 8));
        ms.WriteByte((byte)(id & 0xFF));
        ms.Write(new byte[] { 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 });
        foreach (string label in domain.Split('.'))
        {
            byte[] bytes = Encoding.ASCII.GetBytes(label);
            ms.WriteByte((byte)bytes.Length);
            ms.Write(bytes);
        }
        ms.WriteByte(0); // root
        ms.Write(new byte[] { 0x00, 0x01, 0x00, 0x01 }); // QTYPE=A, QCLASS=IN
        return ms.ToArray();
    }
}
