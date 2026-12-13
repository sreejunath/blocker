using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace CrosopideBlocker.Core.Blocking;

/// <summary>
/// Lightweight RFC-1035 UDP/TCP DNS sinkhole and forwarder.
/// Blocks configured domains and all of their subdomains with NXDOMAIN,
/// and forwards all other queries to configured upstream DNS servers.
/// </summary>
public sealed class DnsFilteringServer : IDisposable
{
    private UdpClient? _udpListener;
    private UdpClient? _udp6Listener;
    private TcpListener? _tcpListener;
    private TcpListener? _tcp6Listener;
    private CancellationTokenSource? _cts;
    private HashSet<string> _blockedDomains = new(StringComparer.OrdinalIgnoreCase);
    private readonly object _domainLock = new();
    private string _upstreamPrimary = "1.1.1.1";
    private string _upstreamSecondary = "8.8.8.8";
    private long _blockedCount;
    private long _lanClientQueryCount;

    public bool IsRunning { get; private set; }
    public IPAddress? BoundAddress { get; private set; }
    public int Port { get; private set; } = 53;
    public long BlockedQueryCount => Interlocked.Read(ref _blockedCount);
    public long LanClientQueryCount => Interlocked.Read(ref _lanClientQueryCount);

    public void UpdateRules(IEnumerable<string> blockedDomains, string upstreamPrimary, string upstreamSecondary)
    {
        lock (_domainLock)
        {
            _blockedDomains = new HashSet<string>(
                blockedDomains.Where(d => !string.IsNullOrWhiteSpace(d)).Select(d => d.Trim().ToLowerInvariant()),
                StringComparer.OrdinalIgnoreCase);
        }

        if (IPAddress.TryParse(upstreamPrimary, out _))
            _upstreamPrimary = upstreamPrimary;
        if (IPAddress.TryParse(upstreamSecondary, out _))
            _upstreamSecondary = upstreamSecondary;
    }

    public bool Start(IPAddress bindAddress, int port = 53)
    {
        Stop();

        try
        {
            _cts = new CancellationTokenSource();
            _udpListener = new UdpClient(new IPEndPoint(bindAddress, port));
            _tcpListener = new TcpListener(bindAddress, port);
            _tcpListener.Start();

            // Also bind IPv6 loopback/any so Windows IPv6 DNS queries (::1) are filtered too
            try
            {
                var v6Addr = bindAddress.Equals(IPAddress.Loopback) ? IPAddress.IPv6Loopback : IPAddress.IPv6Any;
                _udp6Listener = new UdpClient(new IPEndPoint(v6Addr, port));
                _tcp6Listener = new TcpListener(v6Addr, port);
                _tcp6Listener.Start();
                _ = Task.Run(() => RunUdpLoopAsync(_udp6Listener, _cts.Token));
                _ = Task.Run(() => RunTcpLoopAsync(_tcp6Listener, _cts.Token));
            }
            catch { }

            BoundAddress = bindAddress;
            Port = port;
            IsRunning = true;

            _ = Task.Run(() => RunUdpLoopAsync(_udpListener, _cts.Token));
            _ = Task.Run(() => RunTcpLoopAsync(_tcpListener, _cts.Token));
            return true;
        }
        catch
        {
            Stop();
            return false;
        }
    }

    public void Stop()
    {
        IsRunning = false;
        try { _cts?.Cancel(); } catch { }
        try { _udpListener?.Close(); } catch { }
        try { _udp6Listener?.Close(); } catch { }
        try { _tcpListener?.Stop(); } catch { }
        try { _tcp6Listener?.Stop(); } catch { }
        _udpListener?.Dispose();
        _udp6Listener?.Dispose();
        _udpListener = null;
        _udp6Listener = null;
        _tcpListener = null;
        _tcp6Listener = null;
        _cts?.Dispose();
        _cts = null;
        BoundAddress = null;
    }

    public bool IsDomainBlocked(string queryDomain)
    {
        if (string.IsNullOrWhiteSpace(queryDomain)) return false;
        string normalized = queryDomain.Trim().TrimEnd('.').ToLowerInvariant();

        lock (_domainLock)
        {
            if (_blockedDomains.Contains(normalized))
                return true;

            int dotIndex = normalized.IndexOf('.');
            while (dotIndex >= 0 && dotIndex < normalized.Length - 1)
            {
                string parent = normalized[(dotIndex + 1)..];
                if (_blockedDomains.Contains(parent))
                    return true;
                dotIndex = normalized.IndexOf('.', dotIndex + 1);
            }
        }
        return false;
    }

    private async Task RunUdpLoopAsync(UdpClient listener, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                var result = await listener.ReceiveAsync(ct);
                _ = Task.Run(() => HandleUdpPacketAsync(listener, result.Buffer, result.RemoteEndPoint, ct), ct);
            }
            catch (OperationCanceledException) { break; }
            catch (ObjectDisposedException) { break; }
            catch { }
        }
    }

    private async Task HandleUdpPacketAsync(UdpClient listener, byte[] query, IPEndPoint remoteEndPoint, CancellationToken ct)
    {
        try
        {
            if (!IPAddress.IsLoopback(remoteEndPoint.Address))
                Interlocked.Increment(ref _lanClientQueryCount);

            byte[]? response = await ProcessDnsQueryAsync(query, ct);
            if (response != null)
            {
                await listener.SendAsync(response, response.Length, remoteEndPoint);
            }
        }
        catch { }
    }

    private async Task RunTcpLoopAsync(TcpListener listener, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                var client = await listener.AcceptTcpClientAsync(ct);
                _ = Task.Run(() => HandleTcpClientAsync(client, ct), ct);
            }
            catch (OperationCanceledException) { break; }
            catch (ObjectDisposedException) { break; }
            catch { }
        }
    }

    private async Task HandleTcpClientAsync(TcpClient client, CancellationToken ct)
    {
        using (client)
        {
            try
            {
                if (client.Client.RemoteEndPoint is IPEndPoint remoteEp && !IPAddress.IsLoopback(remoteEp.Address))
                    Interlocked.Increment(ref _lanClientQueryCount);

                using var stream = client.GetStream();
                byte[] lenBuf = new byte[2];
                if (await ReadExactAsync(stream, lenBuf, 2, ct) != 2) return;
                int msgLen = (lenBuf[0] << 8) | lenBuf[1];
                if (msgLen <= 12 || msgLen > 4096) return;

                byte[] query = new byte[msgLen];
                if (await ReadExactAsync(stream, query, msgLen, ct) != msgLen) return;

                byte[]? response = await ProcessDnsQueryAsync(query, ct);
                if (response != null)
                {
                    byte[] respLen = { (byte)(response.Length >> 8), (byte)(response.Length & 0xFF) };
                    await stream.WriteAsync(respLen, ct);
                    await stream.WriteAsync(response, ct);
                }
            }
            catch { }
        }
    }

    private async Task<byte[]?> ProcessDnsQueryAsync(byte[] query, CancellationToken ct)
    {
        if (query.Length < 12) return null;

        string? qname = ParseQueryDomain(query);
        if (!string.IsNullOrEmpty(qname) && IsDomainBlocked(qname))
        {
            Interlocked.Increment(ref _blockedCount);
            return BuildNxDomainResponse(query);
        }

        // Forward to upstream DNS
        byte[]? upstreamResp = await ForwardUdpAsync(query, _upstreamPrimary, ct);
        if (upstreamResp != null) return upstreamResp;
        return await ForwardUdpAsync(query, _upstreamSecondary, ct);
    }

    private static async Task<byte[]?> ForwardUdpAsync(byte[] query, string upstreamIp, CancellationToken ct)
    {
        if (!IPAddress.TryParse(upstreamIp, out var ip)) return null;
        try
        {
            using var client = new UdpClient();
            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeoutCts.CancelAfter(3000);
            await client.SendAsync(query, query.Length, new IPEndPoint(ip, 53));
            var result = await client.ReceiveAsync(timeoutCts.Token);
            return result.Buffer;
        }
        catch
        {
            return null;
        }
    }

    public static string? ParseQueryDomain(byte[] packet)
    {
        if (packet.Length < 13) return null;
        int pos = 12;
        var sb = new StringBuilder();
        while (pos < packet.Length)
        {
            byte len = packet[pos++];
            if (len == 0) break;
            if ((len & 0xC0) != 0 || pos + len > packet.Length) return null;
            if (sb.Length > 0) sb.Append('.');
            sb.Append(Encoding.ASCII.GetString(packet, pos, len));
            pos += len;
        }
        return sb.Length > 0 ? sb.ToString().ToLowerInvariant() : null;
    }

    public static byte[] BuildNxDomainResponse(byte[] query)
    {
        byte[] resp = new byte[query.Length];
        Buffer.BlockCopy(query, 0, resp, 0, query.Length);

        // Set QR = 1 (Response), preserve RD (bit 0 of byte 2), clear Z, set RA = 1, RCODE = 3 (NXDOMAIN)
        resp[2] = (byte)((query[2] & 0x01) | 0x80);
        resp[3] = 0x83; // RA=1, RCODE=3 (NXDOMAIN)
        // ANCOUNT = 0, NSCOUNT = 0, ARCOUNT = 0
        resp[6] = 0; resp[7] = 0;
        resp[8] = 0; resp[9] = 0;
        resp[10] = 0; resp[11] = 0;
        return resp;
    }

    private static async Task<int> ReadExactAsync(NetworkStream stream, byte[] buffer, int count, CancellationToken ct)
    {
        int total = 0;
        while (total < count)
        {
            int read = await stream.ReadAsync(buffer.AsMemory(total, count - total), ct);
            if (read == 0) break;
            total += read;
        }
        return total;
    }

    public void Dispose() => Stop();
}
