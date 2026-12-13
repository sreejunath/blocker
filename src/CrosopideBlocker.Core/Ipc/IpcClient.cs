using System;
using System.IO;
using System.IO.Pipes;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using CrosopideBlocker.Core.Models;

namespace CrosopideBlocker.Core.Ipc;

public static class IpcClient
{
    public static async Task<IpcResponse?> SendAsync(IpcRequest request, int timeoutMs = 4000)
    {
        try
        {
            using var client = new NamedPipeClientStream(".", AppConstants.PipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
            await client.ConnectAsync(timeoutMs);

            string json = JsonSerializer.Serialize(request);
            byte[] payload = Encoding.UTF8.GetBytes(json + "\n");
            await client.WriteAsync(payload);
            await client.FlushAsync();

            using var reader = new StreamReader(client, Encoding.UTF8, leaveOpen: true);
            string? line = await reader.ReadLineAsync();
            if (string.IsNullOrWhiteSpace(line)) return null;

            return JsonSerializer.Deserialize<IpcResponse>(line);
        }
        catch
        {
            return null;
        }
    }
}
