using System;
using CrosopideBlocker.Core.Models;

namespace CrosopideBlocker.Core.Ipc;

public enum IpcCommand
{
    Authenticate = 1,
    GetStatus = 2,
    StartBlocking = 3,
    StopBlocking = 4,
    TestGateway = 5,
    Ping = 6
}

public sealed class IpcRequest
{
    public IpcCommand Command { get; set; }
    public string SessionToken { get; set; } = string.Empty;
    public string Password { get; set; } = string.Empty;
    public bool DeviceBlockingEnabled { get; set; }
    public bool NetworkBlockingEnabled { get; set; }
    public string GatewayUrl { get; set; } = string.Empty;
    public string GatewayToken { get; set; } = string.Empty;
}

public sealed class IpcResponse
{
    public bool Success { get; set; }
    public string Message { get; set; } = string.Empty;
    public string SessionToken { get; set; } = string.Empty;
    public bool RequiresElevation { get; set; }
    public SecurityStatus? Status { get; set; }
}
