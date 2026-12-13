using CrosopideBlocker.Core.Models;
using CrosopideBlocker.Service;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;

var builder = Host.CreateApplicationBuilder(args);
builder.Services.AddWindowsService(options =>
{
    options.ServiceName = AppConstants.ServiceName;
});
builder.Services.AddHostedService<ProtectionWorker>();

var host = builder.Build();
host.Run();
