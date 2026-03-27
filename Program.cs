using System.Net;
using System.Runtime.InteropServices;
using Kiritsuu.Client;
using Kiritsuu.Diagnostics;
using Kiritsuu.RawTunnel;
using Kiritsuu.RawTunnel.V2;
using Kiritsuu.Server;
using Kiritsuu.Utils;

namespace Kiritsuu;

internal static class Kiritsuu
{
    private const string Version = "1.0.0";

    private static async Task<int> Main(string[] args)
    {
        if (args.Length == 0 || args[0] is "-h" or "--help")
        {
            PrintHelp();
            return 0;
        }

        if (args[0] is "-v" or "--version")
        {
            Console.WriteLine($"Kiritsuu v{Version}");
            return 0;
        }

        var config = ParseArgs(args);
        if (config == null)
        {
            Log.Error("Invalid arguments.");
            PrintHelp();
            return 1;
        }

        // Raw 模式需要 Linux 和 root 权限
        if (config.UseRawMode)
        {
            if (!RuntimeInformation.IsOSPlatform(OSPlatform.Linux))
            {
                Log.Error("Raw mode is only supported on Linux.");
                return 1;
            }

            // 检查是否有 root 权限
            if (Environment.GetEnvironmentVariable("USER") != "root" && 
                Environment.GetEnvironmentVariable("EUID") != "0")
            {
                Log.Warning("Raw mode may require root privileges for raw sockets.");
            }
        }

        using var cts = new CancellationTokenSource();
        Console.CancelKeyPress += (_, e) =>
        {
            e.Cancel = true;
            Log.Warning("Shutting down...");
            cts.Cancel();
        };

        // 输出启动信息
        PrintStartupInfo(config);

        try
        {
            if (config.UseRawMode)
            {
                // Raw Tunnel 模式
                if (config.IsServer)
                {
                    await RunRawServerAsync(config, cts.Token);
                }
                else
                {
                    await RunRawClientAsync(config, cts.Token);
                }
            }
            else
            {
                // 普通 TCP 模式
                if (config.IsServer)
                {
                    await RunServerAsync(config, cts.Token);
                }
                else
                {
                    await RunClientAsync(config, cts.Token);
                }
            }
        }
        catch (OperationCanceledException)
        {
            Log.Info("Shutdown complete.");
        }
        catch (Exception ex)
        {
            Log.Error($"Fatal error: {ex.Message}");
            return 1;
        }

        return 0;
    }

    private static async Task RunServerAsync(Config config, CancellationToken ct)
    {
        var listenEndPoint = ParseEndPoint(config.Listen!);
        var targetEndPoint = ParseEndPoint(config.Target!);

        // 计算实际 worker 数量（0 = auto）
        var workerCount = config.Workers <= 0 ? SocketFactory.GetWorkerCount() : config.Workers;

        if (workerCount > 1)
        {
            // 多 worker 模式
            using var server = new MultiWorkerTunnelServer(
                listenEndPoint,
                targetEndPoint,
                TimeSpan.FromSeconds(config.SessionTimeout),
                workerCount
            );
            await server.StartAsync(ct);
        }
        else
        {
            // 单 worker 模式（兼容性更好）
            using var server = new TunnelServer(
                listenEndPoint,
                targetEndPoint,
                TimeSpan.FromSeconds(config.SessionTimeout),
                TimeSpan.FromSeconds(config.HeartbeatInterval)
            );
            await server.StartAsync(ct);
        }
    }

    private static async Task RunClientAsync(Config config, CancellationToken ct)
    {
        var localUdpEndPoint = ParseEndPoint(config.Listen!);
        var serverTcpEndPoint = ParseEndPoint(config.ServerAddress!);

        // 计算实际 worker 数量（0 = auto）
        var workerCount = config.Workers <= 0 ? SocketFactory.GetWorkerCount() : config.Workers;

        if (workerCount > 1)
        {
            // 多 worker 模式
            using var client = new MultiWorkerTunnelClient(
                localUdpEndPoint,
                serverTcpEndPoint,
                TimeSpan.FromSeconds(config.SessionTimeout),
                TimeSpan.FromSeconds(config.HeartbeatInterval),
                TimeSpan.FromSeconds(config.ReconnectInterval),
                workerCount
            );
            await client.StartAsync(ct);
        }
        else
        {
            // 单 worker 模式
            using var client = new TunnelClient(
                localUdpEndPoint,
                serverTcpEndPoint,
                TimeSpan.FromSeconds(config.SessionTimeout),
                TimeSpan.FromSeconds(config.HeartbeatInterval),
                TimeSpan.FromSeconds(config.ReconnectInterval)
            );
            await client.StartAsync(ct);
        }
    }

    private static async Task RunRawServerAsync(Config config, CancellationToken ct)
    {
        var targetEndPoint = ParseEndPoint(config.Target!);
        var localRawAddress = ParseAddress(config.LocalRawAddress ?? "0.0.0.0");
        var listenPort = config.RawListenPort > 0 ? config.RawListenPort : ParsePort(config.Listen!);
        var psk = string.IsNullOrEmpty(config.Password) ? null : Auth.PskAuth.DeriveKey(config.Password);

        using var server = new RawTunnelServer(
            localRawAddress,
            listenPort,
            targetEndPoint,
            config.FecMode,
            config.OrderPolicy,
            TimeSpan.FromSeconds(config.SessionTimeout),
            config.ReorderWindowMs,
            config.BatchMicroseconds,
            config.Persona,
            psk: psk
        );

        await server.StartAsync(ct);
    }

    private static async Task RunRawClientAsync(Config config, CancellationToken ct)
    {
        var localUdpEndPoint = ParseEndPoint(config.Listen!);
        var serverRawEndPoint = ParseEndPoint(config.ServerAddress!);
        var localRawAddress = ParseAddress(config.LocalRawAddress ?? "0.0.0.0");
        var localRawPort = config.LocalRawPort > 0 ? config.LocalRawPort : (ushort)(30000 + Random.Shared.Next(1000));
        var psk = string.IsNullOrEmpty(config.Password) ? null : Auth.PskAuth.DeriveKey(config.Password);

        using var client = new RawTunnelClient(
            localUdpEndPoint,
            serverRawEndPoint,
            localRawAddress,
            localRawPort,
            config.FecMode,
            config.OrderPolicy,
            TimeSpan.FromSeconds(config.SessionTimeout),
            TimeSpan.FromSeconds(config.HandshakeTimeout),
            config.ReorderWindowMs,
            config.BatchMicroseconds,
            config.Persona,
            config.EnableMtuProbe,
            psk
        );

        await client.StartAsync(ct);
    }

    private static IPAddress ParseAddress(string address)
    {
        if (address == "0.0.0.0" || string.IsNullOrEmpty(address))
            return IPAddress.Any;

        if (address == "::")
            return IPAddress.IPv6Any;

        if (IPAddress.TryParse(address, out var ip))
            return ip;

        // DNS 解析
        var addresses = Dns.GetHostAddresses(address);
        if (addresses.Length == 0)
            throw new ArgumentException($"Cannot resolve host: {address}");

        return addresses[0];
    }

    private static ushort ParsePort(string endpoint)
    {
        var lastColon = endpoint.LastIndexOf(':');
        if (lastColon < 0)
            throw new ArgumentException($"Invalid endpoint format: {endpoint}");

        return ushort.Parse(endpoint[(lastColon + 1)..]);
    }

    private static Config? ParseArgs(string[] args)
    {
        var config = new Config();
        var rawOverrides = RawConfigOverride.None;

        for (var i = 0; i < args.Length; i++)
        {
            var arg = args[i];

            switch (arg)
            {
                case "-s" or "--server":
                    config.IsServer = true;
                    break;

                case "-c" or "--client":
                    config.IsServer = false;
                    break;

                case "-l" or "--listen":
                    if (i + 1 >= args.Length) return null;
                    config.Listen = args[++i];
                    break;

                case "-t" or "--target":
                    if (i + 1 >= args.Length) return null;
                    config.Target = args[++i];
                    break;

                case "-r" or "--remote":
                    if (i + 1 >= args.Length) return null;
                    config.ServerAddress = args[++i];
                    break;

                case "--session-timeout":
                    if (i + 1 >= args.Length) return null;
                    config.SessionTimeout = int.Parse(args[++i]);
                    break;

                case "--heartbeat":
                    if (i + 1 >= args.Length) return null;
                    config.HeartbeatInterval = int.Parse(args[++i]);
                    break;

                case "--reconnect":
                    if (i + 1 >= args.Length) return null;
                    config.ReconnectInterval = int.Parse(args[++i]);
                    break;

                case "-w" or "--workers":
                    if (i + 1 >= args.Length) return null;
                    var workerArg = args[++i];
                    config.Workers = workerArg.ToLower() == "auto"
                        ? SocketFactory.GetWorkerCount()
                        : int.Parse(workerArg);
                    break;

                case "--tcp":
                    config.UseRawMode = false;
                    break;

                case "--fec":
                    if (i + 1 >= args.Length) return null;
                    config.FecMode = ParseFecMode(args[++i]);
                    rawOverrides |= RawConfigOverride.FecMode;
                    break;

                case "--local-raw-addr":
                    if (i + 1 >= args.Length) return null;
                    config.LocalRawAddress = args[++i];
                    break;

                case "--local-raw-port":
                    if (i + 1 >= args.Length) return null;
                    config.LocalRawPort = ushort.Parse(args[++i]);
                    break;

                case "--raw-listen-port":
                    if (i + 1 >= args.Length) return null;
                    config.RawListenPort = ushort.Parse(args[++i]);
                    break;

                case "--handshake-timeout":
                    if (i + 1 >= args.Length) return null;
                    config.HandshakeTimeout = int.Parse(args[++i]);
                    break;

                case "--persona":
                    if (i + 1 >= args.Length) return null;
                    config.Persona = args[++i];
                    rawOverrides |= RawConfigOverride.Persona;
                    break;

                case "--profile" or "--preset":
                    if (i + 1 >= args.Length) return null;
                    config.RawProfileName = args[++i];
                    break;

                case "--order-policy":
                    if (i + 1 >= args.Length) return null;
                    config.OrderPolicy = ParseOrderPolicy(args[++i]);
                    rawOverrides |= RawConfigOverride.OrderPolicy;
                    break;

                case "--reorder-window-ms":
                    if (i + 1 >= args.Length) return null;
                    config.ReorderWindowMs = int.Parse(args[++i]);
                    rawOverrides |= RawConfigOverride.ReorderWindow;
                    break;

                case "--batch-us":
                    if (i + 1 >= args.Length) return null;
                    config.BatchMicroseconds = int.Parse(args[++i]);
                    rawOverrides |= RawConfigOverride.Batch;
                    break;

                case "--mtu-probe":
                    config.EnableMtuProbe = true;
                    rawOverrides |= RawConfigOverride.MtuProbe;
                    break;

                case "--no-mtu-probe":
                    config.EnableMtuProbe = false;
                    rawOverrides |= RawConfigOverride.MtuProbe;
                    break;

                case "-p" or "--password":
                    if (i + 1 >= args.Length) return null;
                    config.Password = args[++i];
                    break;
            }
        }

        // 验证必要参数
        if (config.Listen == null)
            return null;

        if (config.IsServer && config.Target == null)
            return null;

        if (!config.IsServer && config.ServerAddress == null)
            return null;

        ApplyRawPreset(config, rawOverrides);
        return config;
    }

    private static RawFecMode ParseFecMode(string value)
    {
        if (string.Equals(value, "off", StringComparison.OrdinalIgnoreCase))
            return RawFecMode.Off;

        if (string.Equals(value, "auto", StringComparison.OrdinalIgnoreCase))
            return RawFecMode.Auto;

        if (value.StartsWith("fixed:", StringComparison.OrdinalIgnoreCase))
            return RawFecMode.Fixed(int.Parse(value["fixed:".Length..]));

        if (int.TryParse(value, out var legacyFixed))
            return RawFecMode.Fixed(legacyFixed);

        throw new ArgumentException($"Invalid --fec value: {value}");
    }

    private static RawOrderPolicy ParseOrderPolicy(string value)
    {
        if (string.Equals(value, "reorder", StringComparison.OrdinalIgnoreCase))
            return RawOrderPolicy.Reorder;

        if (string.Equals(value, "drop-late", StringComparison.OrdinalIgnoreCase))
            return RawOrderPolicy.DropLate;

        if (string.Equals(value, "pass-through", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(value, "passthrough", StringComparison.OrdinalIgnoreCase))
            return RawOrderPolicy.PassThrough;

        throw new ArgumentException($"Invalid --order-policy value: {value}");
    }

    private static void ApplyRawPreset(Config config, RawConfigOverride overrides)
    {
        if (!RawModePresetCatalog.TryGet(config.RawProfileName, out var preset))
            throw new ArgumentException($"Invalid --profile value: {config.RawProfileName}");

        config.RawProfileName = preset.Name;

        if (!overrides.HasFlag(RawConfigOverride.Persona))
            config.Persona = preset.Persona;

        if (!overrides.HasFlag(RawConfigOverride.FecMode))
            config.FecMode = preset.FecMode;

        if (!overrides.HasFlag(RawConfigOverride.OrderPolicy))
            config.OrderPolicy = preset.OrderPolicy;

        if (!overrides.HasFlag(RawConfigOverride.ReorderWindow))
            config.ReorderWindowMs = preset.ReorderWindowMs;

        if (!overrides.HasFlag(RawConfigOverride.Batch))
            config.BatchMicroseconds = preset.BatchMicroseconds;

        if (!overrides.HasFlag(RawConfigOverride.MtuProbe))
            config.EnableMtuProbe = preset.EnableMtuProbe;
    }

    private static IPEndPoint ParseEndPoint(string address)
    {
        // 处理 IPv6 格式 [host]:port
        int lastColon;
        string host;
        int port;

        if (address.StartsWith('['))
        {
            // IPv6 格式: [::1]:8080
            var closeBracket = address.IndexOf(']');
            if (closeBracket < 0 || closeBracket + 2 >= address.Length || address[closeBracket + 1] != ':')
                throw new ArgumentException($"Invalid IPv6 endpoint format: {address}");

            host = address[1..closeBracket];
            port = int.Parse(address[(closeBracket + 2)..]);
        }
        else
        {
            // IPv4 格式或主机名: host:port
            lastColon = address.LastIndexOf(':');
            if (lastColon < 0)
                throw new ArgumentException($"Invalid endpoint format: {address}");

            host = address[..lastColon];
            port = int.Parse(address[(lastColon + 1)..]);
        }

        if (host == "0.0.0.0" || string.IsNullOrEmpty(host))
            return new IPEndPoint(IPAddress.Any, port);

        if (host == "::")
            return new IPEndPoint(IPAddress.IPv6Any, port);

        if (IPAddress.TryParse(host, out var ip))
            return new IPEndPoint(ip, port);

        // DNS 解析
        var addresses = Dns.GetHostAddresses(host);
        if (addresses.Length == 0)
            throw new ArgumentException($"Cannot resolve host: {host}");

        return new IPEndPoint(addresses[0], port);
    }

    private static void PrintHelp()
    {
        var cpuCount = SocketFactory.GetWorkerCount();
        Console.WriteLine($"""
            Kiritsuu v{Version} - UDP over TCP Tunnel (Native AOT)

            USAGE:
                Server mode (Raw + FEC, default):
                    kiritsuu -s -l 0.0.0.0:9000 -t <target_udp:port>

                Client mode (Raw + FEC, default):
                    kiritsuu -c -l <local_udp:port> -r <server_addr:port>

                Server mode (TCP fallback):
                    kiritsuu -s --tcp -l <listen_addr:port> -t <target_udp:port>

                Client mode (TCP fallback):
                    kiritsuu -c --tcp -l <local_udp:port> -r <server_tcp:port>

            OPTIONS:
                -s, --server              Run in server mode
                -c, --client              Run in client mode
                -l, --listen <addr:port>  Listen address
                                          Server: TCP/Raw listen address
                                          Client: Local UDP listen address
                -t, --target <addr:port>  Target UDP address (server mode only)
                -r, --remote <addr:port>  Remote server TCP/Raw address (client mode only)

                -w, --workers <N|auto>    Number of workers (default: auto = {cpuCount} cores)
                                          Use SO_REUSEPORT for multi-core load balancing (Linux)

                --session-timeout <sec>   Session timeout in seconds (default: 300)
                --heartbeat <sec>         Heartbeat interval in seconds (default: 30)
                --reconnect <sec>         Reconnect interval in seconds (default: 5, client only)

            MODE OPTIONS:
                --tcp                     Use TCP tunnel mode (fallback, disables raw+FEC)
                                          Default is Raw+FEC mode on Linux with root

            RAW TUNNEL OPTIONS (Linux only, requires root, default mode):
                --profile, --preset <n>   Built-in raw tuning preset (default: balanced)
                                          balanced / min-latency / loss-tolerant / bulk
                --persona <name>          Fake TCP persona (default: linux)
                --fec <off|auto|fixed:N>  Raw v2 FEC mode (preset default applies)
                                          auto adapts between 12+1 / 8+1 / 6+1
                --order-policy <name>     Payload delivery policy: reorder / drop-late / pass-through
                --local-raw-addr <addr>   Local raw socket bind address (default: 0.0.0.0)
                --local-raw-port <port>   Local raw socket source port (client only, default: random)
                --raw-listen-port <port>  Raw socket listen port (server only, default: same as -l)
                --handshake-timeout <sec> Fake TCP handshake timeout (default: 10)
                --reorder-window-ms <n>   Reorder hold window in milliseconds (preset default applies)
                --batch-us <n>            Datagram batch flush interval in microseconds (preset default applies)
                --mtu-probe               Enable MTU path discovery
                --no-mtu-probe            Disable MTU path discovery (use default 1352 bytes payload)
                -p, --password <pass>     PSK password for authentication (optional)
                                          Mixed into connId derivation when enabled

                -h, --help                Show this help message
                -v, --version             Show version

            EXAMPLES:
                # Raw mode (default): Start server with adaptive FEC
                sudo kiritsuu -s -l 0.0.0.0:9000 -t 127.0.0.1:1194

                # Raw mode (default): Start client with Linux persona
                sudo kiritsuu -c -l 0.0.0.0:1194 -r server.example.com:9000

                # Raw mode: minimum latency preset
                sudo kiritsuu -c -l 0.0.0.0:1194 -r server.example.com:9000 --profile min-latency

                # TCP mode: Start server with auto workers
                kiritsuu -s --tcp -l 0.0.0.0:9000 -t 127.0.0.1:1194 -w auto

                # TCP mode: Start client
                kiritsuu -c --tcp -l 0.0.0.0:1194 -r server.example.com:9000 -w auto

                # Fixed FEC profile (8+1)
                sudo kiritsuu -s -l 0.0.0.0:9000 -t 127.0.0.1:1194 --fec fixed:8

            TOPOLOGY (Raw mode, default):
                [UDP Client] <-> [Kiritsuu Client (UDP)] <-FakeTCP persona + RawTransport v2-> [Kiritsuu Server] <-> [UDP Server]
                                                          (Raw Socket, ack bits, batching, FEC)

            TOPOLOGY (TCP mode):
                [UDP Client] <-> [Kiritsuu Client (UDP)] <-TCP-> [Kiritsuu Server] <-> [UDP Server]

            RAW MODE NOTES:
                - Requires root privileges for raw sockets
                - Uses Linux-like fake TCP persona for outer packet camouflage
                - Inner RawTransport v2 handles connId, ack bits, batching and FEC
                - FEC provides forward error correction without TCP retransmission
                - BPF filter is used for efficient kernel-level packet filtering
            """);
    }

    private static void PrintStartupInfo(Config config)
    {
        var workerCount = config.Workers <= 0 ? SocketFactory.GetWorkerCount() : config.Workers;
        var mode = config.IsServer ? "Server" : "Client";
        var tunnelMode = config.UseRawMode ? "Raw+FEC" : "TCP";
        var authStatus = string.IsNullOrEmpty(config.Password) ? "disabled" : "enabled (PSK)";

        Log.Info($"Kiritsuu v{Version} - {mode} Mode ({tunnelMode})");
        Log.Info($"Workers: {workerCount}, CPU cores: {Environment.ProcessorCount}");
        Log.Info($"Socket buffer: recv={FormatBytes(SocketFactory.MaxReceiveBufferSize)}, send={FormatBytes(SocketFactory.MaxSendBufferSize)}");
        Log.Info($"Authentication: {authStatus}");

        if (config.UseRawMode)
        {
            Log.Info($"Profile: {config.RawProfileName}, Persona: {config.Persona}, FEC: {FormatFecMode(config.FecMode)}, Order={FormatOrderPolicy(config.OrderPolicy)}, Reorder={config.ReorderWindowMs}ms, Batch={config.BatchMicroseconds}us, MTU Probe={(config.EnableMtuProbe ? "on" : "off")}");
        }

        Log.Debug($"Session timeout: {config.SessionTimeout}s, Heartbeat: {config.HeartbeatInterval}s");
    }

    private static string FormatBytes(long bytes)
    {
        return bytes switch
        {
            >= 1024 * 1024 => $"{bytes / (1024 * 1024)}MB",
            >= 1024 => $"{bytes / 1024}KB",
            _ => $"{bytes}B"
        };
    }

    private static string FormatFecMode(RawFecMode mode)
    {
        return mode.Kind switch
        {
            RawFecModeKind.Off => "off",
            RawFecModeKind.Fixed => $"fixed:{mode.FixedDataShards}",
            _ => "auto"
        };
    }

    private static string FormatOrderPolicy(RawOrderPolicy policy)
    {
        return policy switch
        {
            RawOrderPolicy.DropLate => "drop-late",
            RawOrderPolicy.PassThrough => "pass-through",
            _ => "reorder"
        };
    }

    private sealed class Config
    {
        public bool IsServer { get; set; }
        public string? Listen { get; set; }
        public string? Target { get; set; }
        public string? ServerAddress { get; set; }
        public int SessionTimeout { get; set; } = 300;
        public int HeartbeatInterval { get; set; } = 30;
        public int ReconnectInterval { get; set; } = 5;
        public int Workers { get; set; } = 0; // 0 = auto

        // Raw Tunnel 选项
        public bool UseRawMode { get; set; } = true; // 默认使用 Raw 模式
        public string RawProfileName { get; set; } = RawModePresetCatalog.Default.Name;
        public RawFecMode FecMode { get; set; } = RawModePresetCatalog.Default.FecMode;
        public string? LocalRawAddress { get; set; }
        public ushort LocalRawPort { get; set; }
        public ushort RawListenPort { get; set; }
        public int HandshakeTimeout { get; set; } = 10;
        public string Persona { get; set; } = RawModePresetCatalog.Default.Persona;
        public RawOrderPolicy OrderPolicy { get; set; } = RawModePresetCatalog.Default.OrderPolicy;
        public int ReorderWindowMs { get; set; } = RawModePresetCatalog.Default.ReorderWindowMs;
        public int BatchMicroseconds { get; set; } = RawModePresetCatalog.Default.BatchMicroseconds;
        public bool EnableMtuProbe { get; set; } = RawModePresetCatalog.Default.EnableMtuProbe;
        public string? Password { get; set; }  // PSK 密码，为 null 时不启用认证
    }

    [Flags]
    private enum RawConfigOverride
    {
        None = 0,
        Persona = 1 << 0,
        FecMode = 1 << 1,
        OrderPolicy = 1 << 2,
        ReorderWindow = 1 << 3,
        Batch = 1 << 4,
        MtuProbe = 1 << 5
    }
}
