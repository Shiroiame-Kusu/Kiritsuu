using System.Net;
using System.Runtime.InteropServices;
using Kiritsuu.Client;
using Kiritsuu.Diagnostics;
using Kiritsuu.RawTunnel;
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
        var workerCount = config.Workers <= 0 ? SocketFactory.GetWorkerCount() : config.Workers;
        
        // 启用 FEC 时强制使用单线程，避免多 worker 导致的乱序问题
        if (config.FecDataShards > 0 && workerCount > 1)
        {
            Log.Info($"FEC enabled, forcing single worker (was {workerCount})");
            workerCount = 1;
        }
        
        var psk = string.IsNullOrEmpty(config.Password) ? null : Auth.PskAuth.DeriveKey(config.Password);

        using var server = new RawTunnelServer(
            localRawAddress,
            listenPort,
            targetEndPoint,
            config.FecDataShards,
            TimeSpan.FromSeconds(config.SessionTimeout),
            workerCount,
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
        var workerCount = config.Workers <= 0 ? SocketFactory.GetWorkerCount() : config.Workers;
        
        // 启用 FEC 时强制使用单线程，避免多 worker 导致的乱序问题
        if (config.FecDataShards > 0 && workerCount > 1)
        {
            Log.Info($"FEC enabled, forcing single worker (was {workerCount})");
            workerCount = 1;
        }
        
        var psk = string.IsNullOrEmpty(config.Password) ? null : Auth.PskAuth.DeriveKey(config.Password);

        using var client = new RawTunnelClient(
            localUdpEndPoint,
            serverRawEndPoint,
            localRawAddress,
            localRawPort,
            config.FecDataShards,
            TimeSpan.FromSeconds(config.SessionTimeout),
            TimeSpan.FromSeconds(config.HandshakeTimeout),
            workerCount,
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
                    config.FecDataShards = int.Parse(args[++i]);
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

                case "--no-mtu-probe":
                    config.EnableMtuProbe = false;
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

        return config;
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
                --fec <N>                 FEC data shards (default: 10, meaning 10+1 FEC)
                                          Every N data packets generates 1 parity packet
                --local-raw-addr <addr>   Local raw socket bind address (default: 0.0.0.0)
                --local-raw-port <port>   Local raw socket source port (client only, default: random)
                --raw-listen-port <port>  Raw socket listen port (server only, default: same as -l)
                --handshake-timeout <sec> Fake TCP handshake timeout (default: 10)
                --no-mtu-probe            Disable MTU path discovery (use default 1352 bytes payload)
                -p, --password <pass>     PSK password for authentication (optional)
                                          Both client and server must use the same password

                -h, --help                Show this help message
                -v, --version             Show version

            EXAMPLES:
                # Raw mode (default): Start server with FEC (10+1)
                sudo kiritsuu -s -l 0.0.0.0:9000 -t 127.0.0.1:1194

                # Raw mode (default): Start client with FEC (10+1)
                sudo kiritsuu -c -l 0.0.0.0:1194 -r server.example.com:9000

                # TCP mode: Start server with auto workers
                kiritsuu -s --tcp -l 0.0.0.0:9000 -t 127.0.0.1:1194 -w auto

                # TCP mode: Start client
                kiritsuu -c --tcp -l 0.0.0.0:1194 -r server.example.com:9000 -w auto

                # Custom FEC shards (5+1 = 20% redundancy)
                sudo kiritsuu -s -l 0.0.0.0:9000 -t 127.0.0.1:1194 --fec 5

            TOPOLOGY (Raw mode, default):
                [UDP Client] <-> [Kiritsuu Client (UDP)] <-FakeTCP+FEC-> [Kiritsuu Server] <-> [UDP Server]
                                                          (Raw Socket)

            TOPOLOGY (TCP mode):
                [UDP Client] <-> [Kiritsuu Client (UDP)] <-TCP-> [Kiritsuu Server] <-> [UDP Server]

            RAW MODE NOTES:
                - Requires root privileges for raw sockets
                - Uses fake TCP packets to bypass firewalls and NAT
                - FEC provides forward error correction (recover lost packets)
                - No TCP congestion control = lower latency under packet loss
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
            Log.Info($"FEC: {config.FecDataShards}+1 (recovery rate: {100.0 / (config.FecDataShards + 1):F1}%)");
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
        public int FecDataShards { get; set; } = 10;
        public string? LocalRawAddress { get; set; }
        public ushort LocalRawPort { get; set; }
        public ushort RawListenPort { get; set; }
        public int HandshakeTimeout { get; set; } = 10;
        public bool EnableMtuProbe { get; set; } = true; // 默认启用 MTU 探测
        public string? Password { get; set; }  // PSK 密码，为 null 时不启用认证
    }
}
