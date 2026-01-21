using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;

namespace Kiritsuu.Utils;

/// <summary>
/// Socket 工厂 - 创建支持多 worker 的 Socket
/// </summary>
public static class SocketFactory
{
    // Linux SO_REUSEPORT 选项值
    private const int SO_REUSEPORT = 15;

    // Socket option level
    private const int SOL_SOCKET = 1;

    // 默认缓冲区大小 (256KB - 低内存设备友好)
    private const int DefaultBufferSize = 256 * 1024;

    // 缓存的系统最大缓冲区大小
    private static readonly Lazy<int> _maxReceiveBuffer = new(GetSystemMaxReceiveBuffer);
    private static readonly Lazy<int> _maxSendBuffer = new(GetSystemMaxSendBuffer);

    /// <summary>
    /// 获取系统最大接收缓冲区大小
    /// </summary>
    public static int MaxReceiveBufferSize => _maxReceiveBuffer.Value;

    /// <summary>
    /// 获取系统最大发送缓冲区大小
    /// </summary>
    public static int MaxSendBufferSize => _maxSendBuffer.Value;

    /// <summary>
    /// 从 /proc/sys/net/core/rmem_max 读取系统最大接收缓冲区
    /// </summary>
    private static int GetSystemMaxReceiveBuffer()
    {
        return ReadProcValue("/proc/sys/net/core/rmem_max", DefaultBufferSize);
    }

    /// <summary>
    /// 从 /proc/sys/net/core/wmem_max 读取系统最大发送缓冲区
    /// </summary>
    private static int GetSystemMaxSendBuffer()
    {
        return ReadProcValue("/proc/sys/net/core/wmem_max", DefaultBufferSize);
    }

    /// <summary>
    /// 读取 /proc 文件中的整数值
    /// </summary>
    private static int ReadProcValue(string path, int defaultValue)
    {
        try
        {
            if (!RuntimeInformation.IsOSPlatform(OSPlatform.Linux))
                return defaultValue;

            if (!File.Exists(path))
                return defaultValue;

            var content = File.ReadAllText(path).Trim();
            if (int.TryParse(content, out var value))
                return value;
        }
        catch
        {
            // 忽略读取错误
        }

        return defaultValue;
    }

    /// <summary>
    /// 获取可用的 CPU 核心数
    /// </summary>
    public static int GetWorkerCount()
    {
        return Math.Max(1, Environment.ProcessorCount);
    }

    /// <summary>
    /// 创建支持 SO_REUSEPORT 的 TCP 监听 Socket
    /// 允许多个 worker 绑定同一端口实现负载均衡
    /// </summary>
    public static Socket CreateTcpListenerSocket(IPEndPoint endPoint, bool reusePort = true)
    {
        var socket = new Socket(endPoint.AddressFamily, SocketType.Stream, ProtocolType.Tcp);

        try
        {
            // SO_REUSEADDR - 允许快速重新绑定
            socket.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);

            // SO_REUSEPORT - Linux 特有，允许多个进程/线程绑定同一端口
            if (reusePort && RuntimeInformation.IsOSPlatform(OSPlatform.Linux))
            {
                try
                {
                    socket.SetRawSocketOption(SOL_SOCKET, SO_REUSEPORT, BitConverter.GetBytes(1));
                }
                catch
                {
                    // 忽略不支持的情况
                }
            }

            socket.Bind(endPoint);
            socket.Listen(512); // 增大 backlog

            return socket;
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }

    /// <summary>
    /// 创建支持 SO_REUSEPORT 的 UDP Socket
    /// 允许多个 worker 绑定同一端口实现负载均衡
    /// </summary>
    public static Socket CreateUdpSocket(IPEndPoint endPoint, bool reusePort = true)
    {
        var socket = new Socket(endPoint.AddressFamily, SocketType.Dgram, ProtocolType.Udp);

        try
        {
            // SO_REUSEADDR
            socket.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);

            // SO_REUSEPORT - Linux 特有
            if (reusePort && RuntimeInformation.IsOSPlatform(OSPlatform.Linux))
            {
                try
                {
                    socket.SetRawSocketOption(SOL_SOCKET, SO_REUSEPORT, BitConverter.GetBytes(1));
                }
                catch
                {
                    // 忽略不支持的情况
                }
            }

            // 使用系统最大缓冲区（低内存设备友好）
            socket.ReceiveBufferSize = MaxReceiveBufferSize;
            socket.SendBufferSize = MaxSendBufferSize;

            socket.Blocking = false;
            socket.Bind(endPoint);

            return socket;
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }
}
