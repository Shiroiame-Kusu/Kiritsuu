using System.Net;
using System.Runtime.InteropServices;
using Kiritsuu.Diagnostics;

namespace Kiritsuu.RawTunnel.Raw;

/// <summary>
/// BPF (Berkeley Packet Filter) 过滤器
/// 用于在内核层面过滤 TCP 包，减少用户态处理开销
/// </summary>
public static class BpfFilter
{
    // Linux socket 选项
    private const int SOL_SOCKET = 1;
    private const int SO_ATTACH_FILTER = 26;
    private const int SO_DETACH_FILTER = 27;

    // BPF 操作码
    private const ushort BPF_LD = 0x00;
    private const ushort BPF_LDX = 0x01;
    private const ushort BPF_ST = 0x02;
    private const ushort BPF_STX = 0x03;
    private const ushort BPF_ALU = 0x04;
    private const ushort BPF_JMP = 0x05;
    private const ushort BPF_RET = 0x06;
    private const ushort BPF_MISC = 0x07;

    // BPF 大小修饰符
    private const ushort BPF_W = 0x00;  // word (4 bytes)
    private const ushort BPF_H = 0x08;  // half-word (2 bytes)
    private const ushort BPF_B = 0x10;  // byte

    // BPF 模式修饰符
    private const ushort BPF_IMM = 0x00;
    private const ushort BPF_ABS = 0x20;
    private const ushort BPF_IND = 0x40;
    private const ushort BPF_MEM = 0x60;
    private const ushort BPF_LEN = 0x80;
    private const ushort BPF_MSH = 0xa0;

    // BPF 跳转修饰符
    private const ushort BPF_JA = 0x00;
    private const ushort BPF_JEQ = 0x10;
    private const ushort BPF_JGT = 0x20;
    private const ushort BPF_JGE = 0x30;
    private const ushort BPF_JSET = 0x40;

    // BPF 返回值
    private const ushort BPF_K = 0x00;
    private const ushort BPF_X = 0x08;
    private const ushort BPF_A = 0x10;

    // IP 头偏移
    private const int IP_PROTO_OFFSET = 9;
    private const int IP_SRC_OFFSET = 12;
    private const int IP_DST_OFFSET = 16;

    // TCP 头偏移（相对于 IP 头之后）
    private const int TCP_SRCPORT_OFFSET = 0;
    private const int TCP_DSTPORT_OFFSET = 2;

    /// <summary>
    /// BPF 指令结构
    /// </summary>
    [StructLayout(LayoutKind.Sequential)]
    private struct SockFilterInsn
    {
        public ushort Code;
        public byte Jt;   // jump true
        public byte Jf;   // jump false
        public uint K;    // 常量

        public SockFilterInsn(ushort code, byte jt, byte jf, uint k)
        {
            Code = code;
            Jt = jt;
            Jf = jf;
            K = k;
        }
    }

    /// <summary>
    /// BPF 程序结构
    /// </summary>
    [StructLayout(LayoutKind.Sequential)]
    private struct SockFprog
    {
        public ushort Len;
        public IntPtr Filter;
    }

    /// <summary>
    /// 附加 BPF 过滤器到 socket
    /// 过滤来自指定 IP 和端口的 TCP 包
    /// </summary>
    public static bool AttachFilter(int socketFd, IPAddress remoteAddr, ushort remotePort, ushort localPort)
    {
        if (!RuntimeInformation.IsOSPlatform(OSPlatform.Linux))
        {
            Log.Warning("[BPF] Only supported on Linux");
            return false;
        }

        try
        {
            // 获取远程 IP 地址的网络字节序
            byte[] addrBytes = remoteAddr.GetAddressBytes();
            uint remoteIp = (uint)(addrBytes[0] << 24 | addrBytes[1] << 16 | addrBytes[2] << 8 | addrBytes[3]);

            // 构建 BPF 过滤器
            // 过滤规则:
            // 1. 协议必须是 TCP (IP.protocol == 6)
            // 2. 源 IP 必须匹配 remoteAddr
            // 3. 源端口必须匹配 remotePort
            // 4. 目标端口必须匹配 localPort

            var filter = new SockFilterInsn[]
            {
                // 加载 IP 协议字段
                new(BPF_LD | BPF_B | BPF_ABS, 0, 0, IP_PROTO_OFFSET),
                // 检查是否是 TCP (协议号 6)
                new(BPF_JMP | BPF_JEQ | BPF_K, 0, 7, 6),  // 不是 TCP 则跳到 reject

                // 加载源 IP
                new(BPF_LD | BPF_W | BPF_ABS, 0, 0, IP_SRC_OFFSET),
                // 检查源 IP
                new(BPF_JMP | BPF_JEQ | BPF_K, 0, 5, remoteIp),  // 不匹配则跳到 reject

                // 加载 IP 头长度到 X 寄存器
                new(BPF_LDX | BPF_B | BPF_MSH, 0, 0, 0),

                // 加载源端口 (IP 头之后的第 0-1 字节)
                new(BPF_LD | BPF_H | BPF_IND, 0, 0, TCP_SRCPORT_OFFSET),
                // 检查源端口
                new(BPF_JMP | BPF_JEQ | BPF_K, 0, 2, remotePort),  // 不匹配则跳到 reject

                // 加载目标端口
                new(BPF_LD | BPF_H | BPF_IND, 0, 0, TCP_DSTPORT_OFFSET),
                // 检查目标端口
                new(BPF_JMP | BPF_JEQ | BPF_K, 1, 0, localPort),  // 不匹配则跳到 reject

                // reject: 返回 0（丢弃）
                new(BPF_RET | BPF_K, 0, 0, 0),

                // accept: 返回最大值（接受整个包）
                new(BPF_RET | BPF_K, 0, 0, 0xFFFFFFFF),
            };

            return AttachFilterInternal(socketFd, filter);
        }
        catch (Exception ex)
        {
            Log.Error($"[BPF] Failed to attach filter: {ex.Message}");
            return false;
        }
    }

    /// <summary>
    /// 附加简单的端口过滤器
    /// 只过滤目标端口
    /// </summary>
    public static bool AttachPortFilter(int socketFd, ushort localPort)
    {
        if (!RuntimeInformation.IsOSPlatform(OSPlatform.Linux))
        {
            Log.Warning("[BPF] Only supported on Linux");
            return false;
        }

        try
        {
            var filter = new SockFilterInsn[]
            {
                // 加载 IP 协议字段
                new(BPF_LD | BPF_B | BPF_ABS, 0, 0, IP_PROTO_OFFSET),
                // 检查是否是 TCP
                new(BPF_JMP | BPF_JEQ | BPF_K, 0, 4, 6),

                // 加载 IP 头长度
                new(BPF_LDX | BPF_B | BPF_MSH, 0, 0, 0),

                // 加载目标端口
                new(BPF_LD | BPF_H | BPF_IND, 0, 0, TCP_DSTPORT_OFFSET),
                // 检查目标端口
                new(BPF_JMP | BPF_JEQ | BPF_K, 1, 0, localPort),

                // reject
                new(BPF_RET | BPF_K, 0, 0, 0),

                // accept
                new(BPF_RET | BPF_K, 0, 0, 0xFFFFFFFF),
            };

            return AttachFilterInternal(socketFd, filter);
        }
        catch (Exception ex)
        {
            Log.Error($"[BPF] Failed to attach port filter: {ex.Message}");
            return false;
        }
    }

    /// <summary>
    /// 附加服务端过滤器
    /// 过滤目标端口，接受来自任意源的 TCP SYN 和数据包
    /// </summary>
    public static bool AttachServerFilter(int socketFd, ushort listenPort)
    {
        if (!RuntimeInformation.IsOSPlatform(OSPlatform.Linux))
        {
            Log.Warning("[BPF] Only supported on Linux");
            return false;
        }

        try
        {
            var filter = new SockFilterInsn[]
            {
                // 加载 IP 协议字段
                new(BPF_LD | BPF_B | BPF_ABS, 0, 0, IP_PROTO_OFFSET),
                // 检查是否是 TCP
                new(BPF_JMP | BPF_JEQ | BPF_K, 0, 4, 6),

                // 加载 IP 头长度
                new(BPF_LDX | BPF_B | BPF_MSH, 0, 0, 0),

                // 加载目标端口
                new(BPF_LD | BPF_H | BPF_IND, 0, 0, TCP_DSTPORT_OFFSET),
                // 检查目标端口
                new(BPF_JMP | BPF_JEQ | BPF_K, 1, 0, listenPort),

                // reject
                new(BPF_RET | BPF_K, 0, 0, 0),

                // accept
                new(BPF_RET | BPF_K, 0, 0, 0xFFFFFFFF),
            };

            return AttachFilterInternal(socketFd, filter);
        }
        catch (Exception ex)
        {
            Log.Error($"[BPF] Failed to attach server filter: {ex.Message}");
            return false;
        }
    }

    private static bool AttachFilterInternal(int socketFd, SockFilterInsn[] filter)
    {
        // 分配非托管内存
        int filterSize = Marshal.SizeOf<SockFilterInsn>() * filter.Length;
        IntPtr filterPtr = Marshal.AllocHGlobal(filterSize);

        try
        {
            // 复制过滤器指令到非托管内存
            for (int i = 0; i < filter.Length; i++)
            {
                IntPtr instrPtr = filterPtr + i * Marshal.SizeOf<SockFilterInsn>();
                Marshal.StructureToPtr(filter[i], instrPtr, false);
            }

            // 创建 sock_fprog 结构
            var prog = new SockFprog
            {
                Len = (ushort)filter.Length,
                Filter = filterPtr
            };

            // 调用 setsockopt
            int result = setsockopt(socketFd, SOL_SOCKET, SO_ATTACH_FILTER, ref prog, Marshal.SizeOf<SockFprog>());

            if (result < 0)
            {
                int errno = Marshal.GetLastPInvokeError();
                Log.Error($"[BPF] setsockopt failed with errno {errno}");
                return false;
            }

            Log.Debug($"[BPF] Filter attached successfully ({filter.Length} instructions)");
            return true;
        }
        finally
        {
            Marshal.FreeHGlobal(filterPtr);
        }
    }

    /// <summary>
    /// 分离 BPF 过滤器
    /// </summary>
    public static bool DetachFilter(int socketFd)
    {
        if (!RuntimeInformation.IsOSPlatform(OSPlatform.Linux))
            return false;

        try
        {
            int dummy = 0;
            int result = setsockopt(socketFd, SOL_SOCKET, SO_DETACH_FILTER, ref dummy, sizeof(int));
            return result >= 0;
        }
        catch
        {
            return false;
        }
    }

    [DllImport("libc", SetLastError = true)]
    private static extern int setsockopt(int sockfd, int level, int optname, ref SockFprog optval, int optlen);

    [DllImport("libc", SetLastError = true)]
    private static extern int setsockopt(int sockfd, int level, int optname, ref int optval, int optlen);
}
