using System.Buffers.Binary;
using System.Net;
using System.Runtime.CompilerServices;

namespace Kiritsuu.RawTunnel.FakeTcp;

/// <summary>
/// TCP 标志位
/// </summary>
[Flags]
public enum TcpFlags : byte
{
    None = 0,
    FIN = 0x01,
    SYN = 0x02,
    RST = 0x04,
    PSH = 0x08,
    ACK = 0x10,
    URG = 0x20,
    ECE = 0x40,
    CWR = 0x80
}

/// <summary>
/// TCP 包构造和解析
/// </summary>
public static class TcpPacket
{
    public const int MinHeaderSize = 20;
    public const int HeaderSize = 20; // Alias for MinHeaderSize
    public const int MaxHeaderSize = 60; // 带选项

    /// <summary>
    /// 获取源端口
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static ushort GetSourcePort(ReadOnlySpan<byte> tcpSegment)
    {
        return BinaryPrimitives.ReadUInt16BigEndian(tcpSegment[0..]);
    }

    /// <summary>
    /// 获取目标端口
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static ushort GetDestPort(ReadOnlySpan<byte> tcpSegment)
    {
        return BinaryPrimitives.ReadUInt16BigEndian(tcpSegment[2..]);
    }

    /// <summary>
    /// 获取序列号
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static uint GetSeqNum(ReadOnlySpan<byte> tcpSegment)
    {
        return BinaryPrimitives.ReadUInt32BigEndian(tcpSegment[4..]);
    }

    /// <summary>
    /// 获取确认号
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static uint GetAckNum(ReadOnlySpan<byte> tcpSegment)
    {
        return BinaryPrimitives.ReadUInt32BigEndian(tcpSegment[8..]);
    }

    /// <summary>
    /// 获取标志位
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static TcpFlags GetFlags(ReadOnlySpan<byte> tcpSegment)
    {
        return (TcpFlags)tcpSegment[13];
    }

    /// <summary>
    /// 获取 TCP 头长度
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static int GetHeaderLength(ReadOnlySpan<byte> tcpSegment)
    {
        return (tcpSegment[12] >> 4) * 4;
    }

    /// <summary>
    /// 获取窗口大小
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static ushort GetWindowSize(ReadOnlySpan<byte> tcpSegment)
    {
        return BinaryPrimitives.ReadUInt16BigEndian(tcpSegment[14..]);
    }

    /// <summary>
    /// 构建 TCP 头（无选项）
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static void Build(
        Span<byte> buffer,
        ushort srcPort,
        ushort dstPort,
        uint seqNum,
        uint ackNum,
        TcpFlags flags,
        ushort windowSize = 65535)
    {
        if (buffer.Length < MinHeaderSize)
            throw new ArgumentException("Buffer too small for TCP header");

        // Source Port
        BinaryPrimitives.WriteUInt16BigEndian(buffer[0..], srcPort);

        // Destination Port
        BinaryPrimitives.WriteUInt16BigEndian(buffer[2..], dstPort);

        // Sequence Number
        BinaryPrimitives.WriteUInt32BigEndian(buffer[4..], seqNum);

        // Acknowledgment Number
        BinaryPrimitives.WriteUInt32BigEndian(buffer[8..], ackNum);

        // Data Offset (5 = 20 bytes, 无选项) + Reserved
        buffer[12] = 0x50; // 5 << 4

        // Flags
        buffer[13] = (byte)flags;

        // Window Size
        BinaryPrimitives.WriteUInt16BigEndian(buffer[14..], windowSize);

        // Checksum (先填0，后由调用者计算)
        buffer[16] = 0;
        buffer[17] = 0;

        // Urgent Pointer
        buffer[18] = 0;
        buffer[19] = 0;
    }

    /// <summary>
    /// 构建 TCP 头（带 MSS 选项，用于 SYN）
    /// </summary>
    public static int BuildWithMss(
        Span<byte> buffer,
        ushort srcPort,
        ushort dstPort,
        uint seqNum,
        uint ackNum,
        TcpFlags flags,
        ushort mss,
        ushort windowSize = 65535)
    {
        const int headerWithMss = 24; // 20 + 4 (MSS option)

        if (buffer.Length < headerWithMss)
            throw new ArgumentException("Buffer too small for TCP header with MSS");

        // Source Port
        BinaryPrimitives.WriteUInt16BigEndian(buffer[0..], srcPort);

        // Destination Port
        BinaryPrimitives.WriteUInt16BigEndian(buffer[2..], dstPort);

        // Sequence Number
        BinaryPrimitives.WriteUInt32BigEndian(buffer[4..], seqNum);

        // Acknowledgment Number
        BinaryPrimitives.WriteUInt32BigEndian(buffer[8..], ackNum);

        // Data Offset (6 = 24 bytes) + Reserved
        buffer[12] = 0x60; // 6 << 4

        // Flags
        buffer[13] = (byte)flags;

        // Window Size
        BinaryPrimitives.WriteUInt16BigEndian(buffer[14..], windowSize);

        // Checksum (先填0)
        buffer[16] = 0;
        buffer[17] = 0;

        // Urgent Pointer
        buffer[18] = 0;
        buffer[19] = 0;

        // MSS Option: Kind=2, Length=4, MSS value
        buffer[20] = 2;  // MSS kind
        buffer[21] = 4;  // Length
        BinaryPrimitives.WriteUInt16BigEndian(buffer[22..], mss);

        return headerWithMss;
    }

    /// <summary>
    /// 构建带 Window Scale 的 TCP SYN（模拟真实 TCP）
    /// </summary>
    public static int BuildSynWithOptions(
        Span<byte> buffer,
        ushort srcPort,
        ushort dstPort,
        uint seqNum,
        ushort mss = 1460,
        byte windowScale = 7,
        ushort windowSize = 65535)
    {
        // MSS(4) + NOP(1) + Window Scale(3) = 8 bytes options
        // 需要对齐到 4 字节，所以用 NOP 填充
        const int optionsLen = 8;
        const int headerLen = MinHeaderSize + optionsLen; // 28 bytes

        if (buffer.Length < headerLen)
            throw new ArgumentException("Buffer too small for TCP SYN with options");

        // Source Port
        BinaryPrimitives.WriteUInt16BigEndian(buffer[0..], srcPort);

        // Destination Port
        BinaryPrimitives.WriteUInt16BigEndian(buffer[2..], dstPort);

        // Sequence Number
        BinaryPrimitives.WriteUInt32BigEndian(buffer[4..], seqNum);

        // Acknowledgment Number (SYN 时为 0)
        BinaryPrimitives.WriteUInt32BigEndian(buffer[8..], 0);

        // Data Offset (7 = 28 bytes) + Reserved
        buffer[12] = 0x70; // 7 << 4

        // Flags: SYN
        buffer[13] = (byte)TcpFlags.SYN;

        // Window Size
        BinaryPrimitives.WriteUInt16BigEndian(buffer[14..], windowSize);

        // Checksum (先填0)
        buffer[16] = 0;
        buffer[17] = 0;

        // Urgent Pointer
        buffer[18] = 0;
        buffer[19] = 0;

        // Options:
        // MSS Option: Kind=2, Length=4, MSS value
        buffer[20] = 2;  // MSS kind
        buffer[21] = 4;  // Length
        BinaryPrimitives.WriteUInt16BigEndian(buffer[22..], mss);

        // NOP
        buffer[24] = 1;

        // Window Scale: Kind=3, Length=3, Scale
        buffer[25] = 3;  // Window Scale kind
        buffer[26] = 3;  // Length
        buffer[27] = windowScale;

        return headerLen;
    }

    /// <summary>
    /// 设置 TCP 校验和
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static void SetChecksum(Span<byte> tcpSegment, ushort checksum)
    {
        BinaryPrimitives.WriteUInt16BigEndian(tcpSegment[16..], checksum);
    }

    /// <summary>
    /// 解析 TCP 头
    /// </summary>
    public static bool TryParse(
        ReadOnlySpan<byte> buffer,
        out ushort srcPort,
        out ushort dstPort,
        out uint seqNum,
        out uint ackNum,
        out TcpFlags flags,
        out int headerLength,
        out ushort windowSize)
    {
        srcPort = 0;
        dstPort = 0;
        seqNum = 0;
        ackNum = 0;
        flags = TcpFlags.None;
        headerLength = 0;
        windowSize = 0;

        if (buffer.Length < MinHeaderSize)
            return false;

        srcPort = BinaryPrimitives.ReadUInt16BigEndian(buffer[0..]);
        dstPort = BinaryPrimitives.ReadUInt16BigEndian(buffer[2..]);
        seqNum = BinaryPrimitives.ReadUInt32BigEndian(buffer[4..]);
        ackNum = BinaryPrimitives.ReadUInt32BigEndian(buffer[8..]);

        // Data Offset (高4位)
        headerLength = (buffer[12] >> 4) * 4;
        if (headerLength < MinHeaderSize || buffer.Length < headerLength)
            return false;

        flags = (TcpFlags)buffer[13];
        windowSize = BinaryPrimitives.ReadUInt16BigEndian(buffer[14..]);

        return true;
    }

    /// <summary>
    /// 验证 TCP 校验和
    /// </summary>
    public static bool VerifyChecksum(
        ReadOnlySpan<byte> tcpSegment,
        IPAddress srcAddr,
        IPAddress dstAddr)
    {
        ushort receivedChecksum = BinaryPrimitives.ReadUInt16BigEndian(tcpSegment[16..]);
        
        // 创建临时副本，清除校验和字段
        Span<byte> temp = stackalloc byte[tcpSegment.Length];
        tcpSegment.CopyTo(temp);
        temp[16] = 0;
        temp[17] = 0;

        ushort computedChecksum = Checksum.ComputeTcpChecksum(temp, srcAddr, dstAddr);
        return receivedChecksum == computedChecksum;
    }

    /// <summary>
    /// 构建完整的 IP + TCP 包
    /// </summary>
    public static int BuildFullPacket(
        Span<byte> buffer,
        IPAddress srcAddr,
        ushort srcPort,
        IPAddress dstAddr,
        ushort dstPort,
        uint seqNum,
        uint ackNum,
        TcpFlags flags,
        ReadOnlySpan<byte> payload,
        ushort identification = 0)
    {
        int tcpHeaderLen = MinHeaderSize;
        int totalLen = IpPacket.HeaderSize + tcpHeaderLen + payload.Length;

        if (buffer.Length < totalLen)
            throw new ArgumentException("Buffer too small for full packet");

        // 构建 IP 头
        IpPacket.Build(
            buffer,
            srcAddr,
            dstAddr,
            IpPacket.ProtocolTcp,
            (ushort)totalLen,
            identification);

        // 构建 TCP 头
        var tcpBuffer = buffer.Slice(IpPacket.HeaderSize, tcpHeaderLen);
        Build(tcpBuffer, srcPort, dstPort, seqNum, ackNum, flags);

        // 复制 payload
        if (payload.Length > 0)
        {
            payload.CopyTo(buffer.Slice(IpPacket.HeaderSize + tcpHeaderLen));
        }

        // 计算 TCP 校验和（包含伪头部和 payload）
        var tcpSegment = buffer.Slice(IpPacket.HeaderSize, tcpHeaderLen + payload.Length);
        ushort tcpChecksum = Checksum.ComputeTcpChecksum(tcpSegment, srcAddr, dstAddr);
        SetChecksum(buffer.Slice(IpPacket.HeaderSize), tcpChecksum);

        return totalLen;
    }

    /// <summary>
    /// 构建 SYN 包（带选项）
    /// </summary>
    public static int BuildSynPacket(
        Span<byte> buffer,
        IPAddress srcAddr,
        ushort srcPort,
        IPAddress dstAddr,
        ushort dstPort,
        uint seqNum,
        ushort mss = 1460,
        ushort identification = 0)
    {
        int tcpHeaderLen = BuildSynWithOptions(
            buffer.Slice(IpPacket.HeaderSize),
            srcPort,
            dstPort,
            seqNum,
            mss);

        int totalLen = IpPacket.HeaderSize + tcpHeaderLen;

        // 构建 IP 头
        IpPacket.Build(
            buffer,
            srcAddr,
            dstAddr,
            IpPacket.ProtocolTcp,
            (ushort)totalLen,
            identification);

        // 计算 TCP 校验和
        var tcpSegment = buffer.Slice(IpPacket.HeaderSize, tcpHeaderLen);
        ushort tcpChecksum = Checksum.ComputeTcpChecksum(tcpSegment, srcAddr, dstAddr);
        SetChecksum(buffer.Slice(IpPacket.HeaderSize), tcpChecksum);

        return totalLen;
    }

    /// <summary>
    /// 构建 SYN-ACK 包
    /// </summary>
    public static int BuildSynAckPacket(
        Span<byte> buffer,
        IPAddress srcAddr,
        ushort srcPort,
        IPAddress dstAddr,
        ushort dstPort,
        uint seqNum,
        uint ackNum,
        ushort mss = 1460,
        ushort identification = 0)
    {
        int tcpHeaderLen = BuildWithMss(
            buffer.Slice(IpPacket.HeaderSize),
            srcPort,
            dstPort,
            seqNum,
            ackNum,
            TcpFlags.SYN | TcpFlags.ACK,
            mss);

        int totalLen = IpPacket.HeaderSize + tcpHeaderLen;

        // 构建 IP 头
        IpPacket.Build(
            buffer,
            srcAddr,
            dstAddr,
            IpPacket.ProtocolTcp,
            (ushort)totalLen,
            identification);

        // 计算 TCP 校验和
        var tcpSegment = buffer.Slice(IpPacket.HeaderSize, tcpHeaderLen);
        ushort tcpChecksum = Checksum.ComputeTcpChecksum(tcpSegment, srcAddr, dstAddr);
        SetChecksum(buffer.Slice(IpPacket.HeaderSize), tcpChecksum);

        return totalLen;
    }
}
