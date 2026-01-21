using System.Buffers;
using System.Buffers.Binary;
using System.Runtime.CompilerServices;

namespace Kiritsuu.Protocol;

/// <summary>
/// 协议帧结构
/// Header: Length(2) + Type(1) + SessionId(4) = 7 bytes
/// </summary>
public readonly struct Frame
{
    public const int HeaderSize = 7;
    public const int MaxPayloadSize = 65528; // 65535 - 7
    public const int MaxFrameSize = 65535;

    public FrameType Type { get; }
    public uint SessionId { get; }
    public ReadOnlyMemory<byte> Payload { get; }

    public Frame(FrameType type, uint sessionId, ReadOnlyMemory<byte> payload)
    {
        Type = type;
        SessionId = sessionId;
        Payload = payload;
    }

    /// <summary>
    /// 计算帧总长度
    /// </summary>
    public int TotalLength => HeaderSize + Payload.Length;

    /// <summary>
    /// 创建数据帧
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static Frame CreateData(uint sessionId, ReadOnlyMemory<byte> payload)
        => new(FrameType.Data, sessionId, payload);

    /// <summary>
    /// 创建心跳帧
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static Frame CreateHeartbeat(uint sessionId)
        => new(FrameType.Heartbeat, sessionId, ReadOnlyMemory<byte>.Empty);

    /// <summary>
    /// 创建心跳响应帧
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static Frame CreateHeartbeatAck(uint sessionId)
        => new(FrameType.HeartbeatAck, sessionId, ReadOnlyMemory<byte>.Empty);

    /// <summary>
    /// 创建会话关闭帧
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static Frame CreateSessionClose(uint sessionId)
        => new(FrameType.SessionClose, sessionId, ReadOnlyMemory<byte>.Empty);
}

/// <summary>
/// 帧编解码器 - 零拷贝设计
/// </summary>
public static class FrameCodec
{
    /// <summary>
    /// 编码帧到缓冲区
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static int Encode(in Frame frame, Span<byte> buffer)
    {
        var payloadLength = frame.Payload.Length;
        var totalLength = Frame.HeaderSize + payloadLength;

        // 写入长度 (不包含长度字段本身的2字节)
        BinaryPrimitives.WriteUInt16BigEndian(buffer, (ushort)(totalLength - 2));

        // 写入类型
        buffer[2] = (byte)frame.Type;

        // 写入会话ID
        BinaryPrimitives.WriteUInt32BigEndian(buffer[3..], frame.SessionId);

        // 写入载荷
        if (payloadLength > 0)
        {
            frame.Payload.Span.CopyTo(buffer[Frame.HeaderSize..]);
        }

        return totalLength;
    }

    /// <summary>
    /// 尝试从缓冲区解码帧 (零拷贝版本 - payload 引用原始内存)
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static bool TryDecode(ReadOnlyMemory<byte> buffer, out Frame frame, out int bytesConsumed)
    {
        frame = default;
        bytesConsumed = 0;

        var span = buffer.Span;

        // 至少需要长度字段
        if (span.Length < 2)
            return false;

        // 读取长度
        var length = BinaryPrimitives.ReadUInt16BigEndian(span);
        var totalLength = length + 2;

        // 检查是否有完整帧
        if (span.Length < totalLength)
            return false;

        // 检查帧头完整性
        if (length < Frame.HeaderSize - 2)
            return false;

        // 解析帧类型
        var type = (FrameType)span[2];

        // 解析会话ID
        var sessionId = BinaryPrimitives.ReadUInt32BigEndian(span[3..]);

        // 解析载荷 - 零拷贝，直接引用原始内存
        var payloadLength = length - (Frame.HeaderSize - 2);
        var payload = payloadLength > 0
            ? buffer.Slice(Frame.HeaderSize, payloadLength)
            : ReadOnlyMemory<byte>.Empty;

        frame = new Frame(type, sessionId, payload);
        bytesConsumed = totalLength;
        return true;
    }

    /// <summary>
    /// 从 Span 解码 (需要复制 payload)
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static bool TryDecode(ReadOnlySpan<byte> buffer, out Frame frame, out int bytesConsumed)
    {
        frame = default;
        bytesConsumed = 0;

        if (buffer.Length < 2)
            return false;

        var length = BinaryPrimitives.ReadUInt16BigEndian(buffer);
        var totalLength = length + 2;

        if (buffer.Length < totalLength)
            return false;

        if (length < Frame.HeaderSize - 2)
            return false;

        var type = (FrameType)buffer[2];
        var sessionId = BinaryPrimitives.ReadUInt32BigEndian(buffer[3..]);

        var payloadLength = length - (Frame.HeaderSize - 2);
        var payload = payloadLength > 0
            ? buffer.Slice(Frame.HeaderSize, payloadLength).ToArray()
            : Array.Empty<byte>();

        frame = new Frame(type, sessionId, payload);
        bytesConsumed = totalLength;
        return true;
    }
}
