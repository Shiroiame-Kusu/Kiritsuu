using System.Buffers;
using System.Buffers.Binary;
using System.Runtime.CompilerServices;

namespace Kiritsuu.RawTunnel.Fec;

/// <summary>
/// FEC 包类型
/// </summary>
public enum FecPacketType : byte
{
    Data = 0x00,        // 原始数据包
    Parity = 0x01,      // 冗余包（异或校验）
    MtuProbe = 0x02,    // MTU 探测包
    MtuProbeAck = 0x03  // MTU 探测响应包
}

/// <summary>
/// FEC 分组
/// 使用简单的 XOR FEC，每 N 个数据包生成 1 个冗余包
/// 
/// 包格式:
/// +--------+--------+--------+--------+--------+--------+
/// | Type   | GroupId (4B)    | SeqInGroup (1B) | Len(2B)|  Payload
/// +--------+--------+--------+--------+--------+--------+
/// 
/// 头部: 8 bytes
/// </summary>
public sealed class FecGroup
{
    public const int HeaderSize = 8;
    public const int MaxPacketSize = 1500;

    private readonly int _dataShards;      // 数据包数量
    private readonly int _parityShards;    // 冗余包数量（通常为 1）
    private readonly int _maxPayloadSize;

    private readonly byte[][] _dataPackets;
    private readonly int[] _dataLengths;
    private readonly bool[] _received;
    private int _receivedCount;
    private bool _parityReceived;
    private byte[]? _parityPacket;
    private int _parityLength;

    public uint GroupId { get; }
    public int DataShards => _dataShards;
    public int ParityShards => _parityShards;
    public bool IsComplete => _receivedCount == _dataShards;
    public bool CanRecover => _receivedCount == _dataShards - 1 && _parityReceived;

    private bool _disposed;

    public FecGroup(uint groupId, int dataShards, int parityShards = 1, int maxPayloadSize = 1400)
    {
        GroupId = groupId;
        _dataShards = dataShards;
        _parityShards = parityShards;
        _maxPayloadSize = maxPayloadSize;

        _dataPackets = new byte[dataShards][];
        _dataLengths = new int[dataShards];
        _received = new bool[dataShards];

        for (int i = 0; i < dataShards; i++)
        {
            _dataPackets[i] = ArrayPool<byte>.Shared.Rent(maxPayloadSize);
        }
    }

    /// <summary>
    /// 添加收到的数据包
    /// </summary>
    public bool AddDataPacket(int seqInGroup, ReadOnlySpan<byte> payload)
    {
        if (_disposed)
            return false;

        if (seqInGroup < 0 || seqInGroup >= _dataShards)
            return false;

        if (_received[seqInGroup])
            return false; // 重复包

        payload.CopyTo(_dataPackets[seqInGroup]);
        _dataLengths[seqInGroup] = payload.Length;
        _received[seqInGroup] = true;
        _receivedCount++;

        return true;
    }

    /// <summary>
    /// 添加收到的冗余包
    /// </summary>
    public bool AddParityPacket(ReadOnlySpan<byte> payload)
    {
        if (_parityReceived)
            return false;

        _parityPacket = ArrayPool<byte>.Shared.Rent(_maxPayloadSize);
        payload.CopyTo(_parityPacket);
        _parityLength = payload.Length;
        _parityReceived = true;

        return true;
    }

    /// <summary>
    /// 尝试恢复丢失的包
    /// </summary>
    public bool TryRecover(out int recoveredIndex, out ReadOnlySpan<byte> recoveredData)
    {
        recoveredIndex = -1;
        recoveredData = default;

        if (!CanRecover)
            return false;

        // 找到丢失的包索引
        int missingIndex = -1;
        for (int i = 0; i < _dataShards; i++)
        {
            if (!_received[i])
            {
                missingIndex = i;
                break;
            }
        }

        if (missingIndex < 0 || _parityPacket == null)
            return false;

        // XOR 恢复: missing = parity XOR all_other_data
        var result = _dataPackets[missingIndex].AsSpan(0, _parityLength);

        // 先复制 parity
        _parityPacket.AsSpan(0, _parityLength).CopyTo(result);

        // XOR 所有已收到的数据包
        for (int i = 0; i < _dataShards; i++)
        {
            if (i != missingIndex && _received[i])
            {
                // 使用 Min 而非 Max：只能对实际存在的数据进行 XOR
                XorInPlace(result, _dataPackets[i].AsSpan(0, Math.Min(_dataLengths[i], _parityLength)));
            }
        }

        _dataLengths[missingIndex] = _parityLength;
        _received[missingIndex] = true;
        _receivedCount++;
        recoveredIndex = missingIndex;
        recoveredData = result;

        return true;
    }

    /// <summary>
    /// 获取指定索引的数据包
    /// </summary>
    public ReadOnlySpan<byte> GetDataPacket(int index)
    {
        if (index < 0 || index >= _dataShards || !_received[index])
            return default;

        return _dataPackets[index].AsSpan(0, _dataLengths[index]);
    }

    /// <summary>
    /// XOR 原地操作
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void XorInPlace(Span<byte> dest, ReadOnlySpan<byte> src)
    {
        int len = Math.Min(dest.Length, src.Length);

        // 使用 ulong 批量处理
        int i = 0;
        if (len >= 8)
        {
            var destLong = System.Runtime.InteropServices.MemoryMarshal.Cast<byte, ulong>(dest[..(len & ~7)]);
            var srcLong = System.Runtime.InteropServices.MemoryMarshal.Cast<byte, ulong>(src[..(len & ~7)]);

            for (int j = 0; j < destLong.Length; j++)
            {
                destLong[j] ^= srcLong[j];
            }

            i = len & ~7;
        }

        // 处理剩余字节
        for (; i < len; i++)
        {
            dest[i] ^= src[i];
        }
    }

    /// <summary>
    /// 释放资源
    /// </summary>
    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;

        for (int i = 0; i < _dataShards; i++)
        {
            if (_dataPackets[i] != null)
            {
                ArrayPool<byte>.Shared.Return(_dataPackets[i]);
                _dataPackets[i] = null!;
            }
        }

        if (_parityPacket != null)
        {
            ArrayPool<byte>.Shared.Return(_parityPacket);
            _parityPacket = null;
        }
    }
}
