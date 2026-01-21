using System.Buffers;
using System.Buffers.Binary;
using System.Runtime.CompilerServices;

namespace Kiritsuu.RawTunnel.Fec;

/// <summary>
/// FEC 编码器
/// 将数据包编码为 FEC 分组，每 N 个数据包生成 1 个冗余包
/// </summary>
public sealed class FecEncoder : IDisposable
{
    private readonly int _dataShards;
    private readonly int _maxPayloadSize;
    private readonly object _lock = new();

    // WorkerId 占用高 8 位，GroupId 占用低 24 位
    // 这样不同 Worker 的 GroupId 不会冲突
    private readonly uint _workerIdPrefix;
    private uint _currentGroupId;
    private int _currentSeq;
    private readonly byte[][] _pendingPackets;
    private readonly int[] _pendingLengths;
    private byte[] _parityBuffer;

    public int DataShards => _dataShards;

    /// <summary>
    /// 创建 FEC 编码器
    /// </summary>
    /// <param name="dataShards">每组数据包数量（如 10 表示每 10 个包生成 1 个冗余包）</param>
    /// <param name="maxPayloadSize">最大负载大小</param>
    /// <param name="workerId">Worker ID（0-255），用于区分不同编码器的 GroupId</param>
    public FecEncoder(int dataShards = 10, int maxPayloadSize = 1400, int workerId = 0)
    {
        if (dataShards < 2 || dataShards > 255)
            throw new ArgumentOutOfRangeException(nameof(dataShards), "DataShards must be between 2 and 255");

        _dataShards = dataShards;
        _maxPayloadSize = maxPayloadSize;
        _workerIdPrefix = (uint)(workerId & 0xFF) << 24;  // 高 8 位存储 WorkerId

        _pendingPackets = new byte[dataShards][];
        _pendingLengths = new int[dataShards];

        for (int i = 0; i < dataShards; i++)
        {
            _pendingPackets[i] = ArrayPool<byte>.Shared.Rent(maxPayloadSize);
        }

        _parityBuffer = ArrayPool<byte>.Shared.Rent(maxPayloadSize);
    }

    /// <summary>
    /// 编码数据包
    /// 返回编码后的数据（包含 FEC 头部），以及可能的冗余包
    /// </summary>
    /// <param name="payload">原始数据</param>
    /// <param name="encoded">编码后的数据包（调用者需要复制）</param>
    /// <param name="parity">如果这是分组最后一个包，返回冗余包；否则为空</param>
    public void Encode(
        ReadOnlySpan<byte> payload,
        Span<byte> encoded,
        out int encodedLength,
        Span<byte> parity,
        out int parityLength)
    {
        if (payload.Length > _maxPayloadSize)
            throw new ArgumentException($"Payload too large: {payload.Length} > {_maxPayloadSize}");

        lock (_lock)
        {
            // 生成完整的 GroupId（高 8 位是 WorkerId，低 24 位是序号）
            uint fullGroupId = _workerIdPrefix | (_currentGroupId & 0x00FFFFFF);
            
            // 写入 FEC 头部
            // Type (1) + GroupId (4) + SeqInGroup (1) + Length (2) = 8 bytes
            encoded[0] = (byte)FecPacketType.Data;
            BinaryPrimitives.WriteUInt32BigEndian(encoded[1..], fullGroupId);
            encoded[5] = (byte)_currentSeq;
            BinaryPrimitives.WriteUInt16BigEndian(encoded[6..], (ushort)payload.Length);

            // 写入负载
            payload.CopyTo(encoded[FecGroup.HeaderSize..]);
            encodedLength = FecGroup.HeaderSize + payload.Length;

            // 保存数据用于计算奇偶校验
            payload.CopyTo(_pendingPackets[_currentSeq]);
            _pendingLengths[_currentSeq] = payload.Length;

            _currentSeq++;
            parityLength = 0;

            // 检查是否需要生成冗余包
            if (_currentSeq >= _dataShards)
            {
                // 计算 XOR 奇偶校验
                int maxLen = 0;
                for (int i = 0; i < _dataShards; i++)
                {
                    maxLen = Math.Max(maxLen, _pendingLengths[i]);
                }

                // 清空奇偶缓冲区
                _parityBuffer.AsSpan(0, maxLen).Clear();

                // XOR 所有数据包
                for (int i = 0; i < _dataShards; i++)
                {
                    XorInPlace(_parityBuffer.AsSpan(0, maxLen), _pendingPackets[i].AsSpan(0, _pendingLengths[i]));
                }

                // 写入冗余包头部
                parity[0] = (byte)FecPacketType.Parity;
                BinaryPrimitives.WriteUInt32BigEndian(parity[1..], fullGroupId);
                parity[5] = (byte)_dataShards; // 冗余包的 seq 字段存储 dataShards
                BinaryPrimitives.WriteUInt16BigEndian(parity[6..], (ushort)maxLen);

                // 写入奇偶校验数据
                _parityBuffer.AsSpan(0, maxLen).CopyTo(parity[FecGroup.HeaderSize..]);
                parityLength = FecGroup.HeaderSize + maxLen;

                // 重置状态（只递增低 24 位）
                _currentGroupId++;
                _currentSeq = 0;
            }
        }
    }

    /// <summary>
    /// 强制生成当前分组的冗余包（用于刷新不完整的分组）
    /// </summary>
    public bool Flush(Span<byte> parity, out int parityLength)
    {
        lock (_lock)
        {
            parityLength = 0;

            if (_currentSeq == 0)
                return false; // 没有待处理的包

            // 计算 XOR 奇偶校验
            int maxLen = 0;
            for (int i = 0; i < _currentSeq; i++)
            {
                maxLen = Math.Max(maxLen, _pendingLengths[i]);
            }

            if (maxLen == 0)
                return false;

            // 清空奇偶缓冲区
            _parityBuffer.AsSpan(0, maxLen).Clear();

            // XOR 所有已有数据包
            for (int i = 0; i < _currentSeq; i++)
            {
                XorInPlace(_parityBuffer.AsSpan(0, maxLen), _pendingPackets[i].AsSpan(0, _pendingLengths[i]));
            }

            // 生成完整的 GroupId（高 8 位是 WorkerId，低 24 位是序号）
            uint fullGroupId = _workerIdPrefix | (_currentGroupId & 0x00FFFFFF);

            // 写入冗余包
            parity[0] = (byte)FecPacketType.Parity;
            BinaryPrimitives.WriteUInt32BigEndian(parity[1..], fullGroupId);
            parity[5] = (byte)_currentSeq; // 实际数据包数量
            BinaryPrimitives.WriteUInt16BigEndian(parity[6..], (ushort)maxLen);
            _parityBuffer.AsSpan(0, maxLen).CopyTo(parity[FecGroup.HeaderSize..]);
            parityLength = FecGroup.HeaderSize + maxLen;

            // 重置状态
            _currentGroupId++;
            _currentSeq = 0;

            return true;
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void XorInPlace(Span<byte> dest, ReadOnlySpan<byte> src)
    {
        int len = Math.Min(dest.Length, src.Length);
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

        for (; i < len; i++)
        {
            dest[i] ^= src[i];
        }
    }

    private bool _disposed;

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;

        for (int i = 0; i < _dataShards; i++)
        {
            if (_pendingPackets[i] != null)
            {
                ArrayPool<byte>.Shared.Return(_pendingPackets[i]);
                _pendingPackets[i] = null!;
            }
        }

        if (_parityBuffer != null)
        {
            ArrayPool<byte>.Shared.Return(_parityBuffer);
            _parityBuffer = null!;
        }
    }
}
