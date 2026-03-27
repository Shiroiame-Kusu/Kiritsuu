using System.Buffers;
using System.Collections.Concurrent;

namespace Kiritsuu.RawTunnel.V2;

public enum RawFecModeKind
{
    Off,
    Auto,
    Fixed
}

public readonly record struct RawFecMode(RawFecModeKind Kind, int FixedDataShards)
{
    public static RawFecMode Off => new(RawFecModeKind.Off, 0);
    public static RawFecMode Auto => new(RawFecModeKind.Auto, 0);
    public static RawFecMode Fixed(int dataShards) => new(RawFecModeKind.Fixed, dataShards);
}

internal sealed class AdaptiveFecController
{
    private readonly RawFecMode _mode;
    private double _lossScore;
    private long _rttSampleMs;

    public AdaptiveFecController(RawFecMode mode)
    {
        _mode = mode;
    }

    public bool IsEnabled => _mode.Kind != RawFecModeKind.Off;

    public int CurrentDataShards
    {
        get
        {
            if (_mode.Kind == RawFecModeKind.Off)
            {
                return 0;
            }

            if (_mode.Kind == RawFecModeKind.Fixed)
            {
                return Math.Clamp(_mode.FixedDataShards, 2, 32);
            }

            if (_lossScore >= 0.08)
            {
                return 6;
            }

            if (_lossScore >= 0.03)
            {
                return 8;
            }

            return 12;
        }
    }

    public long EstimatedRttMs => Interlocked.Read(ref _rttSampleMs);

    public void Report(int acked, int lost, long? rttMs)
    {
        var total = acked + lost;
        if (total > 0)
        {
            var sample = (double)lost / total;
            _lossScore = (_lossScore * 0.7) + (sample * 0.3);
        }
        else
        {
            _lossScore *= 0.98;
        }

        if (rttMs.HasValue)
        {
            Interlocked.Exchange(ref _rttSampleMs, rttMs.Value);
        }
    }
}

internal readonly record struct FecAssignment(uint GroupId, byte Index, int GroupSize);

internal readonly record struct FecParityPacket(uint GroupId, byte ActualDataPackets, byte[] Payload, int Length);

internal sealed class TransportFecSender : IDisposable
{
    private readonly List<byte[]> _dataPackets = new();
    private readonly List<int> _dataLengths = new();
    private readonly int _maxPacketSize;
    private uint _groupId = 1;
    private int _currentGroupSize;
    private bool _disposed;

    public TransportFecSender(int maxPacketSize)
    {
        _maxPacketSize = maxPacketSize;
    }

    public FecAssignment AssignNextDataPacket(int groupSize)
    {
        _currentGroupSize = Math.Clamp(groupSize, 2, 32);
        return new FecAssignment(_groupId, (byte)_dataPackets.Count, _currentGroupSize);
    }

    public FecParityPacket? TrackAndMaybeCreateParity(ReadOnlySpan<byte> encodedPacket)
    {
        var copy = ArrayPool<byte>.Shared.Rent(_maxPacketSize);
        encodedPacket.CopyTo(copy);
        _dataPackets.Add(copy);
        _dataLengths.Add(encodedPacket.Length);

        if (_dataPackets.Count < _currentGroupSize)
        {
            return null;
        }

        return FlushParityCore();
    }

    public FecParityPacket? FlushPartialParity()
    {
        if (_dataPackets.Count == 0)
        {
            return null;
        }

        return FlushParityCore();
    }

    private FecParityPacket FlushParityCore()
    {
        var maxLen = 0;
        foreach (var length in _dataLengths)
        {
            if (length > maxLen)
            {
                maxLen = length;
            }
        }

        var parity = ArrayPool<byte>.Shared.Rent(_maxPacketSize);
        parity.AsSpan(0, maxLen).Clear();

        for (var i = 0; i < _dataPackets.Count; i++)
        {
            XorInPlace(parity.AsSpan(0, maxLen), _dataPackets[i].AsSpan(0, _dataLengths[i]));
            ArrayPool<byte>.Shared.Return(_dataPackets[i]);
        }

        var packet = new FecParityPacket(_groupId, (byte)_dataPackets.Count, parity, maxLen);
        _dataPackets.Clear();
        _dataLengths.Clear();
        _groupId++;
        return packet;
    }

    private static void XorInPlace(Span<byte> destination, ReadOnlySpan<byte> source)
    {
        var len = Math.Min(destination.Length, source.Length);
        for (var i = 0; i < len; i++)
        {
            destination[i] ^= source[i];
        }
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        foreach (var packet in _dataPackets)
        {
            ArrayPool<byte>.Shared.Return(packet);
        }
        _dataPackets.Clear();
        _dataLengths.Clear();
    }
}

internal sealed class TransportFecReceiver : IDisposable
{
    private readonly ConcurrentDictionary<uint, FecGroupState> _groups = new();
    private readonly int _maxPacketSize;
    private readonly Timer _cleanupTimer;
    private readonly TimeSpan _groupTimeout = TimeSpan.FromSeconds(5);
    private bool _disposed;

    public event Action<ReadOnlyMemory<byte>>? OnRecoveredPacket;

    public TransportFecReceiver(int maxPacketSize)
    {
        _maxPacketSize = maxPacketSize;
        _cleanupTimer = new Timer(_ => Cleanup(), null, TimeSpan.FromSeconds(1), TimeSpan.FromSeconds(1));
    }

    public void TrackData(uint groupId, byte index, ReadOnlySpan<byte> encodedPacket)
    {
        var state = _groups.GetOrAdd(groupId, static (_, packetSize) => new FecGroupState(packetSize), _maxPacketSize);
        lock (state.Lock)
        {
            state.LastActivity = DateTime.UtcNow;
            if (index >= state.DataPackets.Length || state.Received[index])
            {
                return;
            }

            encodedPacket.CopyTo(state.DataPackets[index]);
            state.DataLengths[index] = encodedPacket.Length;
            state.Received[index] = true;
            state.ReceivedCount++;
            TryRecover(state);
        }
    }

    public void TrackParity(uint groupId, byte actualDataPackets, ReadOnlySpan<byte> parityPayload)
    {
        if (actualDataPackets < 2)
        {
            return;
        }

        var state = _groups.GetOrAdd(groupId, static (_, packetSize) => new FecGroupState(packetSize), _maxPacketSize);
        lock (state.Lock)
        {
            state.LastActivity = DateTime.UtcNow;
            if (state.ParityReceived)
            {
                return;
            }

            parityPayload.CopyTo(state.ParityPacket);
            state.ParityLength = parityPayload.Length;
            state.ActualDataPackets = actualDataPackets;
            state.ParityReceived = true;
            TryRecover(state);
        }
    }

    private void TryRecover(FecGroupState state)
    {
        if (!state.ParityReceived)
        {
            return;
        }

        var count = state.ActualDataPackets;
        var missingCount = 0;
        var missingIndex = -1;
        for (var i = 0; i < count; i++)
        {
            if (!state.Received[i])
            {
                missingCount++;
                missingIndex = i;
            }
        }

        if (missingCount != 1 || missingIndex < 0)
        {
            return;
        }

        var recovered = ArrayPool<byte>.Shared.Rent(_maxPacketSize);
        state.ParityPacket.AsSpan(0, state.ParityLength).CopyTo(recovered);
        for (var i = 0; i < count; i++)
        {
            if (i == missingIndex || !state.Received[i])
            {
                continue;
            }

            XorInPlace(recovered.AsSpan(0, state.ParityLength), state.DataPackets[i].AsSpan(0, state.DataLengths[i]));
        }

        OnRecoveredPacket?.Invoke(recovered.AsMemory(0, state.ParityLength));
        ArrayPool<byte>.Shared.Return(recovered);
    }

    private static void XorInPlace(Span<byte> destination, ReadOnlySpan<byte> source)
    {
        var len = Math.Min(destination.Length, source.Length);
        for (var i = 0; i < len; i++)
        {
            destination[i] ^= source[i];
        }
    }

    private void Cleanup()
    {
        if (_disposed)
        {
            return;
        }

        var now = DateTime.UtcNow;
        foreach (var group in _groups)
        {
            if (now - group.Value.LastActivity > _groupTimeout && _groups.TryRemove(group.Key, out var state))
            {
                state.Dispose();
            }
        }
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _cleanupTimer.Dispose();
        foreach (var state in _groups.Values)
        {
            state.Dispose();
        }
        _groups.Clear();
    }

    private sealed class FecGroupState : IDisposable
    {
        public readonly object Lock = new();
        public readonly byte[][] DataPackets = new byte[32][];
        public readonly int[] DataLengths = new int[32];
        public readonly bool[] Received = new bool[32];
        public readonly byte[] ParityPacket;
        public DateTime LastActivity = DateTime.UtcNow;
        public int ReceivedCount;
        public bool ParityReceived;
        public int ParityLength;
        public byte ActualDataPackets;
        private bool _disposed;

        public FecGroupState(int maxPacketSize)
        {
            ParityPacket = ArrayPool<byte>.Shared.Rent(maxPacketSize);
            for (var i = 0; i < DataPackets.Length; i++)
            {
                DataPackets[i] = ArrayPool<byte>.Shared.Rent(maxPacketSize);
            }
        }

        public void Dispose()
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            ArrayPool<byte>.Shared.Return(ParityPacket);
            foreach (var packet in DataPackets)
            {
                ArrayPool<byte>.Shared.Return(packet);
            }
        }
    }
}
