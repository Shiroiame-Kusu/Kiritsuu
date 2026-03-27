namespace Kiritsuu.RawTunnel.V2;

internal readonly record struct AckSnapshot(uint AckBase, uint AckBits32);

internal sealed class AckTracker
{
    private uint _highestReceived;
    private ulong _receivedMask;
    private bool _initialized;

    public bool Observe(uint packetNumber)
    {
        if (!_initialized)
        {
            _initialized = true;
            _highestReceived = packetNumber;
            _receivedMask = 0;
            return true;
        }

        if (packetNumber > _highestReceived)
        {
            var delta = packetNumber - _highestReceived;
            if (delta >= 64)
            {
                _receivedMask = 0;
            }
            else
            {
                _receivedMask <<= (int)delta;
            }

            if (delta > 0)
            {
                _receivedMask |= 1UL << (int)(delta - 1);
            }

            _highestReceived = packetNumber;
            return true;
        }

        var distance = _highestReceived - packetNumber;
        if (distance == 0)
        {
            return false;
        }

        if (distance > 63)
        {
            return false;
        }

        var bit = 1UL << (int)(distance - 1);
        var isNew = (_receivedMask & bit) == 0;
        _receivedMask |= bit;
        return isNew;
    }

    public AckSnapshot GetSnapshot()
    {
        if (!_initialized)
        {
            return new AckSnapshot(0, 0);
        }

        return new AckSnapshot(_highestReceived, (uint)(_receivedMask & 0xFFFF_FFFF));
    }
}

internal readonly record struct SentPacketInfo(uint PacketNumber, uint SentTimestamp, int PayloadLength);

internal sealed class SentPacketTracker
{
    private readonly Dictionary<uint, SentPacketInfo> _outstanding = new();

    public void Track(SentPacketInfo packet)
    {
        _outstanding[packet.PacketNumber] = packet;
    }

    public (int Acked, int Lost, long? RttMs) ApplyAck(AckSnapshot snapshot, uint nowMs)
    {
        var acked = 0;
        var lost = 0;
        long? rttMs = null;
        List<uint>? toRemove = null;

        foreach (var entry in _outstanding)
        {
            if (IsAcked(entry.Key, snapshot))
            {
                toRemove ??= new List<uint>();
                toRemove.Add(entry.Key);
                acked++;
                var sample = unchecked(nowMs - entry.Value.SentTimestamp);
                if (rttMs == null || sample < rttMs.Value)
                {
                    rttMs = sample;
                }
            }
            else if (snapshot.AckBase > entry.Key && snapshot.AckBase - entry.Key > 32)
            {
                toRemove ??= new List<uint>();
                toRemove.Add(entry.Key);
                lost++;
            }
        }

        if (toRemove != null)
        {
            foreach (var packetNumber in toRemove)
            {
                _outstanding.Remove(packetNumber);
            }
        }

        return (acked, lost, rttMs);
    }

    private static bool IsAcked(uint packetNumber, AckSnapshot snapshot)
    {
        if (snapshot.AckBase == 0)
        {
            return false;
        }

        if (packetNumber == snapshot.AckBase)
        {
            return true;
        }

        if (packetNumber > snapshot.AckBase)
        {
            return false;
        }

        var distance = snapshot.AckBase - packetNumber;
        if (distance is < 1 or > 32)
        {
            return false;
        }

        return (snapshot.AckBits32 & (1u << (int)(distance - 1))) != 0;
    }
}

