namespace Kiritsuu.RawTunnel.V2;

internal sealed class ReorderBuffer<T>
{
    private readonly SortedDictionary<uint, Entry> _buffer = new();
    private readonly RawOrderPolicy _policy;
    private readonly TimeSpan _maxAge;
    private readonly int _maxBufferedPackets;
    private bool _initialized;
    private uint _nextPacketNumber;

    private readonly record struct Entry(T Value, DateTime ReceivedAt);

    public ReorderBuffer(TimeSpan maxAge, RawOrderPolicy policy, int maxBufferedPackets = 32)
    {
        _maxAge = maxAge;
        _policy = policy;
        _maxBufferedPackets = maxBufferedPackets;
    }

    public IEnumerable<T> Add(uint packetNumber, T value, DateTime nowUtc)
    {
        return _policy switch
        {
            RawOrderPolicy.DropLate => AddDropLate(packetNumber, value),
            RawOrderPolicy.PassThrough => [value],
            _ => AddReorder(packetNumber, value, nowUtc)
        };
    }

    private IEnumerable<T> AddDropLate(uint packetNumber, T value)
    {
        if (!_initialized)
        {
            _initialized = true;
            _nextPacketNumber = packetNumber;
            return [value];
        }

        if (packetNumber <= _nextPacketNumber)
        {
            return Array.Empty<T>();
        }

        _nextPacketNumber = packetNumber;
        return [value];
    }

    private IEnumerable<T> AddReorder(uint packetNumber, T value, DateTime nowUtc)
    {
        if (!_initialized)
        {
            _initialized = true;
            _nextPacketNumber = packetNumber;
        }

        if (packetNumber < _nextPacketNumber)
        {
            return Array.Empty<T>();
        }

        if (!_buffer.TryAdd(packetNumber, new Entry(value, nowUtc)))
        {
            return Array.Empty<T>();
        }

        return Drain(nowUtc);
    }

    private IEnumerable<T> Drain(DateTime nowUtc)
    {
        var released = new List<T>();

        while (_buffer.Remove(_nextPacketNumber, out var next))
        {
            released.Add(next.Value);
            _nextPacketNumber++;
        }

        while (_buffer.Count > 0)
        {
            var first = _buffer.First();
            var isExpired = nowUtc - first.Value.ReceivedAt >= _maxAge;
            var isOverflow = _buffer.Count > _maxBufferedPackets;
            if (!isExpired && !isOverflow)
            {
                break;
            }

            _buffer.Remove(first.Key);
            _nextPacketNumber = first.Key + 1;
            released.Add(first.Value.Value);

            while (_buffer.Remove(_nextPacketNumber, out var contiguous))
            {
                released.Add(contiguous.Value);
                _nextPacketNumber++;
            }
        }

        return released;
    }
}
