namespace Bower.UnitTests.PropertyTesting;

/// <summary>
/// Deterministic 64-bit SplitMix64 PRNG. Unlike <see cref="Random"/>, its stream is fixed
/// across .NET runtimes and architectures so any failing <c>BOWER_PBT_SEED</c> replays identically.
/// </summary>
internal sealed class PropertyRandom(ulong seed)
{
    private ulong state = seed;

    public ulong NextUInt64()
    {
        ulong z = state += 0x9E3779B97F4A7C15UL;
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9UL;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBUL;
        return z ^ (z >> 31);
    }

    public int NextInt(int minInclusive, int maxExclusive)
    {
        ArgumentOutOfRangeException.ThrowIfGreaterThanOrEqual(minInclusive, maxExclusive);
        ulong range = (ulong)((long)maxExclusive - minInclusive);
        return (int)(minInclusive + (long)(NextUInt64() % range));
    }

    public long NextLong(long minInclusive, long maxExclusive)
    {
        ArgumentOutOfRangeException.ThrowIfGreaterThanOrEqual(minInclusive, maxExclusive);
        ulong range = (ulong)(maxExclusive - minInclusive);
        return minInclusive + (long)(NextUInt64() % range);
    }

    public bool NextBool(double probability = 0.5) =>
        (NextUInt64() >> 11) * (1.0 / (1UL << 53)) < probability;

    public T Pick<T>(ReadOnlySpan<T> items) => items[NextInt(0, items.Length)];

    public T Pick<T>(IReadOnlyList<T> items) => items[NextInt(0, items.Count)];

    public byte[] NextBytes(int length)
    {
        byte[] bytes = new byte[length];
        for (int i = 0; i < length; i++)
        {
            bytes[i] = (byte)NextUInt64();
        }

        return bytes;
    }

    public PropertyRandom Fork() => new(NextUInt64());
}
