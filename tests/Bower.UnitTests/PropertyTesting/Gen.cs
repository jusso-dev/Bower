namespace Bower.UnitTests.PropertyTesting;

/// <summary>A generator paired with a lazy shrinker producing simpler candidate values.</summary>
internal readonly record struct Gen<T>(
    Func<PropertyRandom, T> Generate,
    Func<T, IEnumerable<T>> Shrink)
{
    public Gen<TResult> Select<TResult>(Func<T, TResult> map)
    {
        Func<PropertyRandom, T> generate = Generate;
        return new(r => map(generate(r)), static _ => []);
    }

    public Gen<TResult> Select<TResult>(Func<T, TResult> map, Func<TResult, IEnumerable<TResult>> shrink)
    {
        Func<PropertyRandom, T> generate = Generate;
        return new(r => map(generate(r)), shrink);
    }

    public Gen<T> Where(Func<T, bool> predicate, int maxAttempts = 64)
    {
        Func<PropertyRandom, T> generate = Generate;
        Func<T, IEnumerable<T>> shrink = Shrink;
        return new Gen<T>(
            r =>
            {
                for (int i = 0; i < maxAttempts; i++)
                {
                    T value = generate(r);
                    if (predicate(value))
                    {
                        return value;
                    }
                }

                throw new InvalidOperationException($"Generator predicate rejected {maxAttempts} consecutive samples.");
            },
            v => shrink(v).Where(predicate));
    }
}

internal static class Gen
{
    public static Gen<T> Constant<T>(T value) =>
        new(_ => value, static _ => []);

    public static Gen<bool> Bool(double probability = 0.5) =>
        new(r => r.NextBool(probability), b => b ? [false] : []);

    public static Gen<int> Int(int minInclusive, int maxExclusive) =>
        new(r => r.NextInt(minInclusive, maxExclusive), v => ShrinkInt(v, minInclusive));

    public static Gen<long> Long(long minInclusive, long maxExclusive) =>
        new(r => r.NextLong(minInclusive, maxExclusive), v => ShrinkLong(v, minInclusive));

    public static Gen<T> Elements<T>(params T[] values) =>
        new(r => r.Pick<T>(values), v => values.Length > 0 && !EqualityComparer<T>.Default.Equals(v, values[0]) ? [values[0]] : []);

    public static Gen<T> OneOf<T>(params Gen<T>[] generators) =>
        new(
            r => generators[r.NextInt(0, generators.Length)].Generate(r),
            v => generators[0].Shrink(v));

    public static Gen<string> StringOf(string alphabet, int minLength, int maxLength) =>
        new(
            r =>
            {
                int length = r.NextInt(minLength, maxLength + 1);
                return string.Create(length, (r, alphabet), static (span, state) =>
                {
                    for (int i = 0; i < span.Length; i++)
                    {
                        span[i] = state.alphabet[state.r.NextInt(0, state.alphabet.Length)];
                    }
                });
            },
            s => ShrinkString(s, minLength));

    public static Gen<byte[]> Bytes(int minLength, int maxLength) =>
        new(
            r => r.NextBytes(r.NextInt(minLength, maxLength + 1)),
            b => ShrinkBytes(b, minLength));

    public static Gen<IReadOnlyList<T>> ListOf<T>(Gen<T> element, int minLength, int maxLength) =>
        new(
            r =>
            {
                int length = r.NextInt(minLength, maxLength + 1);
                T[] items = new T[length];
                for (int i = 0; i < length; i++)
                {
                    items[i] = element.Generate(r);
                }

                return items;
            },
            list => ShrinkList(list, minLength, element.Shrink));

    public static Gen<(T1, T2)> Zip<T1, T2>(Gen<T1> first, Gen<T2> second) =>
        new(
            r => (first.Generate(r), second.Generate(r)),
            pair => ShrinkPair(pair, first.Shrink, second.Shrink));

    public static Gen<(T1, T2, T3)> Zip<T1, T2, T3>(Gen<T1> first, Gen<T2> second, Gen<T3> third) =>
        new(
            r => (first.Generate(r), second.Generate(r), third.Generate(r)),
            triple => ShrinkTriple(triple, first.Shrink, second.Shrink, third.Shrink));

    public static IEnumerable<int> ShrinkInt(int value, int minInclusive)
    {
        if (value <= minInclusive)
        {
            yield break;
        }

        if (minInclusive <= 0 && value > 0)
        {
            yield return 0;
        }
        else if (minInclusive > 0)
        {
            yield return minInclusive;
        }

        int current = value;
        while (current > minInclusive)
        {
            int next = minInclusive + ((current - minInclusive) / 2);
            if (next == current)
            {
                break;
            }

            yield return next;
            current = next;
        }

        if (value - 1 > minInclusive)
        {
            yield return value - 1;
        }
    }

    public static IEnumerable<long> ShrinkLong(long value, long minInclusive)
    {
        if (value <= minInclusive)
        {
            yield break;
        }

        yield return minInclusive <= 0 && value > 0 ? 0L : minInclusive;
        if (value - 1 > minInclusive)
        {
            yield return value - 1;
        }
    }

    public static IEnumerable<string> ShrinkString(string value, int minLength = 0)
    {
        if (value.Length <= minLength)
        {
            yield break;
        }

        if (minLength == 0)
        {
            yield return string.Empty;
        }

        int half = value.Length / 2;
        if (half >= minLength && half < value.Length)
        {
            yield return value[..half];
            yield return value[half..];
        }

        for (int i = 0; i < value.Length && value.Length - 1 >= minLength; i++)
        {
            yield return value.Remove(i, 1);
        }
    }

    public static IEnumerable<byte[]> ShrinkBytes(byte[] value, int minLength = 0)
    {
        if (value.Length <= minLength)
        {
            yield break;
        }

        int half = value.Length / 2;
        if (half >= minLength)
        {
            yield return value[..half];
            yield return value[half..];
        }

        for (int i = 0; i < value.Length && value.Length - 1 >= minLength; i++)
        {
            byte[] next = new byte[value.Length - 1];
            Array.Copy(value, 0, next, 0, i);
            Array.Copy(value, i + 1, next, i, value.Length - i - 1);
            yield return next;
        }
    }

    public static IEnumerable<IReadOnlyList<T>> ShrinkList<T>(
        IReadOnlyList<T> items,
        int minLength = 0,
        Func<T, IEnumerable<T>>? shrinkElement = null)
    {
        int count = items.Count;
        if (count > minLength)
        {
            if (minLength == 0)
            {
                yield return Array.Empty<T>();
            }

            // Delta-debugging: drop halves first, then single elements.
            int half = count / 2;
            if (half >= minLength && half < count)
            {
                yield return items.Take(half).ToArray();
                yield return items.Skip(half).ToArray();
            }

            for (int i = 0; i < count; i++)
            {
                if (count - 1 < minLength)
                {
                    break;
                }

                T[] reduced = new T[count - 1];
                for (int j = 0, k = 0; j < count; j++)
                {
                    if (j != i)
                    {
                        reduced[k++] = items[j];
                    }
                }

                yield return reduced;
            }
        }

        if (shrinkElement is not null)
        {
            for (int i = 0; i < count; i++)
            {
                foreach (T shrunk in shrinkElement(items[i]))
                {
                    T[] copy = items.ToArray();
                    copy[i] = shrunk;
                    yield return copy;
                }
            }
        }
    }

    private static IEnumerable<(T1, T2)> ShrinkPair<T1, T2>(
        (T1, T2) pair,
        Func<T1, IEnumerable<T1>> s1,
        Func<T2, IEnumerable<T2>> s2)
    {
        foreach (T1 a in s1(pair.Item1))
        {
            yield return (a, pair.Item2);
        }

        foreach (T2 b in s2(pair.Item2))
        {
            yield return (pair.Item1, b);
        }
    }

    private static IEnumerable<(T1, T2, T3)> ShrinkTriple<T1, T2, T3>(
        (T1, T2, T3) triple,
        Func<T1, IEnumerable<T1>> s1,
        Func<T2, IEnumerable<T2>> s2,
        Func<T3, IEnumerable<T3>> s3)
    {
        foreach (T1 a in s1(triple.Item1))
        {
            yield return (a, triple.Item2, triple.Item3);
        }

        foreach (T2 b in s2(triple.Item2))
        {
            yield return (triple.Item1, b, triple.Item3);
        }

        foreach (T3 c in s3(triple.Item3))
        {
            yield return (triple.Item1, triple.Item2, c);
        }
    }
}
