using System.Globalization;
using System.Runtime.CompilerServices;
using Xunit;

namespace Bower.UnitTests.PropertyTesting;

/// <summary>Tracks branch hits across iterations to guard against degenerate generators.</summary>
internal sealed class PropertyCoverage
{
    private readonly Dictionary<string, int> hits = new(StringComparer.Ordinal);

    public void Hit(string label) =>
        hits[label] = hits.TryGetValue(label, out int count) ? count + 1 : 1;

    public int Count(string label) => hits.TryGetValue(label, out int count) ? count : 0;

    public void RequireAtLeast(string label, int minimum)
    {
        int actual = Count(label);
        Assert.True(actual >= minimum, $"Property coverage '{label}' hit {actual} time(s); expected at least {minimum}.");
    }
}

/// <summary>
/// Zero-dependency property-based and stateful model-based test runner with deterministic
/// seeding, delta-debugging shrinking, and <c>BOWER_PBT_SEED</c> single-seed replay.
/// </summary>
internal static class Property
{
    private const ulong DefaultBaseSeed = 0xB0FE_2026_1203_0001UL;

    public static void ForAll<T>(
        Gen<T> generator,
        Action<T> check,
        int iterations = 200,
        int shrinkBudget = 200,
        Action<PropertyCoverage>? verifyCoverage = null,
        [CallerMemberName] string? testName = null) =>
        ForAll(generator, (value, _) => check(value), iterations, shrinkBudget, verifyCoverage, testName);

    public static void ForAll<T>(
        Gen<T> generator,
        Action<T, PropertyCoverage> check,
        int iterations = 200,
        int shrinkBudget = 200,
        Action<PropertyCoverage>? verifyCoverage = null,
        [CallerMemberName] string? testName = null)
    {
        (ulong? pinnedSeed, int count, int budget) = ResolveSettings(iterations, shrinkBudget);
        PropertyCoverage coverage = new();
        ulong nameHash = HashName(testName ?? "property");

        int total = pinnedSeed.HasValue ? 1 : count;
        for (int i = 0; i < total; i++)
        {
            ulong seed = pinnedSeed ?? (DefaultBaseSeed ^ nameHash ^ ((ulong)i * 0x9E3779B97F4A7C15UL));
            PropertyRandom random = new(seed);
            T sample = generator.Generate(random);
            try
            {
                check(sample, coverage);
            }
            catch (Exception failure)
            {
                (T shrunk, Exception shrunkFailure, int shrinks) = ShrinkSync(sample, failure, generator.Shrink, v => check(v, new PropertyCoverage()), budget);
                Assert.Fail(FormatFailure(testName, seed, i, shrinks, shrunk, shrunkFailure));
            }
        }

        if (!pinnedSeed.HasValue)
        {
            verifyCoverage?.Invoke(coverage);
        }
    }

    public static Task ForAllAsync<T>(
        Gen<T> generator,
        Func<T, Task> check,
        int iterations = 100,
        int shrinkBudget = 120,
        Action<PropertyCoverage>? verifyCoverage = null,
        [CallerMemberName] string? testName = null) =>
        ForAllAsync(generator, (value, _) => check(value), iterations, shrinkBudget, verifyCoverage, testName);

    public static async Task ForAllAsync<T>(
        Gen<T> generator,
        Func<T, PropertyCoverage, Task> check,
        int iterations = 100,
        int shrinkBudget = 120,
        Action<PropertyCoverage>? verifyCoverage = null,
        [CallerMemberName] string? testName = null)
    {
        (ulong? pinnedSeed, int count, int budget) = ResolveSettings(iterations, shrinkBudget);
        PropertyCoverage coverage = new();
        ulong nameHash = HashName(testName ?? "property");

        int total = pinnedSeed.HasValue ? 1 : count;
        for (int i = 0; i < total; i++)
        {
            ulong seed = pinnedSeed ?? (DefaultBaseSeed ^ nameHash ^ ((ulong)i * 0x9E3779B97F4A7C15UL));
            PropertyRandom random = new(seed);
            T sample = generator.Generate(random);
            try
            {
                await check(sample, coverage);
            }
            catch (Exception failure)
            {
                (T shrunk, Exception shrunkFailure, int shrinks) = await ShrinkAsync(
                    sample,
                    failure,
                    generator.Shrink,
                    v => check(v, new PropertyCoverage()),
                    budget);
                Assert.Fail(FormatFailure(testName, seed, i, shrinks, shrunk, shrunkFailure));
            }
        }

        if (!pinnedSeed.HasValue)
        {
            verifyCoverage?.Invoke(coverage);
        }
    }

    /// <summary>
    /// Runs stateful command sequences against a fresh <typeparamref name="TModel"/> and
    /// <typeparamref name="TSut"/> per seed, delta-debugging any failing command trace down to a
    /// minimal reproducer.
    /// </summary>
    public static async Task ModelAsync<TModel, TSut, TCmd>(
        Func<Task<(TModel Model, TSut Sut, Func<ValueTask> Dispose)>> create,
        Func<PropertyRandom, TModel, TCmd> nextCommand,
        Func<TModel, TSut, TCmd, PropertyCoverage, Task> executeAndAssert,
        int seeds = 30,
        int steps = 35,
        int shrinkBudget = 80,
        Action<PropertyCoverage>? verifyCoverage = null,
        [CallerMemberName] string? testName = null)
    {
        (ulong? pinnedSeed, int seedCount, int budget) = ResolveSettings(seeds, shrinkBudget);
        PropertyCoverage coverage = new();
        ulong nameHash = HashName(testName ?? "model");
        int total = pinnedSeed.HasValue ? 1 : seedCount;

        for (int i = 0; i < total; i++)
        {
            ulong seed = pinnedSeed ?? (DefaultBaseSeed ^ nameHash ^ ((ulong)i * 0x9E3779B97F4A7C15UL));
            PropertyRandom random = new(seed);
            List<TCmd> trace = new(steps);

            (TModel model, TSut sut, Func<ValueTask> dispose) = await create();
            try
            {
                for (int step = 0; step < steps; step++)
                {
                    TCmd command = nextCommand(random, model);
                    trace.Add(command);
                    try
                    {
                        await executeAndAssert(model, sut, command, coverage);
                    }
                    catch (Exception failure)
                    {
                        await dispose();
                        (IReadOnlyList<TCmd> shrunk, Exception shrunkFailure, int shrinks) = await ShrinkAsync<IReadOnlyList<TCmd>>(
                            trace,
                            failure,
                            list => Gen.ShrinkList(list, minLength: 1),
                            async candidate =>
                            {
                                (TModel m2, TSut s2, Func<ValueTask> d2) = await create();
                                try
                                {
                                    PropertyCoverage scratch = new();
                                    foreach (TCmd cmd in candidate)
                                    {
                                        await executeAndAssert(m2, s2, cmd, scratch);
                                    }
                                }
                                finally
                                {
                                    await d2();
                                }
                            },
                            budget);
                        string formattedTrace = string.Join(Environment.NewLine, shrunk.Select((c, idx) => $"  [{idx}] {c}"));
                        Assert.Fail(FormatFailure(testName, seed, i, shrinks, Environment.NewLine + formattedTrace, shrunkFailure));
                        return;
                    }
                }
            }
            finally
            {
                await dispose();
            }
        }

        if (!pinnedSeed.HasValue)
        {
            verifyCoverage?.Invoke(coverage);
        }
    }

    private static (T Best, Exception Failure, int Shrinks) ShrinkSync<T>(
        T current,
        Exception failure,
        Func<T, IEnumerable<T>> shrink,
        Action<T> check,
        int budget)
    {
        int attempts = 0;
        int shrinks = 0;
        bool improved = true;
        while (improved && attempts < budget)
        {
            improved = false;
            foreach (T candidate in shrink(current))
            {
                if (++attempts > budget)
                {
                    break;
                }

                try
                {
                    check(candidate);
                }
                catch (Exception nextFailure)
                {
                    current = candidate;
                    failure = nextFailure;
                    shrinks++;
                    improved = true;
                    break;
                }
            }
        }

        return (current, failure, shrinks);
    }

    private static async Task<(T Best, Exception Failure, int Shrinks)> ShrinkAsync<T>(
        T current,
        Exception failure,
        Func<T, IEnumerable<T>> shrink,
        Func<T, Task> check,
        int budget)
    {
        int attempts = 0;
        int shrinks = 0;
        bool improved = true;
        while (improved && attempts < budget)
        {
            improved = false;
            foreach (T candidate in shrink(current))
            {
                if (++attempts > budget)
                {
                    break;
                }

                try
                {
                    await check(candidate);
                }
                catch (Exception nextFailure)
                {
                    current = candidate;
                    failure = nextFailure;
                    shrinks++;
                    improved = true;
                    break;
                }
            }
        }

        return (current, failure, shrinks);
    }

    private static (ulong? PinnedSeed, int Iterations, int ShrinkBudget) ResolveSettings(int defaultIterations, int defaultShrinkBudget)
    {
        ulong? pinned = ulong.TryParse(Environment.GetEnvironmentVariable("BOWER_PBT_SEED"), NumberStyles.Integer, CultureInfo.InvariantCulture, out ulong seed)
            ? seed
            : null;
        int iterations = int.TryParse(Environment.GetEnvironmentVariable("BOWER_PBT_ITERATIONS"), NumberStyles.Integer, CultureInfo.InvariantCulture, out int overrideIters) && overrideIters > 0
            ? overrideIters
            : defaultIterations;
        int budget = int.TryParse(Environment.GetEnvironmentVariable("BOWER_PBT_SHRINK_BUDGET"), NumberStyles.Integer, CultureInfo.InvariantCulture, out int overrideBudget) && overrideBudget >= 0
            ? overrideBudget
            : defaultShrinkBudget;
        return (pinned, iterations, budget);
    }

    private static ulong HashName(string name)
    {
        ulong hash = 14695981039346656037UL;
        foreach (char c in name)
        {
            hash ^= c;
            hash *= 1099511628211UL;
        }

        return hash;
    }

    private static string FormatFailure<T>(
        string? testName,
        ulong seed,
        int iteration,
        int shrinks,
        T counterexample,
        Exception failure) =>
        $"Property '{testName}' failed on iteration {iteration} (seed {seed}, {shrinks} shrink(s)).{Environment.NewLine}" +
        $"Replay: BOWER_PBT_SEED={seed} dotnet test --project tests/Bower.UnitTests -- --filter-method \"*{testName}*\"{Environment.NewLine}" +
        $"Counterexample: {counterexample}{Environment.NewLine}" +
        $"Failure: {failure.GetType().Name}: {failure.Message}";
}
