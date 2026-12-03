using System.Text;
using Bower.Persistence;
using Bower.Source.File;
using Bower.UnitTests.PropertyTesting;
using Xunit;

namespace Bower.UnitTests.Properties;

/// <summary>
/// Stateful model-based property tests for <see cref="FileTailReader"/> and
/// <see cref="EfSourceCursorStore"/> mined from 105f6c9, 3fdc4c4, 4c98084, a03af24, and 98e598a.
/// </summary>
public sealed class FileTailAndCursorModelPropertyTests
{
    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    private enum TailOp
    {
        AppendNormal,
        AppendOversized,
        RenameRotate,
        CopyTruncate,
        Read,
        AdvanceCursorValid,
        AdvanceCursorStale
    }

    private sealed record TailCmd(TailOp Op, int Count);

    private sealed class TailModel
    {
        public required string Path { get; init; }
        public required string RotatedPath { get; init; }
        public FileTailCursor? Cursor { get; set; }
        public long CursorVersion { get; set; }
        public int Sequence { get; set; } = 1;
        public HashSet<string> DeliveredLines { get; } = new(StringComparer.Ordinal);
        public bool Rotated { get; set; }
    }

    [Fact]
    public async Task FileTailReaderAndCursorStore_MaintainBoundedOffsetsAndMonotonicCasVersions()
    {
        FileTailReaderOptions options = new()
        {
            MaxLineBytes = 128,
            MaxBytesPerBatch = 1_024,
            MaxLinesPerBatch = 10,
            StartAtEnd = false
        };

        await Property.ModelAsync<TailModel, EfSourceCursorStore, TailCmd>(
            create: async () =>
            {
                SqliteTemporaryDirectory dir = new();
                string logPath = System.IO.Path.Combine(dir.Path, "app.log");
                // Seed initial >= 64 byte header line so file has a stable identity.
                string seedLine = "init-0 " + new string('x', 70) + "\n";
                System.IO.File.WriteAllText(logPath, seedLine, Encoding.UTF8);

                EfSourceCursorStore cursorStore = new(System.IO.Path.Combine(dir.Path, "cursors.db"));
                await cursorStore.InitializeAsync(Cancellation);

                TailModel model = new()
                {
                    Path = logPath,
                    RotatedPath = logPath + ".1"
                };

                return (model, cursorStore, () =>
                {
                    dir.Dispose();
                    return ValueTask.CompletedTask;
                }
                );
            },
            nextCommand: (r, _) =>
            {
                TailOp op = r.Pick<TailOp>(
                [
                    TailOp.AppendNormal, TailOp.AppendNormal, TailOp.AppendOversized,
                    TailOp.RenameRotate, TailOp.CopyTruncate, TailOp.Read, TailOp.Read,
                    TailOp.AdvanceCursorValid, TailOp.AdvanceCursorStale
                ]);
                return new TailCmd(op, r.NextInt(1, 5));
            },
            executeAndAssert: async (model, cursorStore, cmd, cov) =>
            {
                switch (cmd.Op)
                {
                    case TailOp.AppendNormal:
                        {
                            StringBuilder sb = new();
                            for (int i = 0; i < cmd.Count; i++)
                            {
                                sb.Append("line-").Append(model.Sequence++).Append(' ').Append('a', 64).Append('\n');
                            }

                            System.IO.File.AppendAllText(model.Path, sb.ToString(), Encoding.UTF8);
                            cov.Hit("append");
                            break;
                        }

                    case TailOp.AppendOversized:
                        {
                            // Exceeds MaxLineBytes (128); must discard cleanly without livelocking.
                            System.IO.File.AppendAllText(model.Path, new string('O', 300) + "\n", Encoding.UTF8);
                            cov.Hit("oversized");
                            break;
                        }

                    case TailOp.RenameRotate when System.IO.File.Exists(model.Path):
                        {
                            System.IO.File.Move(model.Path, model.RotatedPath, overwrite: true);
                            System.IO.File.WriteAllText(
                                model.Path,
                                $"rot-{model.Sequence++} " + new string('r', 70) + "\n",
                                Encoding.UTF8);
                            model.Rotated = true;
                            cov.Hit("rename-rotate");
                            break;
                        }

                    case TailOp.CopyTruncate when System.IO.File.Exists(model.Path):
                        {
                            System.IO.File.Copy(model.Path, model.RotatedPath, overwrite: true);
                            System.IO.File.WriteAllText(
                                model.Path,
                                $"ct-{model.Sequence++} " + new string('c', 70) + "\n",
                                Encoding.UTF8);
                            model.Rotated = true;
                            cov.Hit("copytruncate");
                            break;
                        }

                    case TailOp.Read:
                        {
                            FileTailBatch batch = FileTailReader.Read(model.Path, model.RotatedPath, model.Cursor, options, Cancellation);
                            Assert.True(batch.Cursor.Offset >= 0);
                            foreach (FileTailLine line in batch.Lines)
                            {
                                Assert.True(line.Bytes.Length <= options.MaxLineBytes);
                                if (!model.Rotated && !line.Oversized)
                                {
                                    string text = Encoding.UTF8.GetString(line.Bytes);
                                    Assert.True(model.DeliveredLines.Add(text), $"Duplicate line delivered without rotation: {text}");
                                }
                            }

                            model.Cursor = batch.Cursor;
                            cov.Hit("read");
                            break;
                        }

                    case TailOp.AdvanceCursorValid when model.Cursor is not null:
                        {
                            bool ok = await cursorStore.TryAdvanceAsync(
                                "file-tail-pbt",
                                model.CursorVersion,
                                model.Cursor.Serialize(),
                                TestEvents.Now,
                                Cancellation);
                            Assert.True(ok);
                            model.CursorVersion++;
                            cov.Hit("cursor-advance");
                            break;
                        }

                    case TailOp.AdvanceCursorStale when model.Cursor is not null && model.CursorVersion > 0:
                        {
                            bool ok = await cursorStore.TryAdvanceAsync(
                                "file-tail-pbt",
                                model.CursorVersion - 1,
                                model.Cursor.Serialize(),
                                TestEvents.Now,
                                Cancellation);
                            Assert.False(ok);
                            cov.Hit("cursor-stale-rejected");
                            break;
                        }
                }
            },
            seeds: 12,
            steps: 25,
            verifyCoverage: c =>
            {
                c.RequireAtLeast("append", 20);
                c.RequireAtLeast("oversized", 5);
                c.RequireAtLeast("read", 20);
                c.RequireAtLeast("cursor-advance", 5);
            });
    }
}
