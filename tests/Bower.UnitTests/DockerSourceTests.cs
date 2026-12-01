using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Bower.Contracts;
using Bower.Source.Docker;

namespace Bower.UnitTests;

public sealed class DockerSourceTests
{
    [Fact]
    public void Catalog_ReturnsOnlyOptedInJsonFileContainers()
    {
        using TemporaryDirectory root = new();
        DockerFixture.Container(root, "a", "web", collect: true);
        DockerFixture.Container(root, "b", "db", collect: false);
        DockerFixture.Container(root, "c", "journald-app", collect: true, driver: "journald");
        Directory.CreateDirectory(Path.Combine(root.Path, "not-a-container"));
        string broken = DockerFixture.Container(root, "d", "broken", collect: true);
        File.WriteAllText(Path.Combine(broken, "config.v2.json"), "{not json");

        DockerCatalogResult result = DockerContainerCatalog.Discover(new DockerCatalogOptions { Root = root.Path });

        DockerContainer container = Assert.Single(result.Containers);
        Assert.Equal("web", container.Name);
        Assert.Equal("example/web:1", container.Image);
        Assert.Equal(1, result.Skipped);
    }

    [Fact]
    public void Catalog_FailsClearlyWhenRootIsNotMounted()
    {
        DirectoryNotFoundException error = Assert.Throws<DirectoryNotFoundException>(() =>
            DockerContainerCatalog.Discover(new DockerCatalogOptions { Root = "/definitely/not/mounted" }));

        Assert.Contains("read-only", error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Reader_StartsAtEndByDefaultAndReadsOnlyNewCompleteLines()
    {
        using TemporaryDirectory root = new();
        DockerContainer container = DockerFixture.Catalogued(root);
        DockerFixture.Append(container, "history before the sidecar started\n");

        DockerLogBatch first = DockerJsonLogReader.Read(container, null, new DockerLogReaderOptions());
        DockerFixture.Append(container, "new line\n");
        DockerFixture.AppendRaw(container, """{"log":"half written""");
        DockerLogBatch second = DockerJsonLogReader.Read(container, first.Cursor, new DockerLogReaderOptions());

        Assert.Empty(first.Records);
        DockerLogRecord record = Assert.Single(second.Records);
        Assert.Equal("new line", record.Text);
        Assert.Equal(record.EndOffset, second.Cursor.Offset);
    }

    [Fact]
    public void Reader_StartsAtEndBeforeLongUnterminatedTail()
    {
        using TemporaryDirectory root = new();
        DockerContainer container = DockerFixture.Catalogued(root);
        DockerFixture.Append(container, "history\n");
        long lastLineEnd = new FileInfo(container.LogPath).Length;
        // Longer than the backwards scan block, so the newline sits in an earlier block.
        DockerFixture.AppendRaw(container, "{\"log\":\"" + new string('x', 10_000));

        DockerLogBatch first = DockerJsonLogReader.Read(container, null, new DockerLogReaderOptions());

        Assert.Empty(first.Records);
        Assert.Equal(lastLineEnd, first.Cursor.Offset);
    }

    [Fact]
    public void Reader_StartsAtZeroWhenNoLineIsComplete()
    {
        using TemporaryDirectory root = new();
        DockerContainer container = DockerFixture.Catalogued(root);
        DockerFixture.AppendRaw(container, "{\"log\":\"" + new string('x', 9_000));

        DockerLogBatch first = DockerJsonLogReader.Read(container, null, new DockerLogReaderOptions());

        Assert.Equal(0, first.Cursor.Offset);
    }

    [Fact]
    public void Reader_ReplaysHistoryWhenConfigured()
    {
        using TemporaryDirectory root = new();
        DockerContainer container = DockerFixture.Catalogued(root);
        DockerFixture.Append(container, "one\n", "two\n");

        DockerLogBatch batch = DockerJsonLogReader.Read(
            container, null, new DockerLogReaderOptions { StartAtEnd = false });

        Assert.Equal(["one", "two"], batch.Records.Select(item => item.Text));
    }

    [Fact]
    public void Reader_JoinsDockerPartialChunksIntoOneLine()
    {
        using TemporaryDirectory root = new();
        DockerContainer container = DockerFixture.Catalogued(root);
        DockerFixture.Append(container, "seed\n");
        DockerLogCursor start = DockerJsonLogReader.Read(container, null, new DockerLogReaderOptions()).Cursor;
        DockerFixture.Append(container, "first half ", "second half\n");

        DockerLogBatch batch = DockerJsonLogReader.Read(container, start, new DockerLogReaderOptions());

        Assert.Equal("first half second half", Assert.Single(batch.Records).Text);
    }

    [Fact]
    public void Reader_LeavesUnfinishedChunkedLineForNextRead()
    {
        using TemporaryDirectory root = new();
        DockerContainer container = DockerFixture.Catalogued(root);
        DockerFixture.Append(container, "seed\n");
        DockerLogCursor start = DockerJsonLogReader.Read(container, null, new DockerLogReaderOptions()).Cursor;
        DockerFixture.Append(container, "done\n", "chunk without end ");

        DockerLogBatch batch = DockerJsonLogReader.Read(container, start, new DockerLogReaderOptions());
        DockerFixture.Append(container, "and its end\n");
        DockerLogBatch next = DockerJsonLogReader.Read(container, batch.Cursor, new DockerLogReaderOptions());

        Assert.Equal("done", Assert.Single(batch.Records).Text);
        Assert.Equal("chunk without end and its end", Assert.Single(next.Records).Text);
    }

    [Fact]
    public void Reader_SkipsMalformedAndOversizedLinesButAdvances()
    {
        using TemporaryDirectory root = new();
        DockerContainer container = DockerFixture.Catalogued(root);
        DockerFixture.Append(container, "seed\n");
        DockerLogCursor start = DockerJsonLogReader.Read(container, null, new DockerLogReaderOptions()).Cursor;
        DockerFixture.AppendRaw(container, "{broken json\n");
        DockerFixture.AppendRaw(container, "[1,2,3]\n");
        DockerFixture.Append(container, new string('x', 5_000) + "\n");
        DockerFixture.Append(container, "kept\n");

        DockerLogBatch batch = DockerJsonLogReader.Read(
            container, start, new DockerLogReaderOptions { MaximumLineBytes = 1_024 });

        Assert.Equal("kept", Assert.Single(batch.Records).Text);
        Assert.Equal(2, batch.Malformed);
        Assert.Equal(1, batch.Oversized);
        Assert.Equal(new FileInfo(container.LogPath).Length, batch.Cursor.Offset);
    }

    [Fact]
    public void Reader_DiscardsOversizedLineAcrossByteBudgetsThenEmitsNextRecordOnce()
    {
        using TemporaryDirectory root = new();
        DockerContainer container = DockerFixture.Catalogued(root);
        DockerFixture.Append(container, "seed\n");
        DockerLogCursor cursor = DockerJsonLogReader.Read(container, null, new DockerLogReaderOptions()).Cursor;
        DockerFixture.AppendOversizedLine(container, chunks: 12, chunkLength: 1_000);
        DockerFixture.Append(container, "Failed password for root from 203.0.113.5 port 22 ssh2\n");
        DockerLogReaderOptions options = new() { MaximumLineBytes = 1_024, MaximumBytesPerBatch = 3_000 };
        long maximumEntryBytes = options.MaximumLineBytes * 2 + 4_096 + 1;

        List<DockerLogRecord> records = [];
        int oversized = 0, polls = 0;
        while (polls++ < 50)
        {
            DockerLogBatch batch = DockerJsonLogReader.Read(container, cursor, options);
            Assert.DoesNotContain("xxxx", batch.Cursor.Serialize(), StringComparison.Ordinal);
            Assert.True(batch.Cursor.Offset - cursor.Offset <= options.MaximumBytesPerBatch + maximumEntryBytes);
            records.AddRange(batch.Records);
            oversized += batch.Oversized;
            if (batch.Cursor == cursor)
            {
                break;
            }

            Assert.True(batch.Cursor.Offset > cursor.Offset);
            cursor = batch.Cursor;
        }

        Assert.True(polls > 3);
        Assert.Equal("Failed password for root from 203.0.113.5 port 22 ssh2", Assert.Single(records).Text);
        Assert.Equal(1, oversized);
        Assert.False(cursor.Discarding);
        Assert.Equal(new FileInfo(container.LogPath).Length, cursor.Offset);
    }

    [Fact]
    public void Reader_KeepsForwardProgressWhenRestartedMidDiscard()
    {
        using TemporaryDirectory root = new();
        DockerContainer container = DockerFixture.Catalogued(root);
        DockerFixture.Append(container, "seed\n");
        DockerLogCursor start = DockerJsonLogReader.Read(container, null, new DockerLogReaderOptions()).Cursor;
        DockerFixture.AppendOversizedLine(container, chunks: 12, chunkLength: 1_000);
        DockerFixture.Append(container, "kept\n");
        DockerLogReaderOptions options = new() { MaximumLineBytes = 1_024, MaximumBytesPerBatch = 3_000 };

        DockerLogBatch first = DockerJsonLogReader.Read(container, start, options);
        string persisted = first.Cursor.Serialize();
        DockerLogCursor restored = DockerLogCursor.Deserialize(persisted)!;

        Assert.Empty(first.Records);
        Assert.Equal(0, first.Oversized);
        Assert.True(restored.Discarding);
        Assert.True(restored.Offset > start.Offset);
        Assert.DoesNotContain("xxxx", persisted, StringComparison.Ordinal);

        List<DockerLogRecord> records = [];
        int oversized = 0;
        DockerLogCursor cursor = restored;
        for (int poll = 0; poll < 50 && records.Count == 0; poll++)
        {
            // Every poll is a fresh process reading the persisted cursor.
            DockerLogBatch batch = DockerJsonLogReader.Read(container, DockerLogCursor.Deserialize(cursor.Serialize()), options);
            Assert.True(batch.Cursor.Offset > cursor.Offset);
            records.AddRange(batch.Records);
            oversized += batch.Oversized;
            cursor = batch.Cursor;
        }

        Assert.Equal("kept", Assert.Single(records).Text);
        Assert.Equal(1, oversized);
        Assert.Empty(DockerJsonLogReader.Read(container, cursor, options).Records);
    }

    [Fact]
    public void Reader_SkipsLineWhoseChunksExceedTheByteBudget()
    {
        using TemporaryDirectory root = new();
        DockerContainer container = DockerFixture.Catalogued(root);
        DockerFixture.Append(container, "seed\n");
        DockerLogCursor cursor = DockerJsonLogReader.Read(container, null, new DockerLogReaderOptions()).Cursor;
        // Under the line limit, but its chunks span more than one byte budget.
        DockerFixture.AppendOversizedLine(container, chunks: 6, chunkLength: 1_000);
        DockerFixture.Append(container, "kept\n");
        DockerLogReaderOptions options = new() { MaximumBytesPerBatch = 2_000 };

        List<DockerLogRecord> records = [];
        int oversized = 0;
        for (int poll = 0; poll < 50 && records.Count == 0; poll++)
        {
            DockerLogBatch batch = DockerJsonLogReader.Read(container, cursor, options);
            Assert.True(batch.Cursor.Offset > cursor.Offset);
            records.AddRange(batch.Records);
            oversized += batch.Oversized;
            cursor = batch.Cursor;
        }

        Assert.Equal("kept", Assert.Single(records).Text);
        Assert.Equal(1, oversized);
    }

    [Fact]
    public void Reader_WaitsForUnfinishedEntryWhileDiscarding()
    {
        using TemporaryDirectory root = new();
        DockerContainer container = DockerFixture.Catalogued(root);
        DockerFixture.Append(container, "seed\n");
        DockerLogCursor start = DockerJsonLogReader.Read(container, null, new DockerLogReaderOptions()).Cursor;
        DockerFixture.AppendOversizedLine(container, chunks: 3, chunkLength: 1_000, terminate: false);
        long unfinishedStart = new FileInfo(container.LogPath).Length;
        DockerFixture.AppendRaw(container, "{\"log\":\"tail of the oversized line");
        DockerLogReaderOptions options = new() { MaximumLineBytes = 1_024 };

        DockerLogBatch waiting = DockerJsonLogReader.Read(container, start, options);
        DockerLogBatch again = DockerJsonLogReader.Read(container, waiting.Cursor, options);
        DockerFixture.AppendRaw(container, "\\n\",\"stream\":\"stdout\"}\n");
        DockerFixture.Append(container, "kept\n");
        DockerLogBatch finished = DockerJsonLogReader.Read(container, again.Cursor, options);

        Assert.Empty(waiting.Records);
        Assert.Equal(0, waiting.Oversized);
        Assert.True(waiting.Cursor.Discarding);
        Assert.Equal(unfinishedStart, waiting.Cursor.Offset);
        Assert.Equal(waiting.Cursor, again.Cursor);
        Assert.Equal("kept", Assert.Single(finished.Records).Text);
        Assert.Equal(1, finished.Oversized);
        Assert.False(finished.Cursor.Discarding);
    }

    [Fact]
    public void Reader_CountsMalformedEntriesWhileDiscarding()
    {
        using TemporaryDirectory root = new();
        DockerContainer container = DockerFixture.Catalogued(root);
        DockerFixture.Append(container, "seed\n");
        DockerLogCursor start = DockerJsonLogReader.Read(container, null, new DockerLogReaderOptions()).Cursor;
        DockerFixture.AppendOversizedLine(container, chunks: 3, chunkLength: 1_000, terminate: false);
        DockerFixture.AppendRaw(container, "{broken json\n");
        DockerFixture.Append(container, "end\n", "kept\n");
        DockerLogReaderOptions options = new() { MaximumLineBytes = 1_024, MaximumBytesPerBatch = 2_000 };

        int malformed = 0, oversized = 0;
        List<DockerLogRecord> records = [];
        DockerLogCursor cursor = start;
        for (int poll = 0; poll < 50 && records.Count == 0; poll++)
        {
            DockerLogBatch batch = DockerJsonLogReader.Read(container, cursor, options);
            Assert.True(batch.Cursor.Offset > cursor.Offset);
            malformed += batch.Malformed;
            oversized += batch.Oversized;
            records.AddRange(batch.Records);
            cursor = batch.Cursor;
        }

        Assert.Equal("kept", Assert.Single(records).Text);
        Assert.Equal(1, malformed);
        Assert.Equal(1, oversized);
    }

    [Fact]
    public void Reader_CarriesDiscardAcrossRotation()
    {
        using TemporaryDirectory root = new();
        DockerContainer container = DockerFixture.Catalogued(root);
        DockerFixture.Append(container, "before rotation\n");
        DockerLogCursor start = DockerJsonLogReader.Read(
            container, null, new DockerLogReaderOptions { StartAtEnd = false }).Cursor;
        DockerFixture.AppendOversizedLine(container, chunks: 3, chunkLength: 1_000, terminate: false);
        File.Move(container.LogPath, container.LogPath + ".1");
        DockerFixture.Append(container, "rest of the oversized line written after rotation\n", "kept\n");
        DockerLogReaderOptions options = new() { MaximumLineBytes = 1_024 };

        DockerLogBatch rotated = DockerJsonLogReader.Read(container, start, options);
        DockerLogBatch current = DockerJsonLogReader.Read(container, rotated.Cursor, options);

        Assert.Empty(rotated.Records);
        Assert.False(rotated.RotationGap);
        Assert.True(rotated.Cursor.Discarding);
        Assert.Equal(0, rotated.Cursor.Offset);
        Assert.Equal("kept", Assert.Single(current.Records).Text);
        Assert.Equal(1, current.Oversized);
        Assert.False(current.RotationGap);
    }

    [Fact]
    public void Reader_ClearsDiscardAfterTruncation()
    {
        using TemporaryDirectory root = new();
        DockerContainer container = DockerFixture.Catalogued(root);
        DockerFixture.Append(container, "a line long enough to fingerprint the file\n");
        DockerLogCursor start = DockerJsonLogReader.Read(container, null, new DockerLogReaderOptions()).Cursor;
        DockerFixture.AppendOversizedLine(container, chunks: 3, chunkLength: 1_000, terminate: false);
        DockerLogBatch discarding = DockerJsonLogReader.Read(
            container, start, new DockerLogReaderOptions { MaximumLineBytes = 1_024 });
        byte[] firstEntry = File.ReadAllLines(container.LogPath)[0].Select(c => (byte)c).Append((byte)'\n').ToArray();
        File.WriteAllBytes(container.LogPath, firstEntry);

        DockerLogBatch batch = DockerJsonLogReader.Read(
            container, discarding.Cursor, new DockerLogReaderOptions { MaximumLineBytes = 1_024 });

        Assert.True(discarding.Cursor.Discarding);
        Assert.True(batch.RotationGap);
        Assert.False(batch.Cursor.Discarding);
        Assert.Equal("a line long enough to fingerprint the file", Assert.Single(batch.Records).Text);
    }

    [Fact]
    public void Reader_RespectsRecordLimitAndResumes()
    {
        using TemporaryDirectory root = new();
        DockerContainer container = DockerFixture.Catalogued(root);
        DockerFixture.Append(container, Enumerable.Range(0, 5).Select(index => $"line {index}\n").ToArray());
        DockerLogReaderOptions options = new() { StartAtEnd = false, MaximumRecordsPerBatch = 2 };

        DockerLogBatch first = DockerJsonLogReader.Read(container, null, options);
        DockerLogBatch second = DockerJsonLogReader.Read(container, first.Cursor, options);

        Assert.Equal(["line 0", "line 1"], first.Records.Select(item => item.Text));
        Assert.Equal(["line 2", "line 3"], second.Records.Select(item => item.Text));
    }

    [Fact]
    public void Reader_RotationWithIdenticalPrefixDrainsBothGenerationsAndAssignsDistinctIds()
    {
        using TemporaryDirectory root = new();
        DockerContainer container = DockerFixture.Catalogued(root);
        string line = "Failed password for invalid user " + new string('a', 70) + " from 192.0.2.1 port 12345 ssh2\n";
        DockerFixture.Append(container, line, "old tail\n");
        DockerLogReaderOptions options = new() { StartAtEnd = false, MaximumRecordsPerBatch = 1 };
        DockerLogBatch first = DockerJsonLogReader.Read(container, null, options);
        File.Move(container.LogPath, container.LogPath + ".1");
        DockerFixture.Append(container, line, "new tail\n");
        DockerLogBatch remaining = DockerJsonLogReader.Read(container, DockerLogCursor.Deserialize(first.Cursor.Serialize()), options);
        Assert.Equal("old tail", Assert.Single(remaining.Records).Text);
        DockerLogBatch switched = DockerJsonLogReader.Read(container, remaining.Cursor, options);
        DockerLogBatch next = DockerJsonLogReader.Read(container, switched.Cursor, options);
        DockerLogRecord oldLine = Assert.Single(first.Records), newLine = Assert.Single(next.Records);
        Assert.Equal(oldLine.FileFingerprint, newLine.FileFingerprint);
        Assert.NotNull(newLine.FileId);
        Assert.NotEqual(oldLine.FileId, newLine.FileId);
        string EventId(DockerLogRecord record)
        {
            using JsonDocument document = JsonDocument.Parse(Mapper().Map(container, record, TestEvents.Now).Json!);
            return document.RootElement.GetProperty("eventId").GetString()!;
        }
        Assert.NotEqual(EventId(oldLine), EventId(newLine));
        Assert.Equal(EventId(newLine), EventId(Assert.Single(DockerJsonLogReader.Read(container, switched.Cursor, options).Records)));
    }

    [Fact]
    public void Reader_DrainsRotatedFileBeforeSwitchingToNewFile()
    {
        using TemporaryDirectory root = new();
        DockerContainer container = DockerFixture.Catalogued(root);
        DockerFixture.Append(container, "before rotation\n");
        DockerLogCursor start = DockerJsonLogReader.Read(
            container, null, new DockerLogReaderOptions { StartAtEnd = false }).Cursor;
        DockerFixture.Append(container, "written just before rotation\n");
        File.Move(container.LogPath, container.LogPath + ".1");
        DockerFixture.Append(container, "first line after rotation\n");

        DockerLogBatch rotated = DockerJsonLogReader.Read(container, start, new DockerLogReaderOptions());
        DockerLogBatch current = DockerJsonLogReader.Read(container, rotated.Cursor, new DockerLogReaderOptions());

        Assert.Equal("written just before rotation", Assert.Single(rotated.Records).Text);
        Assert.False(rotated.RotationGap);
        Assert.Equal(0, rotated.Cursor.Offset);
        Assert.Equal("first line after rotation", Assert.Single(current.Records).Text);
    }

    [Fact]
    public void Reader_FlagsGapWhenRotatedFileIsAlreadyGone()
    {
        using TemporaryDirectory root = new();
        DockerContainer container = DockerFixture.Catalogued(root);
        DockerFixture.Append(container, "old\n");
        DockerLogCursor start = DockerJsonLogReader.Read(
            container, null, new DockerLogReaderOptions { StartAtEnd = false }).Cursor;
        File.Delete(container.LogPath);
        DockerFixture.Append(container, "brand new file\n");

        DockerLogBatch batch = DockerJsonLogReader.Read(container, start, new DockerLogReaderOptions());

        Assert.True(batch.RotationGap);
        Assert.Equal("brand new file", Assert.Single(batch.Records).Text);
    }

    [Fact]
    public void Reader_RestartsAfterTruncation()
    {
        using TemporaryDirectory root = new();
        DockerContainer container = DockerFixture.Catalogued(root);
        DockerFixture.Append(container, "a line long enough to fingerprint the file\n", "second\n");
        DockerLogCursor end = DockerJsonLogReader.Read(container, null, new DockerLogReaderOptions()).Cursor;
        byte[] firstEntry = File.ReadAllLines(container.LogPath)[0].Select(c => (byte)c).Append((byte)'\n').ToArray();
        File.WriteAllBytes(container.LogPath, firstEntry);

        DockerLogBatch batch = DockerJsonLogReader.Read(container, end, new DockerLogReaderOptions());

        Assert.True(batch.RotationGap);
        Assert.Equal("a line long enough to fingerprint the file", Assert.Single(batch.Records).Text);
    }

    [Fact]
    public void Cursor_RoundTripsAndRejectsGarbage()
    {
        DockerLogCursor cursor = new(DockerLogCursor.CurrentSchemaVersion, "abc", 42);

        Assert.Equal(cursor, DockerLogCursor.Deserialize(cursor.Serialize()));
        Assert.Null(DockerLogCursor.Deserialize("{not json"));
        Assert.Null(DockerLogCursor.Deserialize("""{"schemaVersion":9,"fingerprint":"a","offset":1}"""));
        Assert.Null(DockerLogCursor.Deserialize("""{"schemaVersion":1,"fingerprint":"a","offset":-1}"""));
    }

    [Fact]
    public void Cursor_DiscardFlagIsAdditive()
    {
        const string legacy = """{"schemaVersion":1,"fingerprint":"abc","offset":42}""";
        DockerLogCursor discarding = new(DockerLogCursor.CurrentSchemaVersion, "abc", 42, Discarding: true);

        Assert.Equal(new DockerLogCursor(1, "abc", 42), DockerLogCursor.Deserialize(legacy));
        Assert.Equal(legacy, new DockerLogCursor(1, "abc", 42).Serialize());
        Assert.Equal(discarding, DockerLogCursor.Deserialize(discarding.Serialize()));
        Assert.Contains("\"discarding\":true", discarding.Serialize(), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("Failed password for root from 203.0.113.5 port 22 ssh2", "authentication_failure", "root", "203.0.113.5")]
    [InlineData("Failed password for invalid user admin from 198.51.100.9 port 4242 ssh2", "authentication_failure", "admin", "198.51.100.9")]
    [InlineData("Invalid user oracle from 192.0.2.44 port 50022", "authentication_failure", "oracle", "192.0.2.44")]
    [InlineData("error: maximum authentication attempts exceeded for root from 203.0.113.5 port 22 ssh2 [preauth]", "account_lockout", "root", "203.0.113.5")]
    [InlineData("pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=203.0.113.7  user=deploy", "authentication_failure", "deploy", "203.0.113.7")]
    [InlineData("2026/10/07 10:00:00 [error] 29#29: *1 user \"alice\": password mismatch, client: 192.0.2.10, server: _", "authentication_failure", "alice", "192.0.2.10")]
    [InlineData("2026/10/07 10:00:00 [error] 29#29: *2 user \"mallory\" was not found in \"/etc/nginx/.htpasswd\", client: 192.0.2.11, server: _", "authentication_failure", "mallory", "192.0.2.11")]
    public void Mapper_RecognisesAuthenticationSignals(string line, string eventType, string user, string ip)
    {
        DockerContainer container = DockerFixture.InMemory();
        DockerLogRecord record = new(line, "stderr", TestEvents.Now, "fingerprint", 100, 200);

        DockerMappedEvent mapped = Mapper().Map(container, record, TestEvents.Now);

        Assert.Equal(DockerMappingKind.RecognisedSignal, mapped.Kind);
        SecurityEventEnvelope envelope = JsonSerializer.Deserialize<SecurityEventEnvelope>(mapped.Json!, BowerJson.Options)!;
        Assert.Equal(eventType, envelope.EventType);
        Assert.Equal(user, envelope.Actor?.Username);
        Assert.Equal(ip, envelope.Source?.IpAddress);
        Assert.Equal("web", envelope.Application.Name);
        Assert.DoesNotContain(line, mapped.Json!, StringComparison.Ordinal);
    }

    [Fact]
    public void Mapper_RecognisesPamFailureWithoutRemoteHost()
    {
        DockerLogRecord record = new(
            "pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= user=deploy",
            "stderr", null, "fp", 0, 1);

        DockerMappedEvent mapped = Mapper().Map(DockerFixture.InMemory(), record, TestEvents.Now);

        Assert.Equal("pam.auth-failure", mapped.Detector);
        SecurityEventEnvelope envelope = JsonSerializer.Deserialize<SecurityEventEnvelope>(mapped.Json!, BowerJson.Options)!;
        Assert.Equal("deploy", envelope.Actor?.Username);
        Assert.Null(envelope.Source);
    }

    // A match timeout made mapping depend on machine load: under CPU pressure a real pam
    // failure timed out, was skipped and dropped as unrecognised. The linear engine with no
    // timeout keeps the outcome a function of the line alone.
    [Fact]
    public void Mapper_PatternsUseTheLinearEngineWithoutATimeout()
    {
        Regex[] regexes = DockerLogEventMapper.AuthenticationRegexes.ToArray();

        Assert.Equal(6, regexes.Length);
        Assert.All(regexes, regex =>
        {
            Assert.True(regex.Options.HasFlag(RegexOptions.NonBacktracking), regex.ToString());
            Assert.Equal(Regex.InfiniteMatchTimeout, regex.MatchTimeout);
        });
    }

    // The engine change must not change what a pattern selects or captures.
    [Theory]
    [InlineData("Failed password for root from 203.0.113.5 port 22 ssh2")]
    [InlineData("Failed publickey for invalid user admin from 2001:db8::1 port 4242 ssh2")]
    [InlineData("Failed keyboard-interactive/pam for invalid user invalid user x from 198.51.100.9")]
    [InlineData("Failed password for  from 203.0.113.5")]
    [InlineData("Invalid user oracle from 192.0.2.44 port 50022")]
    [InlineData("Invalid user from from from 192.0.2.44")]
    [InlineData("error: MAXIMUM Authentication attempts exceeded for invalid user root from 203.0.113.5 port 22 ssh2 [preauth]")]
    [InlineData("pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=203.0.113.7  user=deploy")]
    [InlineData("pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=  user=deploy")]
    [InlineData("pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= user=deploy")]
    [InlineData("pam_unix(sshd:auth): authentication failure; rhost=203.0.113.7 user=a rhost=198.51.100.1 user=b")]
    [InlineData("pam_unix(sshd:auth): authentication failure; ruser=x rhost=bad-host user=deploy")]
    [InlineData("pam_unix(sshd:auth): authentication failure;user=deploy")]
    [InlineData("pam_unix(login:auth): authentication failure;\tuser=root\n")]
    [InlineData("2026/10/07 10:00:00 [error] 29#29: *1 user \"alice\": password mismatch, client: 192.0.2.10, server: _")]
    [InlineData("user \"\": password mismatch, client: 192.0.2.10")]
    [InlineData("user \"bob\" was not found in \"/a\", client: x\", client: 192.0.2.12")]
    [InlineData("user \"bob\" was not found in \"/a\", client: 192.0.2.12 user \"eve\" was not found in \"/b\", client: 192.0.2.13")]
    [InlineData("GET /index.html 200")]
    public void Mapper_LinearEngineMatchesTheBacktrackingEngine(string line)
    {
        foreach (Regex linear in DockerLogEventMapper.AuthenticationRegexes)
        {
            Regex backtracking = new(linear.ToString(), linear.Options & ~RegexOptions.NonBacktracking);

            Match expected = backtracking.Match(line);
            Match actual = linear.Match(line);

            Assert.Equal(expected.Success, actual.Success);
            Assert.Equal(expected.Index, actual.Index);
            Assert.Equal(expected.Length, actual.Length);
            foreach (string name in new[] { "user", "ip" })
            {
                Assert.Equal(expected.Groups[name].Success, actual.Groups[name].Success);
                Assert.Equal(expected.Groups[name].Value, actual.Groups[name].Value);
            }
        }
    }

    [Fact]
    public void Mapper_MapsAMaximumLengthAdversarialLine()
    {
        // A line at the reader's maximum length still maps. The engine and timeout themselves are
        // pinned by the regex-options test above: a timeout and a non-match both give Unrecognised,
        // so no outcome-only test can tell the two engines apart.
        string head = "pam_unix(sshd:auth): authentication failure;" + string.Concat(Enumerable.Repeat(" rhost=1", 100));
        const string Tail = " user=deploy";
        string line = head + new string(' ', 65_536 - head.Length - Tail.Length) + Tail;

        DockerMappedEvent mapped = Mapper().Map(
            DockerFixture.InMemory(),
            new DockerLogRecord(line, "stderr", null, "fp", 0, 1),
            TestEvents.Now);

        Assert.Equal("pam.auth-failure", mapped.Detector);
    }

    [Fact]
    public void Mapper_UsesStableIdsForTheSameBytes()
    {
        DockerContainer container = DockerFixture.InMemory();
        DockerLogRecord record = new("Invalid user x from 192.0.2.1", "stdout", null, "fp", 10, 50);

        string first = Mapper().Map(container, record, TestEvents.Now).Json!;
        string replay = Mapper().Map(container, record, TestEvents.Now.AddHours(1)).Json!;

        Assert.Equal(EventId(first), EventId(replay));
        Assert.NotEqual(EventId(first), EventId(Mapper().Map(container, record with { StartOffset = 11 }, TestEvents.Now).Json!));
    }

    [Fact]
    public void Mapper_PassesThroughBowerEnvelopesWithContainerLabels()
    {
        DockerContainer container = DockerFixture.InMemory();
        string line = JsonSerializer.Serialize(TestEvents.AuthenticationFailure(TestEvents.Now), BowerJson.Options);

        DockerMappedEvent mapped = Mapper().Map(container, new DockerLogRecord(line, "stdout", null, "fp", 0, 1), TestEvents.Now);

        Assert.Equal(DockerMappingKind.SemanticEvent, mapped.Kind);
        SecurityEventEnvelope envelope = JsonSerializer.Deserialize<SecurityEventEnvelope>(mapped.Json!, BowerJson.Options)!;
        Assert.Equal("event-1", envelope.EventId);
        Assert.Equal("web", envelope.Labels!["docker.containerName"]);
    }

    [Theory]
    [InlineData("GET /index.html 200")]
    [InlineData("{\"level\":\"info\",\"msg\":\"started\"}")]
    [InlineData("{not json at all")]
    [InlineData("   ")]
    public void Mapper_DropsUnrecognisedLines(string line)
    {
        DockerMappedEvent mapped = Mapper().Map(
            DockerFixture.InMemory(),
            new DockerLogRecord(line, "stdout", null, "fp", 0, 1),
            TestEvents.Now);

        Assert.Equal(DockerMappingKind.Unrecognised, mapped.Kind);
        Assert.Null(mapped.Json);
    }

    [Fact]
    public void Mapper_IgnoresInvalidAddressesAndUsesLabels()
    {
        DockerContainer container = DockerFixture.InMemory() with
        {
            Labels = new Dictionary<string, string>
            {
                ["bower.collect"] = "true",
                ["bower.application"] = "customer-portal",
                ["bower.environment"] = "staging"
            }
        };

        string json = Mapper().Map(
            container,
            new DockerLogRecord("Invalid user bob from ::ffff::bad:::1 port 1", "stdout", null, "fp", 0, 1),
            TestEvents.Now).Json!;
        SecurityEventEnvelope envelope = JsonSerializer.Deserialize<SecurityEventEnvelope>(json, BowerJson.Options)!;

        Assert.Null(envelope.Source);
        Assert.Equal("customer-portal", envelope.Application.Name);
        Assert.Equal("staging", envelope.Application.Environment);
    }

    private static DockerLogEventMapper Mapper() => new(new DockerMapperOptions { SidecarId = "sidecar-test" });

    private static string EventId(string json) =>
        JsonElement.Parse(json).GetProperty("eventId").GetString()!;
}

internal static class DockerFixture
{
    public static string Container(
        TemporaryDirectory root,
        string seed,
        string name,
        bool collect,
        string driver = "json-file")
    {
        string id = IdFor(seed);
        string directory = Path.Combine(root.Path, id);
        Directory.CreateDirectory(directory);
        File.WriteAllText(
            Path.Combine(directory, "config.v2.json"),
            JsonSerializer.Serialize(new
            {
                ID = id,
                Name = "/" + name,
                Config = new
                {
                    Image = "example/" + name + ":1",
                    Labels = collect
                        ? new Dictionary<string, string> { ["bower.collect"] = "true" }
                        : new Dictionary<string, string> { ["other"] = "x" }
                }
            }));
        File.WriteAllText(
            Path.Combine(directory, "hostconfig.json"),
            JsonSerializer.Serialize(new { LogConfig = new { Type = driver } }));
        return directory;
    }

    public static DockerContainer Catalogued(TemporaryDirectory root)
    {
        Container(root, "a", "web", collect: true);
        return Assert.Single(DockerContainerCatalog.Discover(new DockerCatalogOptions { Root = root.Path }).Containers);
    }

    public static DockerContainer InMemory() =>
        new(IdFor("a"), "web", "example/web:1", "/tmp/none",
            new Dictionary<string, string> { ["bower.collect"] = "true" });

    public static void Append(DockerContainer container, params string[] logs)
    {
        StringBuilder text = new();
        foreach (string log in logs)
        {
            text.Append(JsonSerializer.Serialize(new { log, stream = "stdout", time = "2026-10-07T10:00:00.123456789Z" }));
            text.Append('\n');
        }

        File.AppendAllText(container.LogPath, text.ToString());
    }

    /// <summary>One logical line as Docker writes it: partial chunks, then a terminating chunk.</summary>
    public static void AppendOversizedLine(DockerContainer container, int chunks, int chunkLength, bool terminate = true)
    {
        string[] logs = Enumerable.Repeat(new string('x', chunkLength), chunks).ToArray();
        Append(container, terminate ? [.. logs, "end\n"] : logs);
    }

    public static void AppendRaw(DockerContainer container, string raw) =>
        File.AppendAllText(container.LogPath, raw);

    private static string IdFor(string seed) =>
        Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(Encoding.UTF8.GetBytes(seed)));
}
