using WinSentinel.Core.Services;

namespace WinSentinel.Tests.Services;

/// <summary>
/// Startup registration logic, tested against an in-memory Run key.
/// These tests must never touch the real HKCU Run key again: the
/// previous live-registry tests unregistered the installed app on a
/// developer machine and flaked on CI under registry contention
/// (main CI 2026-12-09, Release: all three failed, Debug passed).
/// The one remaining live check is read-only.
/// </summary>
public class StartupManagerTests
{
    private const string TestExePath = @"C:\NonExistent\WinSentinel.exe";
    private const string ExpectedCommand = "\"C:\\NonExistent\\WinSentinel.exe\" --minimized";
    private const string SpacedExePath = @"C:\Program Files\WinSentinel\WinSentinel.exe";

    // The fake executable does not exist on disk; existence is its own
    // seam so these tests never depend on the host filesystem.
    private static bool AlwaysExists(string _) => true;
    private static bool NeverExists(string _) => false;

    /// <summary>
    /// In-memory Run key store with scriptable transient failures:
    /// null opens (key momentarily missing), IOException opens
    /// (contention), hard failures, and writes/deletes that silently
    /// do not land — the exact failure shapes the production logic
    /// must report honestly instead of claiming success.
    /// </summary>
    private sealed class FakeRunKeyStore : IStartupRunKeyStore
    {
        public Dictionary<string, object?> Values { get; } = new();
        public int OpenCount { get; private set; }
        public bool? LastOpenWritable { get; private set; }

        public int NullOpensRemaining { get; set; }
        public int IoFailuresRemaining { get; set; }
        public Exception? OpenException { get; set; }
        public Exception? SetException { get; set; }
        public int SetIoFailuresRemaining { get; set; }
        public bool CorruptWrites { get; set; }
        public bool DeleteNoOps { get; set; }

        public IStartupRunKey? Open(bool writable)
        {
            OpenCount++;
            LastOpenWritable = writable;

            if (OpenException != null) throw OpenException;
            if (IoFailuresRemaining > 0)
            {
                IoFailuresRemaining--;
                throw new IOException("registry busy");
            }

            if (NullOpensRemaining > 0)
            {
                NullOpensRemaining--;
                return null;
            }

            return new FakeRunKey(this);
        }

        private sealed class FakeRunKey : IStartupRunKey
        {
            private readonly FakeRunKeyStore _store;

            public FakeRunKey(FakeRunKeyStore store)
            {
                _store = store;
            }

            public object? GetValue(string name)
            {
                return _store.Values.TryGetValue(name, out var value) ? value : null;
            }

            public void SetValue(string name, string value)
            {
                if (_store.SetException != null) throw _store.SetException;
                if (_store.SetIoFailuresRemaining > 0)
                {
                    _store.SetIoFailuresRemaining--;
                    throw new IOException("registry busy");
                }

                _store.Values[name] = _store.CorruptWrites ? value + " (tampered)" : value;
            }

            public void DeleteValue(string name)
            {
                if (!_store.DeleteNoOps)
                {
                    _store.Values.Remove(name);
                }
            }

            public void Dispose()
            {
            }
        }
    }

    [Fact]
    public void IsRegistered_LiveRegistry_ReadOnlySmoke()
    {
        // The only live-registry check left, and it only reads.
        var result = StartupManager.IsRegistered();
        Assert.IsType<bool>(result);
    }

    [Fact]
    public void Register_And_Unregister_RoundTrip()
    {
        var store = new FakeRunKeyStore();

        var registered = StartupManager.Register(TestExePath, store, retryDelayMs: 0, AlwaysExists);
        Assert.True(registered);
        Assert.True(store.LastOpenWritable);
        Assert.Equal(ExpectedCommand, store.Values["WinSentinel"]);
        Assert.True(StartupManager.IsRegistered(TestExePath, store, AlwaysExists));
        Assert.False(store.LastOpenWritable);

        var unregistered = StartupManager.Unregister(store, retryDelayMs: 0);
        Assert.True(unregistered);
        Assert.False(StartupManager.IsRegistered(TestExePath, store, AlwaysExists));
        Assert.Empty(store.Values);
    }

    [Fact]
    public void SetStartup_EnableAndDisable()
    {
        var store = new FakeRunKeyStore();

        Assert.True(StartupManager.SetStartup(true, TestExePath, store, retryDelayMs: 0, AlwaysExists));
        Assert.True(StartupManager.IsRegistered(TestExePath, store, AlwaysExists));

        Assert.True(StartupManager.SetStartup(false, null, store, retryDelayMs: 0, AlwaysExists));
        Assert.False(StartupManager.IsRegistered(TestExePath, store, AlwaysExists));
    }

    [Fact]
    public void Unregister_WhenNotRegistered_Succeeds()
    {
        var store = new FakeRunKeyStore();

        Assert.True(StartupManager.Unregister(store, retryDelayMs: 0));
        Assert.True(StartupManager.Unregister(store, retryDelayMs: 0));
    }

    [Fact]
    public void Register_EmptyExePath_FailsWithoutOpeningStore()
    {
        var store = new FakeRunKeyStore();

        Assert.False(StartupManager.Register(string.Empty, store, retryDelayMs: 0, AlwaysExists));
        Assert.Equal(0, store.OpenCount);
    }

    [Fact]
    public void Register_NullKeyTwiceThenOpens_RetriesAndSucceeds()
    {
        var store = new FakeRunKeyStore { NullOpensRemaining = 2 };

        Assert.True(StartupManager.Register(TestExePath, store, retryDelayMs: 0, AlwaysExists));
        Assert.Equal(3, store.OpenCount);
        Assert.Equal(ExpectedCommand, store.Values["WinSentinel"]);
    }

    [Fact]
    public void Register_KeyNeverOpens_FailsAfterExactlyThreeAttempts()
    {
        var store = new FakeRunKeyStore { NullOpensRemaining = int.MaxValue };

        Assert.False(StartupManager.Register(TestExePath, store, retryDelayMs: 0, AlwaysExists));
        Assert.Equal(3, store.OpenCount);
        Assert.Empty(store.Values);
    }

    [Fact]
    public void Register_IoContentionTwiceThenOpens_RetriesAndSucceeds()
    {
        var store = new FakeRunKeyStore { IoFailuresRemaining = 2 };

        Assert.True(StartupManager.Register(TestExePath, store, retryDelayMs: 0, AlwaysExists));
        Assert.Equal(3, store.OpenCount);
    }

    [Fact]
    public void Unregister_IoContentionNeverClears_FailsAfterExactlyThreeAttempts()
    {
        var store = new FakeRunKeyStore { IoFailuresRemaining = int.MaxValue };
        store.Values["WinSentinel"] = ExpectedCommand;

        Assert.False(StartupManager.Unregister(store, retryDelayMs: 0));
        Assert.Equal(3, store.OpenCount);
        // The entry is still there — the failure is reported, not hidden.
        Assert.Equal(ExpectedCommand, store.Values["WinSentinel"]);
    }

    [Fact]
    public void Register_AccessDenied_IsFinalNotRetried()
    {
        var store = new FakeRunKeyStore
        {
            OpenException = new UnauthorizedAccessException("denied"),
        };

        Assert.False(StartupManager.Register(TestExePath, store, retryDelayMs: 0, AlwaysExists));
        Assert.Equal(1, store.OpenCount);
    }

    [Fact]
    public void Register_WriteDoesNotLandAsWritten_ReportsFailure()
    {
        // Read-back verification: a value that comes back different
        // from what was written is not a successful registration.
        var store = new FakeRunKeyStore { CorruptWrites = true };

        Assert.False(StartupManager.Register(TestExePath, store, retryDelayMs: 0, AlwaysExists));
        Assert.Equal(1, store.OpenCount);
    }

    [Fact]
    public void Register_SetValueIoFailureOnce_RetriesAndSucceeds()
    {
        var store = new FakeRunKeyStore { SetIoFailuresRemaining = 1 };

        Assert.True(StartupManager.Register(TestExePath, store, retryDelayMs: 0, AlwaysExists));
        Assert.Equal(2, store.OpenCount);
        Assert.Equal(ExpectedCommand, store.Values["WinSentinel"]);
    }

    [Fact]
    public void Register_SetValueHardFailure_ReportsFailureWithoutRetry()
    {
        var store = new FakeRunKeyStore
        {
            SetException = new UnauthorizedAccessException("denied"),
        };

        Assert.False(StartupManager.Register(TestExePath, store, retryDelayMs: 0, AlwaysExists));
        Assert.Equal(1, store.OpenCount);
        Assert.Empty(store.Values);
    }

    [Fact]
    public void Unregister_DeleteSilentlyNoOps_ReportsFailure()
    {
        var store = new FakeRunKeyStore { DeleteNoOps = true };
        store.Values["WinSentinel"] = ExpectedCommand;

        Assert.False(StartupManager.Unregister(store, retryDelayMs: 0));
        Assert.Equal(ExpectedCommand, store.Values["WinSentinel"]);
    }

    [Fact]
    public void IsRegistered_MissingKey_IsFalse()
    {
        var store = new FakeRunKeyStore { NullOpensRemaining = 1 };

        Assert.False(StartupManager.IsRegistered(TestExePath, store, AlwaysExists));
        Assert.False(store.LastOpenWritable);
    }

    [Fact]
    public void IsRegistered_OpenThrows_IsFalse()
    {
        var store = new FakeRunKeyStore
        {
            OpenException = new UnauthorizedAccessException("denied"),
        };

        Assert.False(StartupManager.IsRegistered(TestExePath, store, AlwaysExists));
    }

    [Theory]
    // requested, applySucceeded, isRegistered, expectedState, expectedSucceeded
    [InlineData(true, true, true, true, true)]    // enable landed
    [InlineData(false, true, false, false, true)] // disable landed
    [InlineData(true, false, false, false, false)] // enable failed, stays off
    [InlineData(false, false, true, true, false)]  // disable failed, stays on
    [InlineData(true, false, true, true, false)]   // enable failed but already on
    [InlineData(false, false, false, false, false)] // disable failed but already off
    [InlineData(true, true, false, false, false)]  // apply claimed success; registry disagrees
    [InlineData(false, true, true, true, false)]   // apply claimed success; registry disagrees
    public void ResolveStartupToggle_RegistryIsTruth(
        bool requested, bool applySucceeded, bool isRegistered,
        bool expectedState, bool expectedSucceeded)
    {
        var outcome = StartupManager.ResolveStartupToggle(requested, applySucceeded, isRegistered);

        Assert.Equal(expectedState, outcome.IsRegistered);
        Assert.Equal(expectedSucceeded, outcome.Succeeded);
    }

    [Fact]
    public void ResolveStartupToggle_FailedApply_ReportsActualRegistryState()
    {
        // An empty exe path makes Register fail without touching the
        // store, so the authoritative state is whatever was already
        // registered — here, a pre-existing entry that must survive.
        var store = new FakeRunKeyStore();
        store.Values["WinSentinel"] = ExpectedCommand;

        var applied = StartupManager.SetStartup(true, string.Empty, store, retryDelayMs: 0, AlwaysExists);
        Assert.False(applied);
        Assert.Equal(0, store.OpenCount);

        var outcome = StartupManager.ResolveStartupToggle(
            true, applied, StartupManager.IsRegistered(TestExePath, store, AlwaysExists));
        Assert.False(outcome.Succeeded);
        Assert.True(outcome.IsRegistered);
        Assert.Equal(ExpectedCommand, store.Values["WinSentinel"]);
    }

    // --- IsRegistered reads the value, not just its existence. A stale
    // path, garbage, or a command for something else must not read as
    // "registered" while nothing (or the wrong thing) launches at logon.

    [Theory]
    // The command Register writes, and equivalent spellings of it.
    [InlineData(TestExePath, ExpectedCommand, true)]
    [InlineData(TestExePath, "\"c:\\nonexistent\\winsentinel.exe\" --MINIMIZED", true)]
    [InlineData(TestExePath, "\"C:\\NonExistent\\WinSentinel.exe\"", true)]
    [InlineData(TestExePath, "C:\\NonExistent\\WinSentinel.exe --minimized", true)]
    [InlineData(TestExePath, "C:\\NonExistent\\WinSentinel.exe", true)]
    [InlineData(TestExePath, "  \"C:\\NonExistent\\WinSentinel.exe\"   --minimized  ", true)]
    [InlineData(TestExePath, "\"C:/NonExistent/WinSentinel.exe\" --minimized", true)]
    [InlineData(TestExePath, "\"C:\\NonExistent\\.\\WinSentinel.exe\" --minimized", true)]
    [InlineData(SpacedExePath, "C:\\Program Files\\WinSentinel\\WinSentinel.exe --minimized", true)]
    [InlineData(SpacedExePath, "\"C:\\Program Files\\WinSentinel\\WinSentinel.exe\" --minimized", true)]
    // Present but not a registration of this executable.
    [InlineData(TestExePath, null, false)]
    [InlineData(TestExePath, "", false)]
    [InlineData(TestExePath, "   ", false)]
    [InlineData(TestExePath, "not a command", false)]
    [InlineData(TestExePath, "\"C:\\OldInstall\\WinSentinel.exe\" --minimized", false)]
    [InlineData(TestExePath, "\"C:\\Windows\\System32\\notepad.exe\" --minimized", false)]
    [InlineData(TestExePath, "\"C:\\NonExistent\\WinSentinel.exe\" --minimized --extra", false)]
    [InlineData(TestExePath, "\"C:\\NonExistent\\WinSentinel.exe\" --uninstall", false)]
    [InlineData(TestExePath, "\"C:\\NonExistent\\WinSentinel.exe\" \"--minimized\"", false)]
    [InlineData(TestExePath, "\"C:\\NonExistent\\WinSentinel.exe --minimized", false)]
    [InlineData(TestExePath, "\"\" --minimized", false)]
    [InlineData(TestExePath, "\" C:\\NonExistent\\WinSentinel.exe\" --minimized", false)]
    [InlineData(TestExePath, "\"C:\\NonExistent\\WinSentinel.exe \" --minimized", false)]
    [InlineData(TestExePath, "\"%LOCALAPPDATA%\\WinSentinel\\WinSentinel.exe\" --minimized", false)]
    [InlineData(TestExePath, "\"WinSentinel.exe\" --minimized", false)]
    [InlineData(TestExePath, "\"C:\\NonExistent\\WinSentinel.dll\" --minimized", false)]
    [InlineData(TestExePath, "\"C:\\NonExistent\\WinSentinel.exe.evil\" --minimized", false)]
    [InlineData(TestExePath, "\"C:\\NonExistent\\WinSentinel.exe:stream\" --minimized", false)]
    [InlineData(TestExePath, "C:\\NonExistent\\WinSentinel.exe.evil --minimized", false)]
    [InlineData(SpacedExePath, "C:\\Program Files\\WinSentinel\\WinSentinel.exe --uninstall", false)]
    public void IsRegistered_RunValueContent(string expectedPath, string? value, bool expected)
    {
        var store = new FakeRunKeyStore();
        store.Values["WinSentinel"] = value;

        Assert.Equal(expected, StartupManager.IsRegistered(expectedPath, store, AlwaysExists));
    }

    public static IEnumerable<object[]> NonStringRunValues()
    {
        yield return new object[] { 1 };
        yield return new object[] { new byte[] { 1, 2, 3 } };
        yield return new object[] { new[] { ExpectedCommand } };
    }

    [Theory]
    [MemberData(nameof(NonStringRunValues))]
    public void IsRegistered_NonStringValue_IsFalse(object value)
    {
        // A DWORD / binary / multi-string under the Run name launches
        // nothing, however plausible its content looks.
        var store = new FakeRunKeyStore();
        store.Values["WinSentinel"] = value;

        Assert.False(StartupManager.IsRegistered(TestExePath, store, AlwaysExists));
    }

    [Fact]
    public void IsRegistered_ExpectedFileMissing_IsFalseWithoutOpeningStore()
    {
        var store = new FakeRunKeyStore();
        store.Values["WinSentinel"] = ExpectedCommand;

        Assert.False(StartupManager.IsRegistered(TestExePath, store, NeverExists));
        Assert.Equal(0, store.OpenCount);
    }

    [Theory]
    [InlineData("   ")]
    [InlineData("WinSentinel.exe")]
    [InlineData("C:\\NonExistent\\WinSentinel.dll")]
    public void IsRegistered_InvalidExpectedPath_IsFalseWithoutOpeningStore(string exePath)
    {
        var store = new FakeRunKeyStore();
        store.Values["WinSentinel"] = ExpectedCommand;

        Assert.False(StartupManager.IsRegistered(exePath, store, AlwaysExists));
        Assert.Equal(0, store.OpenCount);
    }

    [Fact]
    public void IsRegistered_ExistenceCheckThrows_IsFalse()
    {
        var store = new FakeRunKeyStore();
        store.Values["WinSentinel"] = ExpectedCommand;

        Assert.False(StartupManager.IsRegistered(
            TestExePath, store, _ => throw new IOException("share unreachable")));
        Assert.Equal(0, store.OpenCount);
    }

    [Fact]
    public void StaleEntry_ReadsNotRegistered_AndRegisterRepairsIt()
    {
        // The install moved: the entry still points at the old folder.
        // The toggle must show off, and toggling on must overwrite the
        // stale command with the current executable.
        var store = new FakeRunKeyStore();
        store.Values["WinSentinel"] = "\"C:\\OldInstall\\WinSentinel.exe\" --minimized";

        Assert.False(StartupManager.IsRegistered(TestExePath, store, AlwaysExists));
        Assert.True(StartupManager.Register(TestExePath, store, retryDelayMs: 0, AlwaysExists));
        Assert.Equal(ExpectedCommand, store.Values["WinSentinel"]);
        Assert.True(StartupManager.IsRegistered(TestExePath, store, AlwaysExists));
    }

    [Fact]
    public void Unregister_RemovesGarbageValue()
    {
        var store = new FakeRunKeyStore();
        store.Values["WinSentinel"] = "garbage";

        Assert.True(StartupManager.Unregister(store, retryDelayMs: 0));
        Assert.Empty(store.Values);
    }

    // --- Register validates the path before writing anything.

    [Theory]
    [InlineData("   ")]
    [InlineData("WinSentinel.exe")]
    [InlineData("C:WinSentinel.exe")]
    [InlineData("\\WinSentinel.exe")]
    [InlineData("C:\\NonExistent\\WinSentinel.dll")]
    [InlineData("C:\\Non\"Existent\\WinSentinel.exe")]
    [InlineData("C:\\Non<Existent\\WinSentinel.exe")]
    [InlineData("C:\\Non>Existent\\WinSentinel.exe")]
    [InlineData("C:\\Non|Existent\\WinSentinel.exe")]
    [InlineData("C:\\Non*Existent\\WinSentinel.exe")]
    [InlineData("C:\\Non?Existent\\WinSentinel.exe")]
    [InlineData("C:\\Non:Existent\\WinSentinel.exe")]
    [InlineData("C:\\%TEMP%\\WinSentinel.exe")]
    [InlineData("\\\\?\\C:\\NonExistent\\WinSentinel.exe")]
    [InlineData("\\\\.\\C:\\NonExistent\\WinSentinel.exe")]
    [InlineData("C:\\NonExistent\\Win\u0001Sentinel.exe")]
    public void Register_InvalidExePath_FailsWithoutOpeningStore(string exePath)
    {
        var store = new FakeRunKeyStore();

        Assert.False(StartupManager.Register(exePath, store, retryDelayMs: 0, AlwaysExists));
        Assert.Equal(0, store.OpenCount);
        Assert.Empty(store.Values);
    }

    [Fact]
    public void Register_FileMissing_FailsWithoutOpeningStore()
    {
        var store = new FakeRunKeyStore();

        Assert.False(StartupManager.Register(TestExePath, store, retryDelayMs: 0, NeverExists));
        Assert.Equal(0, store.OpenCount);
        Assert.Empty(store.Values);
    }

    [Fact]
    public void Register_ExistenceCheckThrows_FailsWithoutOpeningStore()
    {
        var store = new FakeRunKeyStore();

        Assert.False(StartupManager.Register(
            TestExePath, store, retryDelayMs: 0,
            _ => throw new UnauthorizedAccessException("denied")));
        Assert.Equal(0, store.OpenCount);
        Assert.Empty(store.Values);
    }

    [Fact]
    public void Register_NonCanonicalPath_WritesCanonicalCommand()
    {
        var store = new FakeRunKeyStore();
        string? checkedPath = null;

        var registered = StartupManager.Register(
            "C:/NonExistent/./WinSentinel.exe", store, retryDelayMs: 0,
            path => { checkedPath = path; return true; });

        Assert.True(registered);
        Assert.Equal(TestExePath, checkedPath);
        Assert.Equal(ExpectedCommand, store.Values["WinSentinel"]);
    }

    [Theory]
    [InlineData("  C:\\NonExistent\\WinSentinel.exe  ", TestExePath)]
    [InlineData("C:/NonExistent/./WinSentinel.exe", TestExePath)]
    [InlineData("C:\\NonExistent\\Sub\\..\\WinSentinel.exe", TestExePath)]
    [InlineData("\\\\server\\share\\WinSentinel.exe", "\\\\server\\share\\WinSentinel.exe")]
    [InlineData("C:\\100%\\WinSentinel.exe", "C:\\100%\\WinSentinel.exe")]
    [InlineData("C:\\%%\\WinSentinel.exe", "C:\\%%\\WinSentinel.exe")]
    [InlineData("C:\\WinSentinel.EXE", "C:\\WinSentinel.EXE")]
    public void TryNormalizeExePath_Canonicalizes(string exePath, string expected)
    {
        Assert.True(StartupManager.TryNormalizeExePath(exePath, out var normalized));
        Assert.Equal(expected, normalized);
    }

    [Fact]
    public void SetStartup_DisableIgnoresInvalidPathAndMissingFile()
    {
        // Removing the entry must work even when the executable it
        // points at is gone or the supplied path is nonsense.
        var store = new FakeRunKeyStore();
        store.Values["WinSentinel"] = ExpectedCommand;

        Assert.True(StartupManager.SetStartup(
            false, "   ", store, retryDelayMs: 0, NeverExists));
        Assert.Empty(store.Values);
    }

    [Fact]
    public void PublicOverloads_InvalidOrMissingPath_FailWithoutTouchingRegistry()
    {
        // Validation happens before any registry access, so these are
        // safe to call against the real store.
        Assert.False(StartupManager.IsRegistered("   "));
        Assert.False(StartupManager.IsRegistered(TestExePath));
        Assert.False(StartupManager.Register("   "));
        Assert.False(StartupManager.SetStartup(true, "   "));
    }
}
