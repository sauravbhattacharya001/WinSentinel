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

        var registered = StartupManager.Register(TestExePath, store, retryDelayMs: 0);
        Assert.True(registered);
        Assert.True(store.LastOpenWritable);
        Assert.Equal(ExpectedCommand, store.Values["WinSentinel"]);
        Assert.True(StartupManager.IsRegistered(store));
        Assert.False(store.LastOpenWritable);

        var unregistered = StartupManager.Unregister(store, retryDelayMs: 0);
        Assert.True(unregistered);
        Assert.False(StartupManager.IsRegistered(store));
        Assert.Empty(store.Values);
    }

    [Fact]
    public void SetStartup_EnableAndDisable()
    {
        var store = new FakeRunKeyStore();

        Assert.True(StartupManager.SetStartup(true, TestExePath, store, retryDelayMs: 0));
        Assert.True(StartupManager.IsRegistered(store));

        Assert.True(StartupManager.SetStartup(false, null, store, retryDelayMs: 0));
        Assert.False(StartupManager.IsRegistered(store));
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

        Assert.False(StartupManager.Register(string.Empty, store, retryDelayMs: 0));
        Assert.Equal(0, store.OpenCount);
    }

    [Fact]
    public void Register_NullKeyTwiceThenOpens_RetriesAndSucceeds()
    {
        var store = new FakeRunKeyStore { NullOpensRemaining = 2 };

        Assert.True(StartupManager.Register(TestExePath, store, retryDelayMs: 0));
        Assert.Equal(3, store.OpenCount);
        Assert.Equal(ExpectedCommand, store.Values["WinSentinel"]);
    }

    [Fact]
    public void Register_KeyNeverOpens_FailsAfterExactlyThreeAttempts()
    {
        var store = new FakeRunKeyStore { NullOpensRemaining = int.MaxValue };

        Assert.False(StartupManager.Register(TestExePath, store, retryDelayMs: 0));
        Assert.Equal(3, store.OpenCount);
        Assert.Empty(store.Values);
    }

    [Fact]
    public void Register_IoContentionTwiceThenOpens_RetriesAndSucceeds()
    {
        var store = new FakeRunKeyStore { IoFailuresRemaining = 2 };

        Assert.True(StartupManager.Register(TestExePath, store, retryDelayMs: 0));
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

        Assert.False(StartupManager.Register(TestExePath, store, retryDelayMs: 0));
        Assert.Equal(1, store.OpenCount);
    }

    [Fact]
    public void Register_WriteDoesNotLandAsWritten_ReportsFailure()
    {
        // Read-back verification: a value that comes back different
        // from what was written is not a successful registration.
        var store = new FakeRunKeyStore { CorruptWrites = true };

        Assert.False(StartupManager.Register(TestExePath, store, retryDelayMs: 0));
        Assert.Equal(1, store.OpenCount);
    }

    [Fact]
    public void Register_SetValueIoFailureOnce_RetriesAndSucceeds()
    {
        var store = new FakeRunKeyStore { SetIoFailuresRemaining = 1 };

        Assert.True(StartupManager.Register(TestExePath, store, retryDelayMs: 0));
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

        Assert.False(StartupManager.Register(TestExePath, store, retryDelayMs: 0));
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

        Assert.False(StartupManager.IsRegistered(store));
        Assert.False(store.LastOpenWritable);
    }

    [Fact]
    public void IsRegistered_OpenThrows_IsFalse()
    {
        var store = new FakeRunKeyStore
        {
            OpenException = new UnauthorizedAccessException("denied"),
        };

        Assert.False(StartupManager.IsRegistered(store));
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

        var applied = StartupManager.SetStartup(true, string.Empty, store, retryDelayMs: 0);
        Assert.False(applied);
        Assert.Equal(0, store.OpenCount);

        var outcome = StartupManager.ResolveStartupToggle(
            true, applied, StartupManager.IsRegistered(store));
        Assert.False(outcome.Succeeded);
        Assert.True(outcome.IsRegistered);
        Assert.Equal(ExpectedCommand, store.Values["WinSentinel"]);
    }
}
