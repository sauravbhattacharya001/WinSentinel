using Microsoft.Win32;

namespace WinSentinel.Core.Services;

/// <summary>
/// One open handle to the registry Run key. The seam exists so the
/// register/unregister logic — retry on transient contention, read-back
/// verification, never claiming a write that did not land — can be
/// tested against an in-memory fake. The previous tests mutated the
/// real HKCU Run key: on a developer machine they unregistered the
/// installed app, and on CI they flaked whenever the registry was
/// briefly contended (main CI, 2026-12-09: all three live-registry
/// tests failed in Release while Debug passed).
/// </summary>
internal interface IStartupRunKey : IDisposable
{
    object? GetValue(string name);
    void SetValue(string name, string value);
    void DeleteValue(string name);
}

/// <summary>
/// Opens the registry Run key, or returns null when the key does not
/// exist. Implementations may throw <see cref="IOException"/> for
/// transient contention; callers retry those and only those.
/// </summary>
internal interface IStartupRunKeyStore
{
    IStartupRunKey? Open(bool writable);
}

/// <summary>
/// Manages Windows startup registration for WinSentinel via registry Run key.
/// </summary>
public static class StartupManager
{
    private const string RunKeyPath = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
    private const string AppName = "WinSentinel";
    private const int MaxAttempts = 3;
    private const int RetryDelayMs = 50;

    private static readonly IStartupRunKeyStore RegistryStore = new RegistryRunKeyStore();

    /// <summary>
    /// Check if WinSentinel is registered to start with Windows.
    /// </summary>
    public static bool IsRegistered()
    {
        return IsRegistered(RegistryStore);
    }

    internal static bool IsRegistered(IStartupRunKeyStore store)
    {
        try
        {
            using var key = store.Open(writable: false);
            return key?.GetValue(AppName) != null;
        }
        catch
        {
            return false;
        }
    }

    /// <summary>
    /// Register WinSentinel to start with Windows.
    /// Returns false unless the value was verified written: a previous
    /// version returned true when <c>OpenSubKey</c> yielded null
    /// (<c>key?.SetValue</c> no-ops), reporting success for a registration
    /// that never landed — the read-back assert in the tests then failed
    /// instead. Opening the Run key can also fail transiently while the
    /// registry is under load, so retry briefly before giving up.
    /// </summary>
    public static bool Register(string? exePath = null)
    {
        return Register(exePath, RegistryStore, RetryDelayMs);
    }

    internal static bool Register(string? exePath, IStartupRunKeyStore store, int retryDelayMs)
    {
        exePath ??= GetExecutablePath();
        if (string.IsNullOrEmpty(exePath)) return false;

        // Add --minimized flag so it starts in tray
        var command = $"\"{exePath}\" --minimized";

        return TryWithRetry(store, retryDelayMs, key =>
        {
            key.SetValue(AppName, command);
            return key.GetValue(AppName) is string written && written == command;
        });
    }

    /// <summary>
    /// Unregister WinSentinel from Windows startup.
    /// Returns false unless the value was verified gone (same transient-open
    /// retry and read-back verification as <see cref="Register(string)"/>).
    /// </summary>
    public static bool Unregister()
    {
        return Unregister(RegistryStore, RetryDelayMs);
    }

    internal static bool Unregister(IStartupRunKeyStore store, int retryDelayMs)
    {
        return TryWithRetry(store, retryDelayMs, key =>
        {
            if (key.GetValue(AppName) != null)
            {
                key.DeleteValue(AppName);
            }

            return key.GetValue(AppName) == null;
        });
    }

    /// <summary>
    /// Set startup registration based on the enabled flag.
    /// </summary>
    public static bool SetStartup(bool enabled, string? exePath = null)
    {
        return SetStartup(enabled, exePath, RegistryStore, RetryDelayMs);
    }

    internal static bool SetStartup(bool enabled, string? exePath, IStartupRunKeyStore store, int retryDelayMs)
    {
        return enabled
            ? Register(exePath, store, retryDelayMs)
            : Unregister(store, retryDelayMs);
    }

    /// <summary>
    /// Run one register/unregister attempt against a writable Run key,
    /// retrying only the transient failures: the key momentarily
    /// missing (null open) or <see cref="IOException"/> contention.
    /// Any other failure is final — retrying an access-denied would
    /// only delay the honest false. The operation's own return value
    /// is the read-back verdict and is never retried into a claim:
    /// if the value did not land as written, that is reported, not
    /// papered over.
    /// </summary>
    private static bool TryWithRetry(
        IStartupRunKeyStore store, int retryDelayMs, Func<IStartupRunKey, bool> operation)
    {
        for (var attempt = 0; attempt < MaxAttempts; attempt++)
        {
            try
            {
                using var key = store.Open(writable: true);
                if (key == null)
                {
                    Thread.Sleep(retryDelayMs);
                    continue;
                }

                return operation(key);
            }
            catch (IOException)
            {
                // Transient registry contention — retry.
                Thread.Sleep(retryDelayMs);
            }
            catch
            {
                return false;
            }
        }

        return false;
    }

    /// <summary>
    /// Authoritative outcome of a "start with Windows" toggle request.
    /// <see cref="IsRegistered"/> is the state the registry actually
    /// holds after the attempt; <see cref="Succeeded"/> is true only
    /// when the registry agrees with what was requested.
    /// </summary>
    public sealed record StartupToggleOutcome(bool IsRegistered, bool Succeeded);

    /// <summary>
    /// Resolve a startup-toggle request against the registry state that
    /// actually resulted. The registry is the truth: a failed apply
    /// leaves the previous state in place, and a success claim is only
    /// believed when the registry agrees with it — the same read-back
    /// rule <see cref="Register(string)"/> and <see cref="Unregister()"/>
    /// already apply to their own writes. Callers must persist and display
    /// <see cref="StartupToggleOutcome.IsRegistered"/>, never the state
    /// that was merely requested.
    /// </summary>
    public static StartupToggleOutcome ResolveStartupToggle(bool requested, bool applySucceeded, bool isRegistered)
    {
        return new StartupToggleOutcome(
            IsRegistered: isRegistered,
            Succeeded: applySucceeded && isRegistered == requested);
    }

    private static string GetExecutablePath()
    {
        return Environment.ProcessPath ?? string.Empty;
    }

    /// <summary>
    /// The production store: the real HKCU Run key. Deliberately thin —
    /// every decision lives in the testable logic above; this only
    /// translates between the seam and <see cref="RegistryKey"/>.
    /// </summary>
    private sealed class RegistryRunKeyStore : IStartupRunKeyStore
    {
        public IStartupRunKey? Open(bool writable)
        {
            var key = Registry.CurrentUser.OpenSubKey(RunKeyPath, writable);
            return key == null ? null : new RegistryRunKey(key);
        }
    }

    private sealed class RegistryRunKey : IStartupRunKey
    {
        private readonly RegistryKey _key;

        public RegistryRunKey(RegistryKey key)
        {
            _key = key;
        }

        public object? GetValue(string name)
        {
            return _key.GetValue(name);
        }

        public void SetValue(string name, string value)
        {
            _key.SetValue(name, value, RegistryValueKind.String);
        }

        public void DeleteValue(string name)
        {
            _key.DeleteValue(name, throwOnMissingValue: false);
        }

        public void Dispose()
        {
            _key.Dispose();
        }
    }
}
