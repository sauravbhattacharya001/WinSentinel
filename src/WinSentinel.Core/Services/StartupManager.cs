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
    private const string MinimizedArgument = "--minimized";
    private const int MaxAttempts = 3;
    private const int RetryDelayMs = 50;

    private static readonly IStartupRunKeyStore RegistryStore = new RegistryRunKeyStore();

    /// <summary>
    /// Check if this executable is registered to start with Windows.
    /// </summary>
    public static bool IsRegistered()
    {
        return IsRegistered(null, RegistryStore, File.Exists);
    }

    /// <summary>
    /// Check if <paramref name="exePath"/> (the current executable when
    /// null) is the program the Run value will actually launch at logon.
    /// Mere existence of the value is not registration: a stale path
    /// left by a moved install, a garbage value, a value of the wrong
    /// registry type, a command for a different executable, unexpected
    /// arguments, or a target file that no longer exists all read as
    /// not registered, so the settings toggle shows the truth and
    /// toggling on repairs the entry by overwriting it. The only
    /// commands accepted are the one <see cref="Register(string)"/>
    /// writes (<c>"path" --minimized</c>) and the same executable with
    /// no arguments, quoted or unquoted.
    /// </summary>
    public static bool IsRegistered(string? exePath)
    {
        return IsRegistered(exePath, RegistryStore, File.Exists);
    }

    internal static bool IsRegistered(
        string? exePath, IStartupRunKeyStore store, Func<string, bool> fileExists)
    {
        exePath ??= GetExecutablePath();
        if (!TryNormalizeExePath(exePath, out var expectedPath)
            || !ExistsSafely(fileExists, expectedPath))
        {
            return false;
        }

        try
        {
            using var key = store.Open(writable: false);
            return key?.GetValue(AppName) is string command
                && IsCommandForExecutable(command, expectedPath);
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
    /// The executable path is validated before anything is written:
    /// whitespace, a relative path, an embedded quote, an environment
    /// variable reference (the value is written as REG_SZ, which does
    /// not expand variables), a non-.exe target, or a file that does
    /// not exist would each produce an entry that launches nothing —
    /// or something else — at logon while claiming success. The path
    /// is canonicalized before writing, so the stored command is
    /// always <c>"fully-qualified-path" --minimized</c>.
    /// </summary>
    public static bool Register(string? exePath = null)
    {
        return Register(exePath, RegistryStore, RetryDelayMs, File.Exists);
    }

    internal static bool Register(
        string? exePath, IStartupRunKeyStore store, int retryDelayMs,
        Func<string, bool> fileExists)
    {
        exePath ??= GetExecutablePath();
        if (!TryNormalizeExePath(exePath, out var normalizedPath)
            || !ExistsSafely(fileExists, normalizedPath))
        {
            return false;
        }

        // Add --minimized flag so it starts in tray
        var command = $"\"{normalizedPath}\" {MinimizedArgument}";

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
    /// Whatever the value currently holds is removed, so unregistering
    /// also clears a stale or garbage entry.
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
    /// Set startup registration based on the enabled flag. Disabling
    /// never consults <paramref name="exePath"/>: removing the entry
    /// must work even when the executable it points at is gone.
    /// </summary>
    public static bool SetStartup(bool enabled, string? exePath = null)
    {
        return SetStartup(enabled, exePath, RegistryStore, RetryDelayMs, File.Exists);
    }

    internal static bool SetStartup(
        bool enabled, string? exePath, IStartupRunKeyStore store, int retryDelayMs,
        Func<string, bool> fileExists)
    {
        return enabled
            ? Register(exePath, store, retryDelayMs, fileExists)
            : Unregister(store, retryDelayMs);
    }

    /// <summary>
    /// Validate an executable path and canonicalize it (full path,
    /// backslash separators, dot segments collapsed). Rejects anything
    /// that cannot be the target of the quoted Run command this class
    /// writes: empty or whitespace, control characters, the characters
    /// Windows forbids in paths (<c>" &lt; &gt; | * ?</c>), a colon
    /// anywhere but the drive-letter separator (which also excludes
    /// alternate-data-stream suffixes), an environment variable
    /// reference (a literal <c>%</c> with no closing partner is a legal
    /// folder name and stays legal), device paths
    /// (<c>\\?\</c>, <c>\\.\</c>), relative paths of every flavor
    /// (bare, drive-relative, root-relative), and non-.exe targets.
    /// </summary>
    internal static bool TryNormalizeExePath(string? exePath, out string normalizedPath)
    {
        normalizedPath = string.Empty;
        if (string.IsNullOrWhiteSpace(exePath))
        {
            return false;
        }

        var trimmed = exePath.Trim();
        if (trimmed.Any(c => char.IsControl(c) || c is '"' or '<' or '>' or '|' or '*' or '?'))
        {
            return false;
        }

        if (HasEnvironmentVariableReference(trimmed))
        {
            return false;
        }

        var backslashed = trimmed.Replace('/', '\\');
        if (backslashed.StartsWith(@"\\?\", StringComparison.Ordinal)
            || backslashed.StartsWith(@"\\.\", StringComparison.Ordinal))
        {
            return false;
        }

        if (!Path.IsPathFullyQualified(trimmed))
        {
            return false;
        }

        // Fully qualified means at least "C:\" or a UNC share, so
        // index 2 always exists. A colon from there on is never legal.
        if (trimmed.IndexOf(':', 2) >= 0)
        {
            return false;
        }

        if (!Path.GetExtension(trimmed).Equals(".exe", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        try
        {
            normalizedPath = Path.GetFullPath(trimmed);
        }
        catch (Exception ex) when (ex is ArgumentException
            or NotSupportedException or PathTooLongException)
        {
            return false;
        }

        return true;
    }

    private static bool HasEnvironmentVariableReference(string path)
    {
        var first = path.IndexOf('%');
        return first >= 0 && path.IndexOf('%', first + 1) > first + 1;
    }

    /// <summary>
    /// Whether a Run value is a command that launches
    /// <paramref name="expectedPath"/> (already normalized) with no
    /// arguments or exactly <c>--minimized</c>. Quoted and unquoted
    /// forms are both read; an unquoted path may itself contain
    /// spaces, so each <c>.exe</c> boundary is tried as the split
    /// between executable and arguments. Anything else — a different
    /// executable, extra or unexpected arguments, an unterminated or
    /// empty quote, padding inside the quotes — is not the
    /// registration this class manages.
    /// </summary>
    internal static bool IsCommandForExecutable(string? command, string expectedPath)
    {
        if (string.IsNullOrWhiteSpace(command))
        {
            return false;
        }

        var trimmed = command.Trim();
        if (trimmed[0] == '"')
        {
            var closingQuote = trimmed.IndexOf('"', 1);
            if (closingQuote <= 1)
            {
                return false;
            }

            var exePart = trimmed[1..closingQuote];
            var arguments = trimmed[(closingQuote + 1)..].Trim();
            return exePart == exePart.Trim()
                && IsExpectedExecutable(exePart, expectedPath)
                && IsAcceptedArguments(arguments);
        }

        var searchFrom = 0;
        while (true)
        {
            var exeEnd = trimmed.IndexOf(".exe", searchFrom, StringComparison.OrdinalIgnoreCase);
            if (exeEnd < 0)
            {
                return false;
            }

            exeEnd += ".exe".Length;
            if (exeEnd == trimmed.Length || char.IsWhiteSpace(trimmed[exeEnd]))
            {
                var exePart = trimmed[..exeEnd];
                var arguments = trimmed[exeEnd..].Trim();
                if (IsExpectedExecutable(exePart, expectedPath)
                    && IsAcceptedArguments(arguments))
                {
                    return true;
                }
            }

            searchFrom = exeEnd;
        }
    }

    private static bool IsExpectedExecutable(string exePart, string expectedPath)
    {
        return TryNormalizeExePath(exePart, out var normalized)
            && normalized.Equals(expectedPath, StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsAcceptedArguments(string arguments)
    {
        return arguments.Length == 0
            || arguments.Equals(MinimizedArgument, StringComparison.OrdinalIgnoreCase);
    }

    private static bool ExistsSafely(Func<string, bool> fileExists, string path)
    {
        try
        {
            return fileExists(path);
        }
        catch
        {
            // An existence check that itself fails (unreachable share,
            // permission error) proves nothing launches — report the
            // honest false instead of propagating or assuming.
            return false;
        }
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
    /// <see cref="RegistryKey.GetValue(string)"/> expands environment
    /// variables in REG_EXPAND_SZ values, so an entry written that way
    /// is compared after expansion; a REG_SZ value keeps its literal
    /// <c>%VAR%</c> text and correctly fails the comparison.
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
