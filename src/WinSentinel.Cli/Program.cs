using System.Diagnostics;
using System.Text.Json;
using System.Text.Json.Serialization;
using WinSentinel.Cli;
using WinSentinel.Core.Audits;
using WinSentinel.Core.Interfaces;
using WinSentinel.Core.Models;
using WinSentinel.Core.Plugins;
using WinSentinel.Core.Services;

// ── Entry Point ──────────────────────────────────────────────────────

// Install the child-process reaper *first*, before any audit module can spawn
// `dotnet`/`powershell`/`wmic`/`certutil` workers. This puts the CLI inside a
// Windows Job Object with KILL_ON_JOB_CLOSE, so when this process dies — via
// clean exit, Ctrl+C, taskkill, or shell teardown — the kernel kills every
// descendant process automatically. Closes #193.
ChildProcessReaper.Install();

var options = CliParser.Parse(args);

if (options.Error != null)
{
    ConsoleFormatter.PrintError(options.Error);
    return 3;
}

// Plugin host: discovers signed Pro plugins under %LOCALAPPDATA%\WinSentinel\plugins.
// With the placeholder public key this is a no-op + a single warning log per process,
// so existing OSS users see zero behavior change.
try
{
    var pluginHost = new PluginHost((msg, level) =>
    {
        if (level >= PluginLogLevel.Warning)
            Console.Error.WriteLine($"[plugin:{level.ToString().ToLowerInvariant()}] {msg}");
    });
    pluginHost.LoadAll();
}
catch (Exception ex)
{
    Console.Error.WriteLine($"[plugin:error] plugin host failed: {ex.Message}");
}

return options.Command switch
{
    CliCommand.Help => HandleHelp(),
    CliCommand.Version => HandleVersion(options),
    CliCommand.Score => await HandleScore(options),
    CliCommand.Audit => await HandleAudit(options),
    CliCommand.Pro => ProCommandHandler.Handle(options),
    CliCommand.Plugin => PluginCommandHandler.Handle(options),
    CliCommand.FixAll => await HandleFixAll(options),
    CliCommand.History => HandleHistory(options),
    CliCommand.Baseline => await HandleBaseline(options),
    CliCommand.Checklist => await HandleChecklist(options),
    CliCommand.Profiles => HandleProfiles(options),
    CliCommand.Ignore => IgnoreCommandHandler.Handle(options),
    CliCommand.Trend => HandleTrend(options),
    CliCommand.Timeline => HandleTimeline(options),
    CliCommand.FindingAge => HandleFindingAge(options),
    CliCommand.Status => HandleStatus(options),
    CliCommand.Harden => await HandleHarden(options),
    CliCommand.Policy => PolicyCommandHandler.Handle(options),
    CliCommand.Exemptions => ExemptionCommandHandler.Handle(options),
    CliCommand.Quiz => await HandleQuiz(options),
    CliCommand.RootCause => await HandleRootCause(options),
    CliCommand.Threats => await HandleThreats(options),
    CliCommand.ScheduleOptimize => HandleScheduleOptimize(options),
    CliCommand.Digest => await HandleDigest(options),
    CliCommand.AttackPaths => await HandleAttackPaths(options),
    CliCommand.WhatIf => await HandleWhatIf(options),
    CliCommand.Summary => await HandleSummary(options),
    CliCommand.Cost => await HandleCost(options),
    CliCommand.Benchmark => await HandleBenchmark(options),
    CliCommand.Compliance => await HandleCompliance(options),
    CliCommand.Inventory => HandleInventory(options),
    CliCommand.Tag => HandleTag(options),
    CliCommand.Hotspots => HandleHotspots(options),
    CliCommand.Kpi => HandleKpi(options),
    CliCommand.Sla => await HandleSla(options),
    CliCommand.Coverage => await HandleCoverage(options),
    CliCommand.RiskMatrix => await HandleRiskMatrix(options),
    CliCommand.Noise => HandleNoise(options),
    CliCommand.Gamify => HandleGamify(options),
    CliCommand.Heatmap => HandleHeatmap(options),
    CliCommand.Maturity => await HandleMaturity(options),
    CliCommand.Watch => await HandleWatch(options),
    CliCommand.AttackSurface => await HandleAttackSurface(options),
    CliCommand.Playbook => await HandlePlaybook(options),
    CliCommand.Quick => await HandleQuick(options),
    CliCommand.Habits => HandleHabits(options),
    CliCommand.Grep => await HandleGrep(options),
    CliCommand.DepGraph => await HandleDepGraph(options),
    CliCommand.Triage => await HandleTriage(options),
    CliCommand.Cookbook => await HandleCookbook(options),
    CliCommand.Cluster => await HandleCluster(options),
    CliCommand.Forecast => HandleForecast(options),
    CliCommand.ReportCard => await HandleReportCard(options),
    CliCommand.Burndown => HandleBurndown(options),
    CliCommand.Changelog => HandleChangelog(options),
    CliCommand.Pulse => HandlePulse(options),
    CliCommand.Calendar => HandleCalendar(options),
    CliCommand.Debt => await HandleDebt(options),
    CliCommand.Watchdog => HandleWatchdog(options),
    CliCommand.Patrol => await HandlePatrol(options),
    CliCommand.Radar => HandleRadar(options),
    CliCommand.Genome => HandleGenome(options),
    CliCommand.Correlate => await HandleCorrelate(options),
    CliCommand.Drift => await HandleDrift(options),
    CliCommand.Mission => await HandleMission(options),
    CliCommand.Immune => HandleImmune(options),
    CliCommand.Swarm => await HandleSwarm(options),
    CliCommand.Nerve => await HandleNerve(options),
    CliCommand.Autopsy => await HandleAutopsy(options),
    CliCommand.Weather => HandleWeather(options),
    CliCommand.Mentor => HandleMentor(options),
    CliCommand.Prophecy => HandleProphecy(options),
    CliCommand.Rhythm => HandleRhythm(options),
    CliCommand.Negotiate => HandleNegotiate(options),
    CliCommand.Compass => HandleCompass(options),
    CliCommand.Topology => HandleTopology(options),
    CliCommand.Replay => HandleReplay(options),
    CliCommand.FlightRecorder => HandleFlightRecorder(options),
    CliCommand.Shadow => HandleShadow(options),
    CliCommand.Vitals => HandleVitals(options),
    CliCommand.WarGame => HandleWarGame(options),
    CliCommand.Canary => HandleCanary(options),
    CliCommand.Hunt => await HandleHunt(options),
    CliCommand.Lineage => await HandleLineage(options),
    CliCommand.Beacon => HandleBeacon(options),
    CliCommand.Regression => HandleRegression(options),
    CliCommand.ThreatDna => HandleThreatDna(options),
    CliCommand.KillChain => await HandleKillChain(options),
    CliCommand.InsiderThreat => await HandleInsiderThreat(options),
    CliCommand.Momentum => await HandleMomentum(options),
    CliCommand.LateralMovement => await HandleLateralMovement(options),
    CliCommand.PrivEsc => await HandlePrivEsc(options),
    CliCommand.Decay => await HandleDecay(options),
    CliCommand.Persist => await HandlePersist(options),
    CliCommand.Evasion => await HandleEvasion(options),
    CliCommand.Exfil => await HandleExfil(options),
    CliCommand.CredAccess => await HandleCredAccess(options),
    CliCommand.InitialAccess => await HandleInitialAccess(options),
    CliCommand.Discovery => await HandleDiscovery(options),
    CliCommand.Execution => await HandleExecution(options),
    CliCommand.C2 => await HandleC2(options),
    CliCommand.Impact => await HandleImpact(options),
    CliCommand.Collection => await HandleCollection(options),
    CliCommand.Export => await HandleExport(options),
    CliCommand.SelfUpdate => await SelfUpdateCommandHandler.HandleAsync(options),
    CliCommand.Schedule => WinSentinel.Cli.ScheduledScans.ScheduleCommandHandler.Handle(options),
    CliCommand.Monitor => WinSentinel.Cli.Monitor.MonitorCommandHandler.Handle(options),
    CliCommand.Why => await WhyCommandHandler.HandleAsync(options),
    CliCommand.Agent => await AgentCommandHandler.HandleAsync(options),
    CliCommand.Telemetry => HandleTelemetry(options),
    CliCommand.Badge => await HandleBadge(options),
    _ => HandleHelp()
};

// ── Harden Script Generator ──────────────────────────────────────────

static async Task<int> HandleHarden(CliOptions options)
{
    var (report, engine, elapsed) = await RunAuditAsync(options, suppressOutput: options.Quiet,
        bannerMessage: "Running audit to generate hardening script...");

    var generator = new HardenScriptGenerator();
    var hardenOptions = new HardenScriptOptions
    {
        Interactive = options.HardenInteractive,
        DryRun = options.HardenDryRun,
        IncludeInfo = options.HardenIncludeInfo,
    };

    var script = generator.Generate(report, hardenOptions);

    var outputFile = options.OutputFile ?? "harden.ps1";
    var dir = Path.GetDirectoryName(Path.GetFullPath(outputFile));
    if (!string.IsNullOrEmpty(dir))
    {
        Directory.CreateDirectory(dir);
    }
    File.WriteAllText(outputFile, script);

    if (!options.Quiet)
    {
        var fixableCount = report.Results
            .SelectMany(r => r.Findings)
            .Count(f => f.Severity is Severity.Critical or Severity.Warning && !string.IsNullOrWhiteSpace(f.FixCommand));

        var original = Console.ForegroundColor;
        Console.WriteLine();
        Console.ForegroundColor = ConsoleColor.Green;
        Console.WriteLine($"  ✓ Hardening script saved to {outputFile}");
        Console.ForegroundColor = ConsoleColor.DarkGray;
        Console.WriteLine($"    {fixableCount} fixable findings included");
        Console.ForegroundColor = ConsoleColor.White;
        Console.WriteLine();
        Console.WriteLine("  Usage:");
        Console.ForegroundColor = ConsoleColor.Cyan;
        Console.WriteLine($"    .\\{outputFile}              # Interactive mode (prompts per fix)");
        Console.ForegroundColor = ConsoleColor.DarkGray;
        Console.WriteLine();
        Console.WriteLine("  Generation options:");
        Console.WriteLine("    --no-prompt       Skip prompts (auto-apply all)");
        Console.WriteLine("    --dry-run         Preview without executing");
        Console.WriteLine("    --include-info    Include info-level fixes too");
        Console.WriteLine("    -o <file>         Custom output path (default: harden.ps1)");
        Console.ForegroundColor = original;
        Console.WriteLine();
    }

    return 0;
}

// ── Status Dashboard ─────────────────────────────────────────────────

static int HandleStatus(CliOptions options)
{
    using var historyService = new AuditHistoryService();
    historyService.EnsureDatabase();

    var ignoreService = new IgnoreRuleService();
    var baselineService = new BaselineService();

    // Gather data
    var recentRuns = historyService.GetRecentRuns(5);
    var ignoreRules = ignoreService.GetActiveRules();
    var baselines = baselineService.ListBaselines();
    var totalScans = historyService.GetRunCount();

    var lastRun = recentRuns.Count > 0 ? recentRuns[0] : null;
    var previousRun = recentRuns.Count > 1 ? recentRuns[1] : null;

    ScoreTrendSummary? trend = null;
    if (recentRuns.Count > 0)
    {
        trend = historyService.GetTrend(30);
    }

    if (options.Json)
    {
        var statusObj = new
        {
            system = new
            {
                machine = Environment.MachineName,
                os = Environment.OSVersion.ToString(),
                user = Environment.UserName,
                is64bit = Environment.Is64BitOperatingSystem,
                processors = Environment.ProcessorCount,
                uptime = TimeSpan.FromMilliseconds(Environment.TickCount64).ToString(@"d\.hh\:mm\:ss"),
                timestamp = DateTimeOffset.Now
            },
            lastScan = lastRun != null ? new
            {
                timestamp = lastRun.Timestamp,
                score = lastRun.OverallScore,
                grade = lastRun.Grade,
                critical = lastRun.CriticalCount,
                warnings = lastRun.WarningCount,
                totalFindings = lastRun.TotalFindings,
                ago = FormatTimeAgo(lastRun.Timestamp)
            } : null,
            scoreTrend = trend != null ? new
            {
                current = trend.CurrentScore,
                previous = trend.PreviousScore,
                change = trend.ScoreChange,
                direction = trend.ChangeDirection,
                best = trend.BestScore,
                bestDate = trend.BestScoreDate,
                worst = trend.WorstScore,
                worstDate = trend.WorstScoreDate,
                average = Math.Round(trend.AverageScore, 1),
                totalScans = trend.TotalScans
            } : null,
            ignoreRules = new
            {
                active = ignoreRules.Count,
            },
            baselines = new
            {
                saved = baselines.Count,
                names = baselines.Select(b => b.Name).ToList()
            },
            totalScans
        };

        var jsonOptions = new JsonSerializerOptions { WriteIndented = true, Converters = { new JsonStringEnumConverter() } };
        var json = JsonSerializer.Serialize(statusObj, jsonOptions);
        WriteOutput(json, options.OutputFile);
        return 0;
    }

    // Console output
    var orig = Console.ForegroundColor;

    Console.WriteLine();
    Console.ForegroundColor = ConsoleColor.Cyan;
    Console.WriteLine("  ╔══════════════════════════════════════════════╗");
    Console.WriteLine("  ║       🛡️  WinSentinel Status Dashboard      ║");
    Console.WriteLine("  ╚══════════════════════════════════════════════╝");
    Console.ForegroundColor = orig;
    Console.WriteLine();

    // ── System Info ──
    Console.ForegroundColor = ConsoleColor.White;
    Console.WriteLine("  SYSTEM");
    Console.ForegroundColor = ConsoleColor.DarkGray;
    Console.WriteLine("  ──────────────────────────────────────────");
    Console.ForegroundColor = orig;
    Console.Write("  Machine:    ");
    Console.ForegroundColor = ConsoleColor.White;
    Console.WriteLine(Environment.MachineName);
    Console.ForegroundColor = orig;
    Console.Write("  OS:         ");
    Console.ForegroundColor = ConsoleColor.White;
    Console.WriteLine(Environment.OSVersion);
    Console.ForegroundColor = orig;
    Console.Write("  User:       ");
    Console.ForegroundColor = ConsoleColor.White;
    Console.WriteLine(Environment.UserName);
    Console.ForegroundColor = orig;
    var uptime = TimeSpan.FromMilliseconds(Environment.TickCount64);
    Console.Write("  Uptime:     ");
    Console.ForegroundColor = ConsoleColor.White;
    Console.WriteLine($"{(int)uptime.TotalDays}d {uptime.Hours}h {uptime.Minutes}m");
    Console.ForegroundColor = orig;
    Console.WriteLine();

    // ── Last Scan ──
    Console.ForegroundColor = ConsoleColor.White;
    Console.WriteLine("  LAST SCAN");
    Console.ForegroundColor = ConsoleColor.DarkGray;
    Console.WriteLine("  ──────────────────────────────────────────");
    Console.ForegroundColor = orig;

    if (lastRun != null)
    {
        Console.Write("  Score:      ");
        var scoreColor = GetScoreColor(lastRun.OverallScore);
        Console.ForegroundColor = scoreColor;
        Console.WriteLine($"{lastRun.OverallScore}/100 ({lastRun.Grade})");
        Console.ForegroundColor = orig;

        Console.Write("  When:       ");
        Console.ForegroundColor = ConsoleColor.White;
        Console.WriteLine($"{lastRun.Timestamp.LocalDateTime:g} ({FormatTimeAgo(lastRun.Timestamp)})");
        Console.ForegroundColor = orig;

        Console.Write("  Findings:   ");
        if (lastRun.CriticalCount > 0)
        {
            Console.ForegroundColor = ConsoleColor.Red;
            Console.Write($"{lastRun.CriticalCount} critical");
            Console.ForegroundColor = orig;
            Console.Write(", ");
        }
        if (lastRun.WarningCount > 0)
        {
            Console.ForegroundColor = ConsoleColor.Yellow;
            Console.Write($"{lastRun.WarningCount} warnings");
            Console.ForegroundColor = orig;
        }
        if (lastRun.CriticalCount == 0 && lastRun.WarningCount == 0)
        {
            Console.ForegroundColor = ConsoleColor.Green;
            Console.Write("All clear!");
            Console.ForegroundColor = orig;
        }
        Console.WriteLine();

        if (previousRun != null)
        {
            var delta = lastRun.OverallScore - previousRun.OverallScore;
            Console.Write("  Change:     ");
            if (delta > 0)
            {
                Console.ForegroundColor = ConsoleColor.Green;
                Console.WriteLine($"↑ +{delta} points (was {previousRun.OverallScore})");
            }
            else if (delta < 0)
            {
                Console.ForegroundColor = ConsoleColor.Red;
                Console.WriteLine($"↓ {delta} points (was {previousRun.OverallScore})");
            }
            else
            {
                Console.ForegroundColor = ConsoleColor.DarkGray;
                Console.WriteLine($"→ No change ({previousRun.OverallScore})");
            }
            Console.ForegroundColor = orig;
        }
    }
    else
    {
        Console.ForegroundColor = ConsoleColor.Yellow;
        Console.WriteLine("  No scans yet. Run: winsentinel --audit");
        Console.ForegroundColor = orig;
    }
    Console.WriteLine();

    // ── 30-Day Trend ──
    if (trend != null && trend.TotalScans >= 2)
    {
        Console.ForegroundColor = ConsoleColor.White;
        Console.WriteLine("  30-DAY TREND");
        Console.ForegroundColor = ConsoleColor.DarkGray;
        Console.WriteLine("  ──────────────────────────────────────────");
        Console.ForegroundColor = orig;

        Console.Write("  Scans:      ");
        Console.ForegroundColor = ConsoleColor.White;
        Console.WriteLine(trend.TotalScans);
        Console.ForegroundColor = orig;

        Console.Write("  Average:    ");
        Console.ForegroundColor = ConsoleColor.White;
        Console.WriteLine($"{trend.AverageScore:F0}/100");
        Console.ForegroundColor = orig;

        if (trend.BestScore.HasValue)
        {
            Console.Write("  Best:       ");
            Console.ForegroundColor = ConsoleColor.Green;
            Console.Write($"{trend.BestScore}/100");
            Console.ForegroundColor = ConsoleColor.DarkGray;
            Console.WriteLine($" ({trend.BestScoreDate?.LocalDateTime:d})");
            Console.ForegroundColor = orig;
        }

        if (trend.WorstScore.HasValue)
        {
            Console.Write("  Worst:      ");
            Console.ForegroundColor = ConsoleColor.Red;
            Console.Write($"{trend.WorstScore}/100");
            Console.ForegroundColor = ConsoleColor.DarkGray;
            Console.WriteLine($" ({trend.WorstScoreDate?.LocalDateTime:d})");
            Console.ForegroundColor = orig;
        }

        // Mini sparkline of recent scores
        if (recentRuns.Count >= 2)
        {
            Console.Write("  Recent:     ");
            var recent = recentRuns.AsEnumerable().Reverse().ToList();
            foreach (var run in recent)
            {
                Console.ForegroundColor = GetScoreColor(run.OverallScore);
                Console.Write($"{run.OverallScore} ");
            }
            Console.ForegroundColor = ConsoleColor.DarkGray;
            Console.Write("(oldest → newest)");
            Console.ForegroundColor = orig;
            Console.WriteLine();
        }

        Console.WriteLine();
    }

    // ── Active Rules & Baselines ──
    Console.ForegroundColor = ConsoleColor.White;
    Console.WriteLine("  CONFIGURATION");
    Console.ForegroundColor = ConsoleColor.DarkGray;
    Console.WriteLine("  ──────────────────────────────────────────");
    Console.ForegroundColor = orig;

    Console.Write("  Ignore rules: ");
    Console.ForegroundColor = ignoreRules.Count > 0 ? ConsoleColor.Yellow : ConsoleColor.DarkGray;
    Console.WriteLine(ignoreRules.Count > 0 ? $"{ignoreRules.Count} active" : "none");
    Console.ForegroundColor = orig;

    Console.Write("  Baselines:    ");
    Console.ForegroundColor = baselines.Count > 0 ? ConsoleColor.Cyan : ConsoleColor.DarkGray;
    Console.WriteLine(baselines.Count > 0 ? $"{baselines.Count} saved ({string.Join(", ", baselines.Select(b => b.Name))})" : "none");
    Console.ForegroundColor = orig;

    Console.Write("  Total scans:  ");
    Console.ForegroundColor = ConsoleColor.White;
    Console.WriteLine(totalScans);
    Console.ForegroundColor = orig;

    Console.Write("  History DB:   ");
    Console.ForegroundColor = ConsoleColor.DarkGray;
    Console.WriteLine(AuditHistoryService.GetDefaultDbPath());
    Console.ForegroundColor = orig;

    Console.WriteLine();

    return 0;
}

static string FormatTimeAgo(DateTimeOffset timestamp)
{
    var elapsed = DateTimeOffset.Now - timestamp;
    if (elapsed.TotalMinutes < 1) return "just now";
    if (elapsed.TotalMinutes < 60) return $"{(int)elapsed.TotalMinutes}m ago";
    if (elapsed.TotalHours < 24) return $"{(int)elapsed.TotalHours}h ago";
    if (elapsed.TotalDays < 7) return $"{(int)elapsed.TotalDays}d ago";
    return $"{(int)(elapsed.TotalDays / 7)}w ago";
}

static ConsoleColor GetScoreColor(int score)
{
    return score switch
    {
        >= 80 => ConsoleColor.Green,
        >= 60 => ConsoleColor.Yellow,
        _ => ConsoleColor.Red
    };
}

// ── Quick Scan ────────────────────────────────────────────────────────

static async Task<int> HandleQuick(CliOptions options)
{
    // Quick scan runs only the most critical modules for a fast health check
    var criticalModules = new List<IAuditModule>
    {
        new FirewallAudit(),
        new DefenderAudit(),
        new UpdateAudit(),
        new AccountAudit(),
        new NetworkAudit(),
    };

    var engine = new AuditEngine(criticalModules);
    var sw = Stopwatch.StartNew();

    if (!options.Quiet && !options.Json)
    {
        var orig = Console.ForegroundColor;
        Console.WriteLine();
        Console.ForegroundColor = ConsoleColor.Cyan;
        Console.WriteLine("  ⚡ WinSentinel Quick Scan");
        Console.ForegroundColor = ConsoleColor.DarkGray;
        Console.WriteLine("  ──────────────────────────────────────────");
        Console.WriteLine("  Running 5 critical modules (Firewall, Defender, Updates, Accounts, Network)");
        Console.ForegroundColor = orig;
        Console.WriteLine();
    }

    var progress = options.Quiet || options.Json
        ? null
        : new Progress<(string module, int current, int total)>(p =>
            ConsoleFormatter.PrintProgress(p.module, p.current, p.total));

    var report = await engine.RunFullAuditAsync(progress);
    sw.Stop();

    if (options.Json)
    {
        var jsonResult = new
        {
            mode = "quick",
            score = report.SecurityScore,
            grade = SecurityScorer.GetGrade(report.SecurityScore),
            critical = report.TotalCritical,
            warnings = report.TotalWarnings,
            totalFindings = report.TotalFindings,
            modulesScanned = criticalModules.Count,
            elapsed = sw.Elapsed.TotalSeconds,
            machine = Environment.MachineName,
            timestamp = DateTimeOffset.UtcNow
        };
        var jsonOptions = new JsonSerializerOptions { WriteIndented = true, Converters = { new JsonStringEnumConverter() } };
        var json = JsonSerializer.Serialize(jsonResult, jsonOptions);
        WriteOutput(json, options.OutputFile);
        return DetermineExitCode(report, options.Threshold);
    }

    if (!options.Quiet)
    {
        ConsoleFormatter.PrintProgressDone(criticalModules.Count, sw.Elapsed);
    }

    // Print compact results
    var orig2 = Console.ForegroundColor;
    Console.WriteLine();

    // Score line
    var scoreColor = report.SecurityScore switch { >= 80 => ConsoleColor.Green, >= 60 => ConsoleColor.Yellow, _ => ConsoleColor.Red };
    Console.Write("  Score: ");
    Console.ForegroundColor = scoreColor;
    Console.Write($"{report.SecurityScore}/100 ({SecurityScorer.GetGrade(report.SecurityScore)})");
    Console.ForegroundColor = ConsoleColor.DarkGray;
    Console.WriteLine($"  [{sw.Elapsed.TotalSeconds:F1}s]");
    Console.ForegroundColor = orig2;
    Console.WriteLine();

    // Module results in compact format
    foreach (var result in report.Results)
    {
        var totalChecks = result.Findings.Count;
        var passCount = result.Findings.Count(f => f.Severity == Severity.Pass || f.Severity == Severity.Info);
        var modScore = totalChecks > 0 ? (int)(100.0 * passCount / totalChecks) : 100;
        var icon = modScore >= 90 ? "✅" : modScore >= 70 ? "⚠️" : "❌";
        var modColor = modScore switch { >= 80 => ConsoleColor.Green, >= 60 => ConsoleColor.Yellow, _ => ConsoleColor.Red };

        Console.Write($"  {icon} ");
        Console.ForegroundColor = ConsoleColor.White;
        Console.Write($"{result.Category,-20}");
        Console.ForegroundColor = modColor;
        Console.Write($"{modScore,3}/100");
        Console.ForegroundColor = ConsoleColor.DarkGray;

        var critCount = result.Findings.Count(f => f.Severity == Severity.Critical);
        var warnCount = result.Findings.Count(f => f.Severity == Severity.Warning);

        if (critCount > 0 || warnCount > 0)
        {
            Console.Write("  (");
            if (critCount > 0)
            {
                Console.ForegroundColor = ConsoleColor.Red;
                Console.Write($"{critCount} critical");
                if (warnCount > 0) { Console.ForegroundColor = ConsoleColor.DarkGray; Console.Write(", "); }
            }
            if (warnCount > 0)
            {
                Console.ForegroundColor = ConsoleColor.Yellow;
                Console.Write($"{warnCount} warning{(warnCount != 1 ? "s" : "")}");
            }
            Console.ForegroundColor = ConsoleColor.DarkGray;
            Console.Write(")");
        }

        Console.ForegroundColor = orig2;
        Console.WriteLine();
    }

    Console.WriteLine();

    // Critical findings summary
    var criticalFindings = report.Results
        .SelectMany(r => r.Findings)
        .Where(f => f.Severity == Severity.Critical)
        .ToList();

    if (criticalFindings.Count > 0)
    {
        Console.ForegroundColor = ConsoleColor.Red;
        Console.WriteLine($"  🚨 {criticalFindings.Count} critical issue{(criticalFindings.Count != 1 ? "s" : "")} found:");
        Console.ForegroundColor = orig2;

        foreach (var f in criticalFindings.Take(5))
        {
            Console.ForegroundColor = ConsoleColor.DarkGray;
            Console.Write("     • ");
            Console.ForegroundColor = ConsoleColor.White;
            Console.WriteLine(f.Title);
        }

        if (criticalFindings.Count > 5)
        {
            Console.ForegroundColor = ConsoleColor.DarkGray;
            Console.WriteLine($"     ... and {criticalFindings.Count - 5} more");
        }
        Console.ForegroundColor = orig2;
        Console.WriteLine();
    }
    else
    {
        Console.ForegroundColor = ConsoleColor.Green;
        Console.WriteLine("  ✅ No critical issues in core security modules!");
        Console.ForegroundColor = orig2;
        Console.WriteLine();
    }

    Console.ForegroundColor = ConsoleColor.DarkGray;
    Console.WriteLine("  Tip: Run --audit for a full 20-module deep scan");
    Console.ForegroundColor = orig2;
    Console.WriteLine();

    return DetermineExitCode(report, options.Threshold);
}

// ── Command Handlers ─────────────────────────────────────────────────
static int HandleHelp()
{
    ConsoleFormatter.PrintHelp();
    return 0;
}

static int HandleVersion(CliOptions options)
{
    // Issue #194: support machine-readable variants for CI/inventory tooling.
    // --quiet wins over --json if somebody passes both, since --quiet is the
    // smaller / more script-friendly contract.
    if (options.Quiet)
    {
        ConsoleFormatter.PrintVersionQuiet();
        return 0;
    }
    if (options.Json)
    {
        ConsoleFormatter.PrintVersionJson();
        return 0;
    }
    ConsoleFormatter.PrintVersion();
    return 0;
}

static async Task<int> HandleScore(CliOptions options)
{
    // If a profile is specified, route to profile audit
    if (!string.IsNullOrEmpty(options.ProfileName))
    {
        return await HandleProfileAudit(options);
    }

    var (report, engine, elapsed) = await RunAuditAsync(options,
        suppressOutput: options.Quiet || options.Json, showScore: false);

    if (options.Json)
    {
        var scoreResult = new
        {
            score = report.SecurityScore,
            grade = SecurityScorer.GetGrade(report.SecurityScore),
            critical = report.TotalCritical,
            warnings = report.TotalWarnings,
            totalFindings = report.TotalFindings,
            machine = Environment.MachineName,
            timestamp = DateTimeOffset.UtcNow
        };
        var jsonOptions = new JsonSerializerOptions { WriteIndented = true, Converters = { new JsonStringEnumConverter() } };
        var json = JsonSerializer.Serialize(scoreResult, jsonOptions);
        WriteOutput(json, options.OutputFile);
    }
    else
    {
        ConsoleFormatter.PrintScore(report.SecurityScore, options.Quiet);
    }

    return DetermineExitCode(report, options.Threshold);
}

static async Task<int> HandleAudit(CliOptions options)
{
    // If a profile is specified, route to profile audit
    if (!string.IsNullOrEmpty(options.ProfileName))
    {
        return await HandleProfileAudit(options);
    }

    var engine = BuildEngine(options.ModulesFilter);
    var sw = Stopwatch.StartNew();

    if (!options.Quiet && !options.Json && !options.Html && !options.Markdown && !options.Csv && !options.Sarif)
    {
        ConsoleFormatter.PrintBanner();
    }

    var progress = options.Quiet || options.Json || options.Html || options.Markdown || options.Csv || options.Sarif
        ? null
        : new Progress<(string module, int current, int total)>(p =>
            ConsoleFormatter.PrintProgress(p.module, p.current, p.total));

    var report = await engine.RunFullAuditAsync(progress);
    sw.Stop();

    // Apply ignore rules if any exist
    var ignoreService = new IgnoreRuleService();
    var activeIgnoreRules = ignoreService.GetActiveRules();
    List<IgnoredFinding>? ignoredFindings = null;
    if (activeIgnoreRules.Count > 0)
    {
        report = ignoreService.ApplyRulesToReport(report, out ignoredFindings);
    }

    if (options.Json)
    {
        var generator = new ReportGenerator();
        var json = generator.GenerateJsonReport(report);
        WriteOutput(json, options.OutputFile);
    }
    else if (options.Html)
    {
        var dashGen = new HtmlDashboardGenerator();
        var dashOptions = new HtmlDashboardOptions
        {
            DarkMode = options.HtmlDark,
            IncludePassedChecks = options.HtmlIncludePass,
            Title = options.HtmlTitle ?? "WinSentinel Security Dashboard"
        };
        var html = dashGen.Generate(report, dashOptions);
        if (options.OutputFile != null)
        {
            dashGen.SaveDashboard(html, options.OutputFile);
        }
        else
        {
            Console.Write(html);
        }

        if (!options.Quiet && options.OutputFile != null)
        {
            var original = Console.ForegroundColor;
            Console.ForegroundColor = ConsoleColor.Green;
            Console.WriteLine($"  ✓ HTML dashboard saved to {options.OutputFile}");
            Console.ForegroundColor = original;
        }
    }
    else if (options.Markdown)
    {
        var generator = new ReportGenerator();
        var markdown = generator.GenerateMarkdownReport(report);
        WriteOutput(markdown, options.OutputFile);

        if (!options.Quiet && options.OutputFile != null)
        {
            var original = Console.ForegroundColor;
            Console.ForegroundColor = ConsoleColor.Green;
            Console.WriteLine($"  ✓ Markdown report saved to {options.OutputFile}");
            Console.ForegroundColor = original;
        }
    }
    else if (options.Sarif)
    {
        var exporter = new SarifExporter();
        var sarif = exporter.GenerateSarif(report, options.SarifIncludePass);
        WriteOutput(sarif, options.OutputFile);

        if (!options.Quiet && options.OutputFile != null)
        {
            var original = Console.ForegroundColor;
            Console.ForegroundColor = ConsoleColor.Green;
            Console.WriteLine($"  ✓ SARIF report saved to {options.OutputFile}");
            Console.ForegroundColor = original;
        }
    }
    else if (options.Csv)
    {
        var generator = new ReportGenerator();
        var csv = generator.GenerateCsvReport(report);
        WriteOutput(csv, options.OutputFile);

        if (!options.Quiet && options.OutputFile != null)
        {
            var original = Console.ForegroundColor;
            Console.ForegroundColor = ConsoleColor.Green;
            Console.WriteLine($"  ✓ CSV report saved to {options.OutputFile}");
            Console.ForegroundColor = original;
        }
    }
    else if (options.Quiet)
    {
        ConsoleFormatter.PrintScore(report.SecurityScore, quiet: true);
    }
    else
    {
        ConsoleFormatter.PrintProgressDone(engine.Modules.Count, sw.Elapsed);
        ConsoleFormatter.PrintScore(report.SecurityScore);
        ConsoleFormatter.PrintSummary(report);
        if (ignoredFindings != null && ignoredFindings.Count > 0)
        {
            ConsoleFormatter.PrintIgnoredSummary(ignoredFindings.Count);
        }
        ConsoleFormatter.PrintModuleTable(report);
        ConsoleFormatter.PrintFindings(report);
        if (options.ShowIgnored && ignoredFindings != null && ignoredFindings.Count > 0)
        {
            ConsoleFormatter.PrintIgnoredFindings(ignoredFindings);
        }
    }

    return DetermineExitCode(report, options.Threshold);
}

static async Task<int> HandleFixAll(CliOptions options)
{
    var fixEngine = new FixEngine();

    var (report, engine, elapsed) = await RunAuditAsync(options,
        suppressOutput: options.Quiet || options.Json,
        bannerMessage: "Running audit before fix...");

    // Collect fixable findings
    var fixableFindings = report.Results
        .SelectMany(r => r.Findings)
        .Where(f => f.Severity is Severity.Critical or Severity.Warning)
        .Where(f => !string.IsNullOrWhiteSpace(f.FixCommand))
        .ToList();

    if (fixableFindings.Count == 0)
    {
        if (!options.Quiet && !options.Json)
        {
            var original = Console.ForegroundColor;
            Console.ForegroundColor = ConsoleColor.Green;
            Console.WriteLine("  ✓ No fixable findings — system is secure!");
            Console.ForegroundColor = original;
            Console.WriteLine();
        }
        return DetermineExitCode(report, options.Threshold);
    }

    if (!options.Quiet && !options.Json)
    {
        Console.WriteLine($"  Fixing {fixableFindings.Count} findings...");
        Console.WriteLine();
    }

    var fixResults = new List<(Finding finding, FixResult result)>();

    foreach (var finding in fixableFindings)
    {
        if (!options.Quiet && !options.Json)
        {
            var original = Console.ForegroundColor;
            Console.ForegroundColor = ConsoleColor.DarkGray;
            Console.Write($"\r  Fixing: {finding.Title,-40}");
            Console.ForegroundColor = original;
        }

        var result = await fixEngine.ExecuteFixAsync(finding);
        fixResults.Add((finding, result));
    }

    if (!options.Quiet && !options.Json)
    {
        Console.Write("\r" + new string(' ', 60) + "\r");
        ConsoleFormatter.PrintFixResults(fixResults);
    }
    else if (options.Json)
    {
        var jsonResults = fixResults.Select(r => new
        {
            finding = r.finding.Title,
            severity = r.finding.Severity.ToString(),
            success = r.result.Success,
            error = r.result.Error,
            command = r.result.Command,
            duration = r.result.Duration.TotalSeconds
        });

        var jsonOptions = new JsonSerializerOptions { WriteIndented = true, Converters = { new JsonStringEnumConverter() } };
        var json = JsonSerializer.Serialize(new
        {
            preFix = new { score = report.SecurityScore, grade = SecurityScorer.GetGrade(report.SecurityScore) },
            fixes = jsonResults,
            totalFixed = fixResults.Count(r => r.result.Success),
            totalFailed = fixResults.Count(r => !r.result.Success)
        }, jsonOptions);
        WriteOutput(json, options.OutputFile);
    }

    return DetermineExitCode(report, options.Threshold);
}

// ── Export Command (F11) ─────────────────────────────────────

/// <summary>
/// `winsentinel export &lt;format&gt;` — portable findings export.
/// Supported formats: json, csv, sarif, markdown (md).
/// Honors -o/--output, --modules, --include-pass.
/// Exit code: 0 on success, 2 if no format / unknown format.
/// </summary>
static async Task<int> HandleExport(CliOptions options)
{
    // F11: portable findings export. Format can be supplied three ways:
    //   1. Positional:  winsentinel export json
    //   2. --format:    winsentinel export --format json
    //   3. Flag form:   winsentinel export --json   (also --csv | --sarif | --markdown)
    // When nothing is supplied we default to JSON — the most CI-friendly format.
    var (resolved, resolveErr) = ExportCommandHelpers.ResolveExportFormat(options);
    if (resolveErr != null)
    {
        ConsoleFormatter.PrintError(resolveErr);
        return 2;
    }
    var fmt = resolved ?? "json";

    // Defense in depth: ResolveExportFormat already rejects unknown explicit
    // formats, but a flag-inferred value must still be one we can emit. Both this
    // check and the message read from ExportCommandHelpers.SupportedFormats.
    if (!ExportCommandHelpers.IsSupportedFormat(fmt))
    {
        ConsoleFormatter.PrintError($"Unknown export format: '{options.ExportFormat}'. Supported: {ExportCommandHelpers.SupportedFormatsList}.");
        return 2;
    }

    // Run audit silently (export is a piped/CI command — chrome would corrupt the stream).
    var (report, _, _) = await RunAuditAsync(options, suppressOutput: true, showScore: false);

    // Apply ignore rules just like --audit does.
    var ignoreService = new IgnoreRuleService();
    if (ignoreService.GetActiveRules().Count > 0)
    {
        report = ignoreService.ApplyRulesToReport(report, out _);
    }

    // SARIF gets the dedicated include-pass flag too, so `--include-pass` and
    // `--sarif-include-pass` are interchangeable on the export command.
    var sarifIncludePass = options.ExportIncludePass || options.SarifIncludePass;

    string content = fmt switch
    {
        "json" => new ReportGenerator().GenerateJsonReport(report),
        "csv" => new ReportGenerator().GenerateCsvReport(report),
        "sarif" => new SarifExporter().GenerateSarif(report, sarifIncludePass),
        "markdown" => new ReportGenerator().GenerateMarkdownReport(report),
        _ => string.Empty
    };

    // If the user gave -o with no extension, append the format-appropriate one
    // so `winsentinel export --sarif -o report` lands as `report.sarif`.
    var outputPath = options.OutputFile;
    if (!string.IsNullOrEmpty(outputPath) && string.IsNullOrEmpty(Path.GetExtension(outputPath)))
    {
        outputPath += ExportCommandHelpers.ExtensionForFormat(fmt);
    }

    WriteOutput(content, outputPath);

    if (outputPath != null && !options.Quiet)
    {
        var original = Console.ForegroundColor;
        Console.ForegroundColor = ConsoleColor.Green;
        Console.WriteLine($"  ✓ {fmt.ToUpperInvariant()} export saved to {outputPath} ({report.TotalFindings} findings)");
        Console.ForegroundColor = original;
    }

    return 0;
}

// ── Helpers ──────────────────────────────────────────────────────────

static int HandleProfiles(CliOptions options)
{
    var profileService = new ComplianceProfileService();

    if (options.Json)
    {
        var profiles = profileService.Profiles.Select(p => new
        {
            name = p.Name,
            displayName = p.DisplayName,
            description = p.Description,
            targetAudience = p.TargetAudience,
            complianceThreshold = p.ComplianceThreshold,
            moduleWeights = p.ModuleWeights,
            severityOverrides = p.SeverityOverrides.Count,
            skippedModules = p.SkippedModules.Count,
            recommendations = p.Recommendations
        });
        var jsonOptions = new JsonSerializerOptions { WriteIndented = true, Converters = { new JsonStringEnumConverter() } };
        var json = JsonSerializer.Serialize(profiles, jsonOptions);
        WriteOutput(json, options.OutputFile);
        return 0;
    }

    ConsoleFormatter.PrintProfileList(profileService.Profiles, options.Quiet);
    return 0;
}

static async Task<int> HandleProfileAudit(CliOptions options)
{
    var profileService = new ComplianceProfileService();
    var profile = profileService.GetProfile(options.ProfileName!);

    if (profile == null)
    {
        ConsoleFormatter.PrintError(
            $"Unknown profile: '{options.ProfileName}'. Available: {string.Join(", ", profileService.ProfileNames)}");
        return 3;
    }

    var engine = BuildEngine(options.ModulesFilter);
    var sw = Stopwatch.StartNew();

    if (!options.Quiet && !options.Json)
    {
        ConsoleFormatter.PrintBanner();
        var original = Console.ForegroundColor;
        Console.ForegroundColor = ConsoleColor.Cyan;
        Console.Write($"  Profile: ");
        Console.ForegroundColor = ConsoleColor.White;
        Console.Write(profile.DisplayName);
        Console.ForegroundColor = ConsoleColor.DarkGray;
        Console.WriteLine($"  (threshold: {profile.ComplianceThreshold}/100)");
        Console.ForegroundColor = original;
        Console.WriteLine();
    }

    var progress = options.Quiet || options.Json
        ? null
        : new Progress<(string module, int current, int total)>(p =>
            ConsoleFormatter.PrintProgress(p.module, p.current, p.total));

    var report = await engine.RunFullAuditAsync(progress);
    sw.Stop();

    if (!options.Quiet && !options.Json)
    {
        ConsoleFormatter.PrintProgressDone(engine.Modules.Count, sw.Elapsed);
    }

    var complianceResult = profileService.ApplyProfile(profile, report);

    if (options.Json)
    {
        var jsonResult = new
        {
            profile = new
            {
                name = profile.Name,
                displayName = profile.DisplayName,
                complianceThreshold = profile.ComplianceThreshold
            },
            originalScore = complianceResult.OriginalScore,
            originalGrade = complianceResult.OriginalGrade,
            adjustedScore = complianceResult.AdjustedScore,
            adjustedGrade = complianceResult.AdjustedGrade,
            isCompliant = complianceResult.IsCompliant,
            overridesApplied = complianceResult.OverridesApplied,
            modulesSkipped = complianceResult.ModulesSkipped,
            modulesWeighted = complianceResult.ModulesWeighted,
            moduleScores = complianceResult.ModuleScores.Select(m => new
            {
                category = m.Category,
                originalScore = m.OriginalScore,
                weight = m.Weight,
                skipped = m.Skipped,
                findings = m.FindingCount,
                overrides = m.OverridesInModule
            }),
            appliedOverrides = complianceResult.AppliedOverrides.Select(o => new
            {
                finding = o.FindingTitle,
                originalSeverity = o.OriginalSeverity.ToString(),
                newSeverity = o.NewSeverity.ToString(),
                reason = o.Reason,
                module = o.ModuleCategory
            }),
            recommendations = complianceResult.Recommendations,
            timestamp = complianceResult.CheckedAt
        };
        var jsonOptions = new JsonSerializerOptions { WriteIndented = true, Converters = { new JsonStringEnumConverter() } };
        var json = JsonSerializer.Serialize(jsonResult, jsonOptions);
        WriteOutput(json, options.OutputFile);
    }
    else
    {
        ConsoleFormatter.PrintComplianceResult(complianceResult, options.Quiet);
    }

    // Exit code: 0 if compliant, 1 if not, 2 if critical issues
    if (report.TotalCritical > 0 && !complianceResult.IsCompliant) return 2;
    return complianceResult.IsCompliant ? 0 : 1;
}

static async Task<int> HandleChecklist(CliOptions options)
{
    var planner = new RemediationPlanner();

    var (report, engine, elapsed) = await RunAuditAsync(options,
        suppressOutput: options.Quiet || options.Json, showScore: false,
        bannerMessage: "Running audit to generate remediation checklist...");

    var plan = planner.GeneratePlan(report);

    if (options.Json)
    {
        var jsonOptions = new JsonSerializerOptions { WriteIndented = true, Converters = { new JsonStringEnumConverter() } };
        var json = JsonSerializer.Serialize(new
        {
            generatedAt = plan.GeneratedAt,
            currentScore = plan.CurrentScore,
            currentGrade = plan.CurrentGrade,
            projectedScore = plan.ProjectedScore,
            projectedGrade = plan.ProjectedGrade,
            totalImpact = plan.TotalImpact,
            totalItems = plan.TotalItems,
            autoFixableCount = plan.AutoFixableCount,
            quickWins = plan.QuickWins.Select(FormatChecklistItem),
            mediumEffort = plan.MediumEffort.Select(FormatChecklistItem),
            majorChanges = plan.MajorChanges.Select(FormatChecklistItem)
        }, jsonOptions);
        WriteOutput(json, options.OutputFile);
    }
    else
    {
        ConsoleFormatter.PrintChecklist(plan, options.Quiet);
    }

    return DetermineExitCode(report, options.Threshold);
}

static object FormatChecklistItem(RemediationItem item) => new
{
    step = item.StepNumber,
    title = item.Title,
    description = item.Description,
    severity = item.Severity.ToString(),
    category = item.Category,
    impact = item.Impact,
    effort = item.Effort,
    estimatedTime = item.EstimatedTime,
    remediation = item.Remediation,
    fixCommand = item.FixCommand,
    hasAutoFix = item.HasAutoFix
};

static async Task<int> HandleBaseline(CliOptions options)
{
    var baselineService = new BaselineService();

    return options.BaselineAction switch
    {
        BaselineAction.Save => await HandleBaselineSave(baselineService, options),
        BaselineAction.List => HandleBaselineList(baselineService, options),
        BaselineAction.Check => await HandleBaselineCheck(baselineService, options),
        BaselineAction.Delete => HandleBaselineDelete(baselineService, options),
        _ => HandleBaselineList(baselineService, options)
    };
}

static async Task<int> HandleBaselineSave(BaselineService baselineService, CliOptions options)
{
    var name = options.BaselineName!;
    var engine = BuildEngine(options.ModulesFilter);
    var sw = Stopwatch.StartNew();

    if (!options.Quiet && !options.Json)
    {
        ConsoleFormatter.PrintBanner();
        Console.WriteLine("  Running audit to capture baseline...");
        Console.WriteLine();
    }

    var progress = options.Quiet || options.Json
        ? null
        : new Progress<(string module, int current, int total)>(p =>
            ConsoleFormatter.PrintProgress(p.module, p.current, p.total));

    var report = await engine.RunFullAuditAsync(progress);
    sw.Stop();

    if (!options.Quiet && !options.Json)
    {
        ConsoleFormatter.PrintProgressDone(engine.Modules.Count, sw.Elapsed);
    }

    try
    {
        var baseline = baselineService.SaveBaseline(name, report, options.BaselineDescription, options.Force);

        if (options.Json)
        {
            var jsonResult = new
            {
                action = "saved",
                name = baseline.Name,
                description = baseline.Description,
                score = baseline.OverallScore,
                grade = baseline.Grade,
                totalFindings = baseline.TotalFindings,
                critical = baseline.CriticalCount,
                warnings = baseline.WarningCount,
                modules = baseline.ModuleScores.Count,
                createdAt = baseline.CreatedAt,
                machine = baseline.MachineName
            };
            var jsonOptions = new JsonSerializerOptions { WriteIndented = true, Converters = { new JsonStringEnumConverter() } };
            var json = JsonSerializer.Serialize(jsonResult, jsonOptions);
            WriteOutput(json, options.OutputFile);
        }
        else
        {
            ConsoleFormatter.PrintBaselineSaved(baseline);
        }

        return 0;
    }
    catch (InvalidOperationException ex)
    {
        if (options.Json)
        {
            WriteOutput($"{{\"error\": \"{ex.Message}\"}}", options.OutputFile);
        }
        else
        {
            ConsoleFormatter.PrintError(ex.Message);
        }
        return 3;
    }
    catch (ArgumentException ex)
    {
        if (options.Json)
        {
            WriteOutput($"{{\"error\": \"{ex.Message}\"}}", options.OutputFile);
        }
        else
        {
            ConsoleFormatter.PrintError(ex.Message);
        }
        return 3;
    }
}

static int HandleBaselineList(BaselineService baselineService, CliOptions options)
{
    var baselines = baselineService.ListBaselines();

    if (baselines.Count == 0)
    {
        if (options.Json)
        {
            WriteOutput("[]", options.OutputFile);
        }
        else if (!options.Quiet)
        {
            var original = Console.ForegroundColor;
            Console.ForegroundColor = ConsoleColor.Yellow;
            Console.WriteLine("  No saved baselines found. Create one with: winsentinel --baseline save <name>");
            Console.ForegroundColor = original;
            Console.WriteLine();
        }
        return 0;
    }

    if (options.Json)
    {
        var jsonOptions = new JsonSerializerOptions { WriteIndented = true, Converters = { new JsonStringEnumConverter() } };
        var json = JsonSerializer.Serialize(baselines.Select(b => new
        {
            name = b.Name,
            description = b.Description,
            score = b.OverallScore,
            grade = b.Grade,
            totalFindings = b.TotalFindings,
            critical = b.CriticalCount,
            warnings = b.WarningCount,
            createdAt = b.CreatedAt,
            machine = b.MachineName
        }), jsonOptions);
        WriteOutput(json, options.OutputFile);
    }
    else
    {
        ConsoleFormatter.PrintBaselineList(baselines, options.Quiet);
    }

    return 0;
}

static async Task<int> HandleBaselineCheck(BaselineService baselineService, CliOptions options)
{
    var name = options.BaselineName!;

    if (!baselineService.BaselineExists(name))
    {
        if (options.Json)
        {
            WriteOutput($"{{\"error\": \"Baseline '{name}' not found.\"}}", options.OutputFile);
        }
        else
        {
            ConsoleFormatter.PrintError($"Baseline '{name}' not found. Use --baseline list to see saved baselines.");
        }
        return 3;
    }

    var engine = BuildEngine(options.ModulesFilter);
    var sw = Stopwatch.StartNew();

    if (!options.Quiet && !options.Json)
    {
        ConsoleFormatter.PrintBanner();
        Console.WriteLine($"  Checking against baseline '{name}'...");
        Console.WriteLine();
    }

    var progress = options.Quiet || options.Json
        ? null
        : new Progress<(string module, int current, int total)>(p =>
            ConsoleFormatter.PrintProgress(p.module, p.current, p.total));

    var report = await engine.RunFullAuditAsync(progress);
    sw.Stop();

    if (!options.Quiet && !options.Json)
    {
        ConsoleFormatter.PrintProgressDone(engine.Modules.Count, sw.Elapsed);
    }

    var checkResult = baselineService.CheckBaseline(name, report);

    if (options.Json)
    {
        var jsonResult = new
        {
            baseline = new
            {
                name = checkResult.Baseline.Name,
                score = checkResult.Baseline.OverallScore,
                grade = checkResult.Baseline.Grade,
                createdAt = checkResult.Baseline.CreatedAt
            },
            current = new
            {
                score = checkResult.CurrentScore,
                grade = SecurityScorer.GetGrade(checkResult.CurrentScore)
            },
            scoreChange = checkResult.ScoreChange,
            passed = checkResult.Passed,
            regressions = checkResult.Regressions.Select(f => new
            {
                title = f.Title,
                severity = f.Severity,
                module = f.ModuleName,
                description = f.Description,
                remediation = f.Remediation
            }),
            resolved = checkResult.Resolved.Select(f => new
            {
                title = f.Title,
                severity = f.Severity,
                module = f.ModuleName
            }),
            moduleDeviations = checkResult.ModuleDeviations.Select(d => new
            {
                module = d.Category,
                baselineScore = d.BaselineScore,
                currentScore = d.CurrentScore,
                change = d.ScoreChange,
                status = d.Status
            }),
            summary = new
            {
                regressions = checkResult.Regressions.Count,
                criticalRegressions = checkResult.CriticalRegressions,
                warningRegressions = checkResult.WarningRegressions,
                resolved = checkResult.Resolved.Count,
                unchanged = checkResult.Unchanged.Count
            }
        };
        var jsonOptions = new JsonSerializerOptions { WriteIndented = true, Converters = { new JsonStringEnumConverter() } };
        var json = JsonSerializer.Serialize(jsonResult, jsonOptions);
        WriteOutput(json, options.OutputFile);
    }
    else
    {
        ConsoleFormatter.PrintBaselineCheck(checkResult, options.Quiet);
    }

    // Exit code: 0 if baseline check passed, 1 if regressions found, 2 if critical regressions
    if (checkResult.CriticalRegressions > 0) return 2;
    if (!checkResult.Passed) return 1;
    return 0;
}

static int HandleBaselineDelete(BaselineService baselineService, CliOptions options)
{
    var name = options.BaselineName!;

    if (baselineService.DeleteBaseline(name))
    {
        if (options.Json)
        {
            WriteOutput($"{{\"action\": \"deleted\", \"name\": \"{name}\"}}", options.OutputFile);
        }
        else if (!options.Quiet)
        {
            var original = Console.ForegroundColor;
            Console.ForegroundColor = ConsoleColor.Green;
            Console.WriteLine($"  ✓ Baseline '{name}' deleted.");
            Console.ForegroundColor = original;
            Console.WriteLine();
        }
        return 0;
    }
    else
    {
        if (options.Json)
        {
            WriteOutput($"{{\"error\": \"Baseline '{name}' not found.\"}}", options.OutputFile);
        }
        else
        {
            ConsoleFormatter.PrintError($"Baseline '{name}' not found.");
        }
        return 3;
    }
}

static int HandleHistory(CliOptions options)
{
    using var historyService = new AuditHistoryService();
    historyService.EnsureDatabase();

    if (options.Diff)
    {
        return HandleHistoryDiff(historyService, options);
    }
    else if (options.Compare)
    {
        return HandleHistoryCompare(historyService, options);
    }
    else
    {
        return HandleHistoryList(historyService, options);
    }
}

static int HandleHistoryList(AuditHistoryService historyService, CliOptions options)
{
    var runs = historyService.GetHistory(options.HistoryDays);

    if (runs.Count == 0)
    {
        if (options.Json)
        {
            WriteOutput("[]", options.OutputFile);
        }
        else if (!options.Quiet)
        {
            var original = Console.ForegroundColor;
            Console.ForegroundColor = ConsoleColor.Yellow;
            Console.WriteLine("  No audit history found. Run an audit first with: winsentinel --audit");
            Console.ForegroundColor = original;
            Console.WriteLine();
        }
        return 0;
    }

    // Limit to requested count
    var displayRuns = runs.Take(options.HistoryLimit).ToList();

    if (options.Json)
    {
        var jsonRuns = displayRuns.Select(r => new
        {
            id = r.Id,
            timestamp = r.Timestamp,
            score = r.OverallScore,
            grade = r.Grade,
            totalFindings = r.TotalFindings,
            critical = r.CriticalCount,
            warnings = r.WarningCount,
            info = r.InfoCount,
            pass = r.PassCount,
            scheduled = r.IsScheduled
        });
        var jsonOptions = new JsonSerializerOptions { WriteIndented = true, Converters = { new JsonStringEnumConverter() } };
        var json = JsonSerializer.Serialize(new { totalRuns = runs.Count, displayed = displayRuns.Count, days = options.HistoryDays, runs = jsonRuns }, jsonOptions);
        WriteOutput(json, options.OutputFile);
        return 0;
    }

    if (!options.Quiet)
    {
        ConsoleFormatter.PrintHistoryBanner(runs.Count, options.HistoryDays);
    }

    ConsoleFormatter.PrintHistoryTable(displayRuns, options.Quiet);

    // Show trend summary
    if (!options.Quiet && displayRuns.Count >= 2)
    {
        var trend = historyService.GetTrend(options.HistoryDays);
        ConsoleFormatter.PrintHistoryTrend(trend);
    }

    return 0;
}

static int HandleHistoryCompare(AuditHistoryService historyService, CliOptions options)
{
    var recentRuns = historyService.GetRecentRuns(2);

    if (recentRuns.Count < 2)
    {
        if (options.Json)
        {
            WriteOutput("{\"error\": \"Need at least 2 audit runs to compare. Run more audits first.\"}", options.OutputFile);
        }
        else
        {
            var original = Console.ForegroundColor;
            Console.ForegroundColor = ConsoleColor.Yellow;
            Console.WriteLine("  Need at least 2 audit runs to compare. Run more audits first.");
            Console.ForegroundColor = original;
            Console.WriteLine();
        }
        return 0;
    }

    // Get full details for both runs (recentRuns[0] is newest, [1] is previous)
    var currentRun = historyService.GetRunDetails(recentRuns[0].Id)!;
    var previousRun = historyService.GetRunDetails(recentRuns[1].Id)!;

    if (options.Json)
    {
        var comparison = BuildComparisonJson(previousRun, currentRun);
        var jsonOptions = new JsonSerializerOptions { WriteIndented = true, Converters = { new JsonStringEnumConverter() } };
        var json = JsonSerializer.Serialize(comparison, jsonOptions);
        WriteOutput(json, options.OutputFile);
        return 0;
    }

    ConsoleFormatter.PrintComparisonReport(previousRun, currentRun, options.Quiet);
    return 0;
}

static int HandleHistoryDiff(AuditHistoryService historyService, CliOptions options)
{
    AuditRunRecord? currentRun;
    AuditRunRecord? previousRun;

    if (!string.IsNullOrEmpty(options.DiffTarget))
    {
        // Diff against a specific run ID
        if (int.TryParse(options.DiffTarget, out var targetId))
        {
            previousRun = historyService.GetRunDetails(targetId);
            if (previousRun == null)
            {
                if (options.Json)
                    WriteOutput($"{{\"error\": \"Run ID {targetId} not found.\"}}", options.OutputFile);
                else
                {
                    Console.ForegroundColor = ConsoleColor.Red;
                    Console.WriteLine($"  Run ID {targetId} not found.");
                    Console.ResetColor();
                }
                return 1;
            }
            // Current = most recent run
            var latest = historyService.GetRecentRuns(1);
            if (latest.Count == 0)
            {
                if (options.Json)
                    WriteOutput("{\"error\": \"No audit runs found.\"}", options.OutputFile);
                else
                    Console.WriteLine("  No audit runs found.");
                return 1;
            }
            currentRun = historyService.GetRunDetails(latest[0].Id)!;
        }
        else
        {
            if (options.Json)
                WriteOutput($"{{\"error\": \"Invalid run ID: {options.DiffTarget}\"}}", options.OutputFile);
            else
            {
                Console.ForegroundColor = ConsoleColor.Red;
                Console.WriteLine($"  Invalid run ID: {options.DiffTarget}");
                Console.ResetColor();
            }
            return 1;
        }
    }
    else
    {
        var recentRuns = historyService.GetRecentRuns(2);
        if (recentRuns.Count < 2)
        {
            if (options.Json)
                WriteOutput("{\"error\": \"Need at least 2 audit runs to diff. Run more audits first.\"}", options.OutputFile);
            else
            {
                Console.ForegroundColor = ConsoleColor.Yellow;
                Console.WriteLine("  Need at least 2 audit runs to diff. Run more audits first.");
                Console.ResetColor();
            }
            return 0;
        }
        currentRun = historyService.GetRunDetails(recentRuns[0].Id)!;
        previousRun = historyService.GetRunDetails(recentRuns[1].Id)!;
    }

    // Calculate diffs
    var previousTitles = new HashSet<string>(previousRun.Findings.Select(f => f.Title));
    var currentTitles = new HashSet<string>(currentRun.Findings.Select(f => f.Title));

    var newFindings = currentRun.Findings.Where(f => !previousTitles.Contains(f.Title)).ToList();
    var resolvedFindings = previousRun.Findings.Where(f => !currentTitles.Contains(f.Title)).ToList();
    var persistentFindings = currentRun.Findings.Where(f => previousTitles.Contains(f.Title)).ToList();

    if (options.Json)
    {
        var diffResult = new
        {
            previousRun = new { id = previousRun.Id, timestamp = previousRun.Timestamp, score = previousRun.OverallScore },
            currentRun = new { id = currentRun.Id, timestamp = currentRun.Timestamp, score = currentRun.OverallScore },
            scoreChange = currentRun.OverallScore - previousRun.OverallScore,
            newFindings = newFindings.Select(f => new { f.Title, f.Severity, f.ModuleName, f.Description, f.Remediation }),
            resolvedFindings = resolvedFindings.Select(f => new { f.Title, f.Severity, f.ModuleName, f.Description }),
            persistentCount = persistentFindings.Count,
            summary = new
            {
                added = newFindings.Count,
                resolved = resolvedFindings.Count,
                persistent = persistentFindings.Count
            }
        };
        var jsonOptions = new JsonSerializerOptions { WriteIndented = true, Converters = { new JsonStringEnumConverter() } };
        var json = JsonSerializer.Serialize(diffResult, jsonOptions);
        WriteOutput(json, options.OutputFile);
        return 0;
    }

    ConsoleFormatter.PrintDiffReport(previousRun, currentRun, newFindings, resolvedFindings, persistentFindings, options.Quiet);
    return 0;
}

static object BuildComparisonJson(AuditRunRecord previousRun, AuditRunRecord currentRun)
{
    var moduleComparisons = new List<object>();

    var prevModules = previousRun.ModuleScores.ToDictionary(m => m.ModuleName, m => m);
    var currModules = currentRun.ModuleScores.ToDictionary(m => m.ModuleName, m => m);
    var allModuleNames = prevModules.Keys.Union(currModules.Keys).OrderBy(n => n);

    foreach (var name in allModuleNames)
    {
        prevModules.TryGetValue(name, out var prev);
        currModules.TryGetValue(name, out var curr);

        moduleComparisons.Add(new
        {
            module = curr?.Category ?? prev?.Category ?? name,
            previousScore = prev?.Score,
            currentScore = curr?.Score,
            change = (curr?.Score ?? 0) - (prev?.Score ?? 0),
            previousCritical = prev?.CriticalCount ?? 0,
            currentCritical = curr?.CriticalCount ?? 0,
            previousWarnings = prev?.WarningCount ?? 0,
            currentWarnings = curr?.WarningCount ?? 0
        });
    }

    return new
    {
        previousRun = new { id = previousRun.Id, timestamp = previousRun.Timestamp, score = previousRun.OverallScore, grade = previousRun.Grade },
        currentRun = new { id = currentRun.Id, timestamp = currentRun.Timestamp, score = currentRun.OverallScore, grade = currentRun.Grade },
        scoreChange = currentRun.OverallScore - previousRun.OverallScore,
        modules = moduleComparisons,
        summary = new
        {
            previousFindings = previousRun.TotalFindings,
            currentFindings = currentRun.TotalFindings,
            findingsChange = currentRun.TotalFindings - previousRun.TotalFindings,
            previousCritical = previousRun.CriticalCount,
            currentCritical = currentRun.CriticalCount,
            previousWarnings = previousRun.WarningCount,
            currentWarnings = currentRun.WarningCount
        }
    };
}

static AuditEngine BuildEngine(string? modulesFilter)
{
    if (string.IsNullOrWhiteSpace(modulesFilter))
    {
        return new AuditEngine();
    }

    var requested = modulesFilter
        .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
        .Select(m => m.ToLowerInvariant())
        .ToHashSet();

    var allModules = new List<IAuditModule>
    {
        new FirewallAudit(),
        new UpdateAudit(),
        new DefenderAudit(),
        new AccountAudit(),
        new NetworkAudit(),
        new ProcessAudit(),
        new StartupAudit(),
        new SystemAudit(),
        new PrivacyAudit(),
        new BrowserAudit(),
        new AppSecurityAudit(),
        new EncryptionAudit(),
        new EventLogAudit(),
        new SoftwareInventoryAudit(),
        new CertificateAudit(),
        new PowerShellAudit(),
        new DnsAudit(),
        new ScheduledTaskAudit(),
        new ServiceAudit(),
        new RegistryAudit(),
        new IdentityCredentialAudit(),
        new SmbSecurityAudit(),
        new WinRmSecurityAudit(),
    };

    var filtered = allModules.Where(m =>
        requested.Contains(m.Category.ToLowerInvariant()) ||
        requested.Contains(m.Name.ToLowerInvariant()) ||
        requested.Any(r => m.Category.Contains(r, StringComparison.OrdinalIgnoreCase)) ||
        requested.Any(r => m.Name.Contains(r, StringComparison.OrdinalIgnoreCase))
    ).ToList();

    if (filtered.Count == 0)
    {
        ConsoleFormatter.PrintError($"No modules matched filter: {modulesFilter}");
        ConsoleFormatter.PrintError("Available: firewall, updates, defender, accounts, network, processes, startup, system, privacy, browser, appsecurity, encryption, eventlog, softwareinventory, certificate, powershell, dns, scheduledtask, service, registry, softwareinventory, certificate, powershell, dns, scheduledtask, service, registry");
        Environment.Exit(3);
    }

    return new AuditEngine(filtered);
}

static int DetermineExitCode(SecurityReport report, int? threshold)
{
    // If threshold is set, check against it
    if (threshold.HasValue)
    {
        return report.SecurityScore >= threshold.Value ? 0 : 1;
    }

    // Default exit code logic
    if (report.TotalCritical > 0) return 2;
    if (report.TotalWarnings > 0) return 1;
    return 0;
}

static void WriteOutput(string content, string? outputFile)
{
    OutputHelper.WriteOutput(content, outputFile);
}

/// <summary>
/// Shared boilerplate: build engine → print banner → run audit → print progress/score.
/// Eliminates ~20 copies of the same 15-line block across command handlers.
/// </summary>
/// <param name="options">CLI options (for modules filter).</param>
/// <param name="suppressOutput">When true, suppresses banner/progress/score output (e.g. JSON/HTML/Markdown mode).</param>
/// <param name="showScore">When true, prints the security score after the audit (default true).</param>
/// <param name="bannerMessage">Optional message to print after the banner (e.g. "Running audit to generate hardening script...").</param>
static async Task<(SecurityReport report, AuditEngine engine, TimeSpan elapsed)> RunAuditAsync(
    CliOptions options, bool suppressOutput = false, bool showScore = true, string? bannerMessage = null)
{
    var engine = BuildEngine(options.ModulesFilter);
    var sw = Stopwatch.StartNew();

    if (!suppressOutput)
    {
        ConsoleFormatter.PrintBanner();
        if (bannerMessage != null)
        {
            Console.WriteLine($"  {bannerMessage}");
            Console.WriteLine();
        }
    }

    var progress = suppressOutput
        ? null
        : new Progress<(string module, int current, int total)>(p =>
            ConsoleFormatter.PrintProgress(p.module, p.current, p.total));

    var report = await engine.RunFullAuditAsync(progress);
    sw.Stop();

    if (!suppressOutput)
    {
        ConsoleFormatter.PrintProgressDone(engine.Modules.Count, sw.Elapsed);
        if (showScore)
            ConsoleFormatter.PrintScore(report.SecurityScore);
    }

    return (report, engine, sw.Elapsed);
}

// ── Trend Analysis ───────────────────────────────────────────────────

static int HandleTrend(CliOptions options)
{
    using var history = new AuditHistoryService();
    history.EnsureDatabase();

    var runs = history.GetHistory(options.TrendDays);

    // Load module scores for the last 2 runs (for module trend comparison)
    if (options.TrendModules && runs.Count > 0)
    {
        var runIdsToLoad = runs.Take(2).Select(r => r.Id).ToList();
        foreach (var runId in runIdsToLoad)
        {
            var fullRun = history.GetRunDetails(runId);
            if (fullRun != null)
            {
                var match = runs.FirstOrDefault(r => r.Id == runId);
                if (match != null)
                {
                    match.ModuleScores = fullRun.ModuleScores;
                }
            }
        }
    }

    var analyzer = new TrendAnalyzer();
    var trendOptions = new TrendOptions
    {
        AlertThreshold = options.TrendAlertThreshold,
    };
    var report = analyzer.Analyze(runs, trendOptions);

    if (!report.HasData)
    {
        ConsoleFormatter.PrintWarning("No audit history found. Run --score or --audit first to generate data.");
        return 1;
    }

    if (options.Json)
    {
        var json = JsonSerializer.Serialize(report, new JsonSerializerOptions
        {
            WriteIndented = true,
            PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
            Converters = { new JsonStringEnumConverter() }
        });
        WriteOutput(json, options.OutputFile);
        return 0;
    }

    ConsoleFormatter.PrintTrendReport(report, options.TrendModules);

    return report.Alerts.Any(a => a.Level == AlertLevel.Critical) ? 2 : 0;
}

// ── Security Timeline ────────────────────────────────────────────────

static int HandleTimeline(CliOptions options)
{
    using var history = new AuditHistoryService();
    history.EnsureDatabase();

    var runs = history.GetHistory(options.HistoryDays);

    if (runs.Count == 0)
    {
        ConsoleFormatter.PrintWarning("No audit history found. Run --score or --audit first to generate data.");
        return 1;
    }

    // Load full details (findings + module scores) for each run
    for (int i = 0; i < runs.Count; i++)
    {
        var fullRun = history.GetRunDetails(runs[i].Id);
        if (fullRun != null)
        {
            runs[i].Findings = fullRun.Findings;
            runs[i].ModuleScores = fullRun.ModuleScores;
        }
    }

    var timeline = new SecurityTimeline();
    var timelineOptions = new TimelineOptions
    {
        MaxEvents = options.TimelineMaxEvents,
        ModuleFilter = options.TimelineModuleFilter,
    };

    // Parse severity filter
    if (!string.IsNullOrEmpty(options.TimelineSeverityFilter))
    {
        timelineOptions.MinSeverity = options.TimelineSeverityFilter.ToLowerInvariant() switch
        {
            "info" => TimelineSeverity.Info,
            "notice" => TimelineSeverity.Notice,
            "warning" => TimelineSeverity.Warning,
            "critical" => TimelineSeverity.Critical,
            _ => null,
        };
    }

    var report = timeline.Build(runs, timelineOptions);

    if (options.Json)
    {
        var json = JsonSerializer.Serialize(report, new JsonSerializerOptions
        {
            WriteIndented = true,
            PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
            Converters = { new JsonStringEnumConverter() }
        });
        WriteOutput(json, options.OutputFile);
        return 0;
    }

    var text = SecurityTimeline.FormatText(report);
    WriteOutput(text, options.OutputFile);
    return 0;
}

// ── Finding Age Tracker ──────────────────────────────────────────────

static int HandleFindingAge(CliOptions options)
{
    using var history = new AuditHistoryService();
    history.EnsureDatabase();

    var runs = history.GetHistory(options.AgeDays);

    if (runs.Count == 0)
    {
        ConsoleFormatter.PrintWarning("No audit history found. Run --score or --audit first to generate data.");
        return 1;
    }

    // Load full details (findings) for each run
    for (int i = 0; i < runs.Count; i++)
    {
        var fullRun = history.GetRunDetails(runs[i].Id);
        if (fullRun != null)
        {
            runs[i].Findings = fullRun.Findings;
            runs[i].ModuleScores = fullRun.ModuleScores;
        }
    }

    var tracker = new FindingAgeTracker();
    var report = tracker.Analyze(runs);

    // Apply filters if specified
    if (!string.IsNullOrEmpty(options.AgeSeverityFilter))
    {
        report.Findings = report.Findings
            .Where(f => f.Severity.Equals(options.AgeSeverityFilter, StringComparison.OrdinalIgnoreCase))
            .ToList();
    }

    if (!string.IsNullOrEmpty(options.AgeModuleFilter))
    {
        report.Findings = report.Findings
            .Where(f => f.ModuleName.Contains(options.AgeModuleFilter, StringComparison.OrdinalIgnoreCase))
            .ToList();
    }

    if (!string.IsNullOrEmpty(options.AgeClassification))
    {
        report.Findings = report.Findings
            .Where(f => f.Classification.Equals(options.AgeClassification, StringComparison.OrdinalIgnoreCase))
            .ToList();
    }

    if (options.Json)
    {
        var dict = tracker.ToDict(report);
        var json = JsonSerializer.Serialize(dict, new JsonSerializerOptions
        {
            WriteIndented = true,
            PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
            Converters = { new JsonStringEnumConverter() }
        });
        WriteOutput(json, options.OutputFile);
        return 0;
    }

    // Format based on sub-action
    switch (options.AgeAction)
    {
        case FindingAgeAction.Priority:
            PrintFindingList("Priority Queue (fix these first)", report.PriorityQueue, options.AgeTop);
            break;
        case FindingAgeAction.Chronic:
            PrintFindingList("Chronic Findings (90%+ persistence)", report.ChronicFindings, options.AgeTop);
            break;
        case FindingAgeAction.New:
            PrintFindingList("New Findings", report.NewFindings, options.AgeTop);
            break;
        case FindingAgeAction.Resolved:
            PrintFindingList("Resolved Findings", report.ResolvedFindings, options.AgeTop);
            break;
        default:
            var text = tracker.FormatReport(report);
            WriteOutput(text, options.OutputFile);
            break;
    }

    return 0;
}

static void PrintFindingList(string header, List<FindingLifecycle> findings, int top)
{
    Console.WriteLine();
    Console.WriteLine($"  {header}:");
    Console.WriteLine($"  {new string('─', header.Length + 1)}");
    Console.WriteLine();

    if (findings.Count == 0)
    {
        var original = Console.ForegroundColor;
        Console.ForegroundColor = ConsoleColor.DarkGray;
        Console.WriteLine("    (none)");
        Console.ForegroundColor = original;
        Console.WriteLine();
        return;
    }

    var display = findings.Take(top).ToList();
    for (int i = 0; i < display.Count; i++)
    {
        var f = display[i];
        var severityColor = f.Severity.ToUpperInvariant() switch
        {
            "CRITICAL" => ConsoleColor.Red,
            "WARNING" => ConsoleColor.Yellow,
            "INFO" => ConsoleColor.Cyan,
            _ => ConsoleColor.Gray
        };

        var original = Console.ForegroundColor;
        Console.Write($"  {i + 1,3}. ");
        Console.ForegroundColor = severityColor;
        Console.Write($"[{f.Severity}]");
        Console.ForegroundColor = ConsoleColor.White;
        Console.WriteLine($" {f.Title}");
        Console.ForegroundColor = ConsoleColor.DarkGray;
        Console.WriteLine($"       Module: {f.ModuleName} | Age: {f.AgeText} | Runs: {f.ConsecutiveRuns}/{f.TotalRunsAnalyzed} | {f.Classification}");
        Console.ForegroundColor = original;
    }

    if (findings.Count > top)
    {
        Console.WriteLine($"  ... and {findings.Count - top} more");
    }
    Console.WriteLine();
}



static async Task<int> HandleQuiz(CliOptions options)
{
    ConsoleFormatter.PrintBanner();

    var auditEngine = new AuditEngine();
    var report = await auditEngine.RunFullAuditAsync();

    var quizService = new SecurityQuizService();
    var quizOptions = new QuizOptions
    {
        QuestionCount = options.QuizQuestionCount
    };

    if (!string.IsNullOrEmpty(options.QuizDifficulty))
    {
        if (Enum.TryParse<QuizDifficulty>(options.QuizDifficulty, true, out var diff))
            quizOptions.Difficulty = diff;
        else
        {
            Console.ForegroundColor = ConsoleColor.Red;
            Console.WriteLine($"  Unknown difficulty: {options.QuizDifficulty}. Use easy, medium, or hard.");
            Console.ResetColor();
            return 1;
        }
    }

    if (!string.IsNullOrEmpty(options.QuizCategory))
    {
        quizOptions.Categories.Add(options.QuizCategory);
    }

    var quiz = quizService.GenerateQuiz(report, quizOptions);

    if (options.QuizExport)
    {
        var json = quizService.ExportToJson(quiz);
        if (!string.IsNullOrEmpty(options.OutputFile))
        {
            File.WriteAllText(options.OutputFile, json);
            Console.WriteLine($"  Quiz exported to {options.OutputFile}");
        }
        else
        {
            Console.WriteLine(json);
        }
        return 0;
    }

    if (options.Json)
    {
        var json = quizService.ExportToJson(quiz);
        Console.WriteLine(json);
        return 0;
    }

    // Print quiz with answers shown (non-interactive review mode)
    ConsoleFormatter.PrintQuiz(quiz, showAnswers: true);

    // Show available categories
    var categories = quizService.GetAvailableCategories(report);
    if (categories.Count > 0)
    {
        Console.ForegroundColor = ConsoleColor.DarkGray;
        Console.WriteLine($"  Available categories: {string.Join(", ", categories)}");
        Console.WriteLine("  Use --quiz-category <name> to filter by category.");
        Console.ResetColor();
    }

    return 0;
}

static async Task<int> HandleRootCause(CliOptions options)
{
    ConsoleFormatter.PrintBanner();

    var auditEngine = new AuditEngine();
    var report = await auditEngine.RunFullAuditAsync();

    var analyzer = new RootCauseAnalyzer();
    var rcReport = analyzer.Analyze(report);

    // Apply severity filter if specified
    if (!string.IsNullOrEmpty(options.RootCauseSeverityFilter))
    {
        if (Enum.TryParse<Severity>(options.RootCauseSeverityFilter, true, out var sevFilter))
        {
            rcReport = rcReport with
            {
                RootCauses = rcReport.RootCauses
                    .Where(rc => rc.WorstSeverity >= sevFilter)
                    .ToList()
            };
        }
    }

    if (options.Json)
    {
        var jsonOpts = new JsonSerializerOptions
        {
            WriteIndented = true,
            Converters = { new JsonStringEnumConverter() }
        };
        Console.WriteLine(JsonSerializer.Serialize(rcReport, jsonOpts));
        return 0;
    }

    switch (options.RootCauseAction)
    {
        case RootCauseAction.Report:
            ConsoleFormatter.PrintRootCauseReport(rcReport);
            break;
        case RootCauseAction.Top:
            ConsoleFormatter.PrintRootCauseSummary(rcReport, options.RootCauseTop);
            break;
        case RootCauseAction.Causes:
            ConsoleFormatter.PrintRootCauseReport(rcReport);
            break;
        case RootCauseAction.Ungrouped:
            ConsoleFormatter.PrintUngroupedFindings(rcReport);
            break;
    }

    return 0;
}

// ── Threat Model ─────────────────────────────────────────────────────

static async Task<int> HandleThreats(CliOptions options)
{
    ConsoleFormatter.PrintBanner();

    var auditEngine = new AuditEngine();
    var report = await auditEngine.RunFullAuditAsync();

    var service = new ThreatModelService();
    var model = service.Analyze(report);

    if (options.Json)
    {
        var jsonOpts = new JsonSerializerOptions
        {
            WriteIndented = true,
            Converters = { new JsonStringEnumConverter() }
        };
        Console.WriteLine(JsonSerializer.Serialize(model, jsonOpts));
        return 0;
    }

    ConsoleFormatter.PrintThreatModel(model);
    return 0;
}

// ── Schedule Optimize ─────────────────────────────────────────────

static int HandleScheduleOptimize(CliOptions options)
{
    ConsoleFormatter.PrintBanner();

    using var history = new AuditHistoryService();
    var optimizer = new AuditScheduleOptimizer();
    var result = optimizer.Analyze(history, options.ScheduleOptimizeDays);

    if (options.Json)
    {
        var jsonOpts = new JsonSerializerOptions
        {
            WriteIndented = true,
            Converters = { new JsonStringEnumConverter() }
        };
        Console.WriteLine(JsonSerializer.Serialize(result, jsonOpts));
        return 0;
    }

    ConsoleFormatter.PrintScheduleOptimizeResult(result);
    return 0;
}

// ── Digest ────────────────────────────────────────────────────────

static async Task<int> HandleDigest(CliOptions options)
{
    var engine = BuildEngine(options.ModulesFilter);
    var sw = Stopwatch.StartNew();

    if (!options.Quiet)
    {
        ConsoleFormatter.PrintBanner();
        Console.WriteLine("  Running audit for security digest...");
        Console.WriteLine();
    }

    var progress = options.Quiet
        ? null
        : new Progress<(string module, int current, int total)>(p =>
            ConsoleFormatter.PrintProgress(p.module, p.current, p.total));

    var report = await engine.RunFullAuditAsync(progress);
    sw.Stop();

    if (!options.Quiet)
    {
        ConsoleFormatter.PrintProgressDone(engine.Modules.Count, sw.Elapsed);
    }

    using var historyService = new AuditHistoryService();
    var digestGenerator = new SecurityDigestGenerator(historyService);
    var digest = digestGenerator.Generate(report, options.DigestHistoryDays);

    var output = options.DigestFormat switch
    {
        "html" => SecurityDigestGenerator.RenderHtml(digest),
        "json" => SecurityDigestGenerator.RenderJson(digest),
        _ => SecurityDigestGenerator.RenderText(digest)
    };

    if (!string.IsNullOrWhiteSpace(options.OutputFile))
    {
        await File.WriteAllTextAsync(options.OutputFile, output);
        if (!options.Quiet)
            Console.WriteLine($"  Digest saved to {options.OutputFile}");
    }
    else
    {
        Console.WriteLine(output);
    }

    // Save this run to history
    historyService.SaveAuditResult(report);

    return 0;
}

// ── Attack Path Analyzer ─────────────────────────────────────────

static async Task<int> HandleAttackPaths(CliOptions options)
{
    var engine = BuildEngine(options.ModulesFilter);
    var sw = Stopwatch.StartNew();

    if (!options.Quiet)
    {
        ConsoleFormatter.PrintBanner();
        Console.WriteLine("  Running audit for attack path analysis...");
        Console.WriteLine();
    }

    var progress = options.Quiet
        ? null
        : new Progress<(string module, int current, int total)>(p =>
            ConsoleFormatter.PrintProgress(p.module, p.current, p.total));

    var report = await engine.RunFullAuditAsync(progress);
    sw.Stop();

    if (!options.Quiet)
    {
        ConsoleFormatter.PrintProgressDone(engine.Modules.Count, sw.Elapsed);
    }

    // MITRE mapping first
    var mitreMapper = new MitreAttackMapper();
    var attackReport = mitreMapper.Analyze(report);

    // Attack path analysis
    var pathAnalyzer = new AttackPathAnalyzer();
    var pathReport = pathAnalyzer.Analyze(report, attackReport);

    if (options.Json)
    {
        var jsonOptions = new JsonSerializerOptions
        {
            WriteIndented = true,
            Converters = { new JsonStringEnumConverter() },
            DefaultIgnoreCondition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull
        };
        var json = JsonSerializer.Serialize(pathReport, jsonOptions);

        if (!string.IsNullOrWhiteSpace(options.OutputFile))
        {
            await File.WriteAllTextAsync(options.OutputFile, json);
            if (!options.Quiet)
                Console.WriteLine($"  Attack path report saved to {options.OutputFile}");
        }
        else
        {
            Console.WriteLine(json);
        }
    }
    else
    {
        ConsoleFormatter.PrintAttackPaths(pathReport);
    }

    // Save this run to history
    using var historyService = new AuditHistoryService();
    historyService.SaveAuditResult(report);

    return 0;
}

// ── What-If Simulator ────────────────────────────────────────────────

static async Task<int> HandleWhatIf(CliOptions options)
{
    var engine = BuildEngine(options.ModulesFilter);
    var sw = Stopwatch.StartNew();

    if (!options.Quiet)
    {
        ConsoleFormatter.PrintBanner();
        Console.WriteLine("  Running audit for what-if simulation...");
        Console.WriteLine();
    }

    var progress = options.Quiet
        ? null
        : new Progress<(string module, int current, int total)>(p =>
            ConsoleFormatter.PrintProgress(p.module, p.current, p.total));

    var report = await engine.RunFullAuditAsync(progress);
    sw.Stop();

    if (!options.Quiet)
    {
        ConsoleFormatter.PrintProgressDone(engine.Modules.Count, sw.Elapsed);
    }

    var simulator = new WhatIfSimulator();
    WhatIfSimulator.SimulationResult result;
    string scenario;

    switch (options.WhatIfAction)
    {
        case WhatIfAction.All:
            result = simulator.SimulateFixAll(report);
            scenario = "Fix ALL critical and warning findings (best-case)";
            break;

        case WhatIfAction.Severity:
            var severity = options.WhatIfSeverity?.ToLowerInvariant() switch
            {
                "critical" or "crt" => Severity.Critical,
                "warning" or "wrn" => Severity.Warning,
                _ => Severity.Warning
            };
            result = simulator.SimulateBySeverity(report, severity);
            scenario = $"Fix all {severity} findings";
            break;

        case WhatIfAction.Module:
            result = simulator.SimulateByModule(report, options.WhatIfModule ?? "");
            scenario = $"Fix all findings in module matching '{options.WhatIfModule}'";
            break;

        case WhatIfAction.Pattern:
            result = simulator.SimulateByPattern(report, options.WhatIfPattern ?? "");
            scenario = $"Fix findings matching pattern '{options.WhatIfPattern}'";
            break;

        case WhatIfAction.TopN:
        default:
            result = simulator.SimulateTopN(report, options.WhatIfTopN);
            scenario = $"Fix top {options.WhatIfTopN} highest-impact findings";
            break;
    }

    if (options.Json)
    {
        var jsonOptions = new JsonSerializerOptions
        {
            WriteIndented = true,
            Converters = { new JsonStringEnumConverter() },
            DefaultIgnoreCondition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull
        };
        var output = new
        {
            Scenario = scenario,
            result.CurrentScore,
            result.ProjectedScore,
            result.ScoreDelta,
            result.CurrentGrade,
            result.ProjectedGrade,
            result.GradeImproved,
            result.CriticalResolved,
            result.WarningResolved,
            result.ResolvedFindings,
            result.ModuleImpacts
        };
        var json = JsonSerializer.Serialize(output, jsonOptions);

        if (!string.IsNullOrWhiteSpace(options.OutputFile))
        {
            await File.WriteAllTextAsync(options.OutputFile, json);
            if (!options.Quiet)
                Console.WriteLine($"  What-if report saved to {options.OutputFile}");
        }
        else
        {
            Console.WriteLine(json);
        }
    }
    else if (options.Csv)
    {
        var lines = new List<string> { "Module,ScoreBefore,ScoreAfter,Delta,FindingsResolved" };
        foreach (var impact in result.ModuleImpacts)
            lines.Add($"{impact.Module},{impact.ScoreBefore},{impact.ScoreAfter},{impact.Delta},{impact.FindingsResolved}");

        var csv = string.Join(Environment.NewLine, lines);
        if (!string.IsNullOrWhiteSpace(options.OutputFile))
        {
            await File.WriteAllTextAsync(options.OutputFile, csv);
            if (!options.Quiet)
                Console.WriteLine($"  What-if CSV saved to {options.OutputFile}");
        }
        else
        {
            Console.WriteLine(csv);
        }
    }
    else
    {
        ConsoleFormatter.PrintWhatIfResult(result, scenario);
    }

    // Save this run to history
    using var historyService = new AuditHistoryService();
    historyService.SaveAuditResult(report);

    return 0;
}
// ── Executive Summary ────────────────────────────────────────────

static async Task<int> HandleSummary(CliOptions options)
{
    var engine = BuildEngine(options.ModulesFilter);
    var sw = Stopwatch.StartNew();

    if (!options.Quiet)
    {
        ConsoleFormatter.PrintBanner();
        Console.WriteLine("  Running audit for executive summary...");
        Console.WriteLine();
    }

    var progress = options.Quiet
        ? null
        : new Progress<(string module, int current, int total)>(p =>
            ConsoleFormatter.PrintProgress(p.module, p.current, p.total));

    var report = await engine.RunFullAuditAsync(progress);
    sw.Stop();

    if (!options.Quiet)
    {
        ConsoleFormatter.PrintProgressDone(engine.Modules.Count, sw.Elapsed);
    }

    using var historyService = new AuditHistoryService();
    var generator = new ExecutiveSummaryGenerator(historyService);
    var summary = generator.Generate(report, options.SummaryTrendDays);

    var output = options.SummaryFormat switch
    {
        "json" => ExecutiveSummaryGenerator.RenderJson(summary),
        "md" or "markdown" => ExecutiveSummaryGenerator.RenderMarkdown(summary),
        _ => ExecutiveSummaryGenerator.RenderText(summary)
    };

    if (!string.IsNullOrWhiteSpace(options.OutputFile))
    {
        await File.WriteAllTextAsync(options.OutputFile, output);
        if (!options.Quiet)
            Console.WriteLine($"  Summary saved to {options.OutputFile}");
    }
    else
    {
        Console.WriteLine(output);
    }

    // Save this run to history
    historyService.SaveAuditResult(report);

    return 0;
}

// ── Remediation Cost Estimator ───────────────────────────────────────

static async Task<int> HandleCost(CliOptions options)
{
    var engine = BuildEngine(options.ModulesFilter);
    var sw = Stopwatch.StartNew();

    if (!options.Quiet)
    {
        ConsoleFormatter.PrintBanner();
        Console.WriteLine("  Running audit for remediation cost estimation...");
        Console.WriteLine();
    }

    var progress = options.Quiet
        ? null
        : new Progress<(string module, int current, int total)>(p =>
            ConsoleFormatter.PrintProgress(p.module, p.current, p.total));

    var report = await engine.RunFullAuditAsync(progress);
    sw.Stop();

    if (!options.Quiet)
    {
        ConsoleFormatter.PrintProgressDone(engine.Modules.Count, sw.Elapsed);
    }

    var estimator = new RemediationCostEstimator();
    var costOptions = new CostOptions
    {
        HourlyRate = options.CostHourlyRate,
        SprintHours = options.CostSprintHours,
    };

    var costReport = estimator.Estimate(report, costOptions);

    var output = options.CostFormat switch
    {
        "json" => RemediationCostEstimator.RenderJson(costReport),
        "csv" => RemediationCostEstimator.RenderCsv(costReport),
        _ => RemediationCostEstimator.RenderText(costReport)
    };

    if (!string.IsNullOrWhiteSpace(options.OutputFile))
    {
        await File.WriteAllTextAsync(options.OutputFile, output);
        if (!options.Quiet)
            Console.WriteLine($"  Cost report saved to {options.OutputFile}");
    }
    else
    {
        Console.WriteLine(output);
    }

    // Save this run to history
    using var historyService = new AuditHistoryService();
    historyService.SaveAuditResult(report);

    return 0;
}

// ── Peer Benchmark ───────────────────────────────────────────────────

static async Task<int> HandleBenchmark(CliOptions options)
{
    var engine = BuildEngine(options.ModulesFilter);
    var sw = Stopwatch.StartNew();

    if (!options.Quiet)
    {
        ConsoleFormatter.PrintBanner();
        Console.WriteLine("  Running audit for peer benchmark comparison...");
        Console.WriteLine();
    }

    var progress = options.Quiet
        ? null
        : new Progress<(string module, int current, int total)>(p =>
            ConsoleFormatter.PrintProgress(p.module, p.current, p.total));

    var report = await engine.RunFullAuditAsync(progress);
    sw.Stop();

    if (!options.Quiet)
    {
        ConsoleFormatter.PrintProgressDone(engine.Modules.Count, sw.Elapsed);
        ConsoleFormatter.PrintScore(report.SecurityScore);
        Console.WriteLine();
    }

    var benchService = new PeerBenchmarkService();

    if (options.BenchmarkAll)
    {
        var allResults = benchService.CompareAll(report);
        if (options.BenchmarkFormat == "json")
        {
            var jsonOpts = new JsonSerializerOptions
            {
                WriteIndented = true,
                Converters = { new JsonStringEnumConverter() }
            };
            var jsonOutput = JsonSerializer.Serialize(allResults, jsonOpts);
            if (!string.IsNullOrWhiteSpace(options.OutputFile))
                await File.WriteAllTextAsync(options.OutputFile, jsonOutput);
            else
                Console.WriteLine(jsonOutput);
        }
        else
        {
            foreach (var (_, benchResult) in allResults)
            {
                ConsoleFormatter.PrintBenchmarkResult(benchResult);
                Console.WriteLine();
            }
        }
    }
    else
    {
        PeerBenchmarkService.PeerGroup peerGroup;
        if (options.BenchmarkGroup == "auto")
            peerGroup = benchService.SuggestPeerGroup(report);
        else if (!Enum.TryParse<PeerBenchmarkService.PeerGroup>(options.BenchmarkGroup, true, out peerGroup))
        {
            ConsoleFormatter.PrintError(
                $"Unknown benchmark group '{options.BenchmarkGroup}'. Valid: home, developer, enterprise, server, auto");
            return 3;
        }

        var benchResult = benchService.Compare(report, peerGroup);

        if (options.BenchmarkFormat == "json")
        {
            var jsonOpts = new JsonSerializerOptions
            {
                WriteIndented = true,
                Converters = { new JsonStringEnumConverter() }
            };
            var jsonOutput = JsonSerializer.Serialize(benchResult, jsonOpts);
            if (!string.IsNullOrWhiteSpace(options.OutputFile))
                await File.WriteAllTextAsync(options.OutputFile, jsonOutput);
            else
                Console.WriteLine(jsonOutput);
        }
        else
        {
            ConsoleFormatter.PrintBenchmarkResult(benchResult);
        }
    }

    if (!string.IsNullOrWhiteSpace(options.OutputFile) && !options.Quiet)
        Console.WriteLine($"  Benchmark saved to {options.OutputFile}");

    // Save audit to history
    using var benchHistoryService = new AuditHistoryService();
    benchHistoryService.SaveAuditResult(report);

    return 0;
}

// ── Compliance Mapper ────────────────────────────────────────────────

static async Task<int> HandleCompliance(CliOptions options)
{
    var engine = BuildEngine(options.ModulesFilter);
    var sw = Stopwatch.StartNew();

    if (!options.Quiet)
    {
        ConsoleFormatter.PrintBanner();
        Console.WriteLine("  Running audit for compliance mapping...");
        Console.WriteLine();
    }

    var progress = options.Quiet
        ? null
        : new Progress<(string module, int current, int total)>(p =>
            ConsoleFormatter.PrintProgress(p.module, p.current, p.total));

    var report = await engine.RunFullAuditAsync(progress);
    sw.Stop();

    if (!options.Quiet)
    {
        ConsoleFormatter.PrintProgressDone(engine.Modules.Count, sw.Elapsed);
        ConsoleFormatter.PrintScore(report.SecurityScore);
        Console.WriteLine();
    }

    var mapper = new ComplianceMapper();

    if (options.ComplianceAll || options.ComplianceFramework == null)
    {
        // Cross-framework analysis
        var crossSummary = mapper.CrossFrameworkAnalysis(report);

        if (options.ComplianceFormat == "json")
        {
            var jsonOpts = new JsonSerializerOptions
            {
                WriteIndented = true,
                Converters = { new JsonStringEnumConverter() }
            };
            var jsonOutput = JsonSerializer.Serialize(crossSummary, jsonOpts);
            WriteOutput(jsonOutput, options.OutputFile);
        }
        else if (options.ComplianceFormat == "markdown")
        {
            var md = GenerateComplianceMarkdown(crossSummary, mapper, report, options.ComplianceGapsOnly);
            WriteOutput(md, options.OutputFile);
        }
        else
        {
            ConsoleFormatter.PrintCrossFrameworkSummary(crossSummary);
            Console.WriteLine();

            // Show detailed reports for each framework
            foreach (var fr in crossSummary.FrameworkResults)
            {
                var detailedReport = mapper.Evaluate(report, fr.FrameworkId);
                ConsoleFormatter.PrintComplianceReport(detailedReport, options.ComplianceGapsOnly);
                Console.WriteLine();
            }
        }
    }
    else
    {
        // Single framework
        var framework = mapper.GetFramework(options.ComplianceFramework);
        if (framework == null)
        {
            ConsoleFormatter.PrintError(
                $"Unknown framework: '{options.ComplianceFramework}'. Available: {string.Join(", ", mapper.FrameworkIds)}");
            return 3;
        }

        var compReport = mapper.Evaluate(report, options.ComplianceFramework);

        if (options.ComplianceFormat == "json")
        {
            var jsonOpts = new JsonSerializerOptions
            {
                WriteIndented = true,
                Converters = { new JsonStringEnumConverter() }
            };
            var jsonOutput = JsonSerializer.Serialize(compReport, jsonOpts);
            WriteOutput(jsonOutput, options.OutputFile);
        }
        else if (options.ComplianceFormat == "markdown")
        {
            var md = GenerateSingleFrameworkMarkdown(compReport, options.ComplianceGapsOnly);
            WriteOutput(md, options.OutputFile);
        }
        else
        {
            ConsoleFormatter.PrintComplianceReport(compReport, options.ComplianceGapsOnly);
        }
    }

    if (!string.IsNullOrWhiteSpace(options.OutputFile) && !options.Quiet)
        Console.WriteLine($"\n  Compliance report saved to {options.OutputFile}");

    // Save audit to history
    using var compHistoryService = new AuditHistoryService();
    compHistoryService.SaveAuditResult(report);

    return 0;
}

static string GenerateComplianceMarkdown(CrossFrameworkSummary summary, ComplianceMapper mapper, SecurityReport report, bool gapsOnly)
{
    var sb = new System.Text.StringBuilder();
    sb.AppendLine("# WinSentinel Compliance Report");
    sb.AppendLine();
    sb.AppendLine($"**Security Score:** {summary.SecurityScore}/100");
    sb.AppendLine($"**Generated:** {DateTimeOffset.Now:yyyy-MM-dd HH:mm:ss}");
    sb.AppendLine();
    sb.AppendLine("## Cross-Framework Summary");
    sb.AppendLine();
    sb.AppendLine("| Framework | Compliance | Verdict | Pass | Fail | Partial | N/A |");
    sb.AppendLine("|-----------|-----------|---------|------|------|---------|-----|");

    foreach (var fr in summary.FrameworkResults)
    {
        sb.AppendLine($"| {fr.FrameworkName} | {fr.CompliancePercentage}% | {fr.Verdict} | {fr.PassCount} | {fr.FailCount} | {fr.PartialCount} | {fr.NotAssessedCount} |");
    }

    sb.AppendLine();

    foreach (var fr in summary.FrameworkResults)
    {
        var detailedReport = mapper.Evaluate(report, fr.FrameworkId);
        sb.AppendLine($"## {detailedReport.FrameworkName} (v{detailedReport.FrameworkVersion})");
        sb.AppendLine();
        sb.AppendLine($"Compliance: **{detailedReport.Summary.CompliancePercentage}%** — {detailedReport.Summary.OverallVerdict}");
        sb.AppendLine();
        sb.AppendLine("| Control | Title | Status | Remediation |");
        sb.AppendLine("|---------|-------|--------|-------------|");

        foreach (var ctrl in detailedReport.Controls)
        {
            if (gapsOnly && ctrl.Status == ControlStatus.Pass) continue;
            var remediation = ctrl.Remediation.Count > 0
                ? string.Join("; ", ctrl.Remediation.Take(2))
                : "—";
            sb.AppendLine($"| {ctrl.ControlId} | {ctrl.ControlTitle} | {ctrl.Status} | {remediation} |");
        }
        sb.AppendLine();
    }

    return sb.ToString();
}

static string GenerateSingleFrameworkMarkdown(ComplianceReport compReport, bool gapsOnly)
{
    var sb = new System.Text.StringBuilder();
    sb.AppendLine($"# {compReport.FrameworkName} Compliance Report");
    sb.AppendLine();
    sb.AppendLine($"**Version:** {compReport.FrameworkVersion}");
    sb.AppendLine($"**Generated:** {compReport.GeneratedAt:yyyy-MM-dd HH:mm:ss}");
    sb.AppendLine($"**Compliance:** {compReport.Summary.CompliancePercentage}% — {compReport.Summary.OverallVerdict}");
    sb.AppendLine();
    sb.AppendLine("## Control Results");
    sb.AppendLine();
    sb.AppendLine("| Control | Title | Status | Remediation |");
    sb.AppendLine("|---------|-------|--------|-------------|");

    foreach (var ctrl in compReport.Controls)
    {
        if (gapsOnly && ctrl.Status == ControlStatus.Pass) continue;
        var remediation = ctrl.Remediation.Count > 0
            ? string.Join("; ", ctrl.Remediation.Take(2))
            : "—";
        sb.AppendLine($"| {ctrl.ControlId} | {ctrl.ControlTitle} | {ctrl.Status} | {remediation} |");
    }
    sb.AppendLine();

    sb.AppendLine("## Summary");
    sb.AppendLine();
    sb.AppendLine($"- **Pass:** {compReport.Summary.PassCount}");
    sb.AppendLine($"- **Fail:** {compReport.Summary.FailCount}");
    sb.AppendLine($"- **Partial:** {compReport.Summary.PartialCount}");
    sb.AppendLine($"- **Not Assessed:** {compReport.Summary.NotAssessedCount}");

    return sb.ToString();
}

// ── System Inventory ─────────────────────────────────────────────────

static int HandleInventory(CliOptions options)
{
    if (!options.Quiet)
    {
        ConsoleFormatter.PrintBanner();
        Console.WriteLine("  Collecting system inventory...");
        Console.WriteLine();
    }

    var inventory = CollectInventory(options);

    if (options.Json || options.InventoryFormat == "json")
    {
        WriteOutput(ConsoleFormatter.FormatInventoryJson(inventory), options.OutputFile);
        return 0;
    }

    if (options.Markdown || options.InventoryFormat is "markdown" or "md")
    {
        WriteOutput(ConsoleFormatter.FormatInventoryMarkdown(inventory), options.OutputFile);
        return 0;
    }

    ConsoleFormatter.PrintInventory(inventory);
    return 0;
}

static ConsoleFormatter.SystemInventory CollectInventory(CliOptions options)
{
    var apps = new List<ConsoleFormatter.InstalledApp>();
    var services = new List<ConsoleFormatter.ServiceEntry>();
    var startupPrograms = new List<ConsoleFormatter.StartupEntry>();
    var listeningPorts = new List<ConsoleFormatter.ListeningPort>();
    var scheduledTasks = new List<ConsoleFormatter.ScheduledTaskEntry>();
    var envVars = new Dictionary<string, string>();

    if (!options.InventoryNoApps)
    {
        apps = CollectInstalledApps();
        if (!options.Quiet) Console.WriteLine($"  ✓ Found {apps.Count} installed applications");
    }

    if (!options.InventoryNoServices)
    {
        services = CollectServices();
        if (!options.Quiet) Console.WriteLine($"  ✓ Found {services.Count} services");
    }

    if (!options.InventoryNoPorts)
    {
        listeningPorts = CollectListeningPorts();
        if (!options.Quiet) Console.WriteLine($"  ✓ Found {listeningPorts.Count} listening ports");
    }

    if (!options.InventoryNoStartup)
    {
        startupPrograms = CollectStartupPrograms();
        if (!options.Quiet) Console.WriteLine($"  ✓ Found {startupPrograms.Count} startup programs");
    }

    if (!options.InventoryNoTasks)
    {
        scheduledTasks = CollectScheduledTasks();
        if (!options.Quiet) Console.WriteLine($"  ✓ Found {scheduledTasks.Count} scheduled tasks");
    }

    foreach (System.Collections.DictionaryEntry entry in Environment.GetEnvironmentVariables())
    {
        if (entry.Key is string key && entry.Value is string val)
            envVars[key] = val;
    }

    if (!options.Quiet) Console.WriteLine();

    long totalMemoryMB = GC.GetGCMemoryInfo().TotalAvailableMemoryBytes / (1024 * 1024);
    var uptime = TimeSpan.FromMilliseconds(Environment.TickCount64);

    return new ConsoleFormatter.SystemInventory(
        Environment.MachineName,
        Environment.OSVersion.ToString(),
        Environment.UserName,
        Environment.ProcessorCount,
        totalMemoryMB,
        $"{uptime.Days}d {uptime.Hours}h {uptime.Minutes}m",
        DateTimeOffset.Now,
        apps, services, startupPrograms, listeningPorts, scheduledTasks, envVars
    );
}

static List<ConsoleFormatter.InstalledApp> CollectInstalledApps()
{
    var apps = new List<ConsoleFormatter.InstalledApp>();
    var regPaths = new[]
    {
        @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
        @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"
    };

    foreach (var regPath in regPaths)
    {
        try
        {
            using var key = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(regPath);
            if (key == null) continue;

            foreach (var subKeyName in key.GetSubKeyNames())
            {
                try
                {
                    using var subKey = key.OpenSubKey(subKeyName);
                    if (subKey == null) continue;

                    var name = subKey.GetValue("DisplayName")?.ToString();
                    if (string.IsNullOrWhiteSpace(name)) continue;
                    if (apps.Any(a => a.Name == name)) continue;

                    var version = subKey.GetValue("DisplayVersion")?.ToString() ?? "";
                    var publisher = subKey.GetValue("Publisher")?.ToString() ?? "";
                    var installDate = subKey.GetValue("InstallDate")?.ToString() ?? "";

                    if (installDate.Length == 8 && int.TryParse(installDate, out _))
                        installDate = $"{installDate[..4]}-{installDate[4..6]}-{installDate[6..]}";

                    apps.Add(new ConsoleFormatter.InstalledApp(name, version, publisher, installDate));
                }
                catch { }
            }
        }
        catch { }
    }

    return apps;
}

static List<ConsoleFormatter.ServiceEntry> CollectServices()
{
    var services = new List<ConsoleFormatter.ServiceEntry>();
    try
    {
        foreach (var svc in System.ServiceProcess.ServiceController.GetServices())
        {
            try
            {
                services.Add(new ConsoleFormatter.ServiceEntry(
                    svc.ServiceName, svc.DisplayName, svc.Status.ToString(), svc.StartType.ToString()
                ));
            }
            catch { }
            finally { svc.Dispose(); }
        }
    }
    catch { }
    return services;
}

static List<ConsoleFormatter.ListeningPort> CollectListeningPorts()
{
    var ports = new List<ConsoleFormatter.ListeningPort>();
    try
    {
        var ipProps = System.Net.NetworkInformation.IPGlobalProperties.GetIPGlobalProperties();
        foreach (var ep in ipProps.GetActiveTcpListeners())
            ports.Add(new ConsoleFormatter.ListeningPort(ep.Port, "TCP", "—", 0));
        foreach (var ep in ipProps.GetActiveUdpListeners())
            ports.Add(new ConsoleFormatter.ListeningPort(ep.Port, "UDP", "—", 0));

        ports = ports.GroupBy(p => new { p.Port, p.Protocol }).Select(g => g.First()).ToList();
    }
    catch { }

    // Enrich with process names via netstat
    try
    {
        var psi = new System.Diagnostics.ProcessStartInfo("netstat", "-bno")
        {
            RedirectStandardOutput = true,
            UseShellExecute = false,
            CreateNoWindow = true
        };
        using var proc = System.Diagnostics.Process.Start(psi);
        if (proc != null)
        {
            var output = proc.StandardOutput.ReadToEnd();
            proc.WaitForExit(5000);
            var lines = output.Split('\n');
            for (int li = 0; li < lines.Length; li++)
            {
                var line = lines[li].Trim();
                if (!line.Contains("LISTENING")) continue;
                var parts = line.Split(new[] { ' ' }, StringSplitOptions.RemoveEmptyEntries);
                if (parts.Length < 5) continue;
                var proto = parts[0];
                var localAddr = parts[1];
                var colonIdx = localAddr.LastIndexOf(':');
                if (colonIdx < 0) continue;
                if (!int.TryParse(localAddr[(colonIdx + 1)..], out var port)) continue;
                if (!int.TryParse(parts[^1], out var pid)) continue;
                var processName = "—";
                if (li + 1 < lines.Length)
                {
                    var nextLine = lines[li + 1].Trim();
                    if (nextLine.StartsWith("[") && nextLine.EndsWith("]"))
                        processName = nextLine[1..^1];
                }
                var existing = ports.FirstOrDefault(p => p.Port == port && p.Protocol == proto);
                if (existing != null) ports.Remove(existing);
                ports.Add(new ConsoleFormatter.ListeningPort(port, proto, processName, pid));
            }
        }
    }
    catch { }

    return ports;
}

static List<ConsoleFormatter.StartupEntry> CollectStartupPrograms()
{
    var entries = new List<ConsoleFormatter.StartupEntry>();
    var regPaths = new (Microsoft.Win32.RegistryKey root, string path, string location)[]
    {
        (Microsoft.Win32.Registry.LocalMachine, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "HKLM\\Run"),
        (Microsoft.Win32.Registry.CurrentUser, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "HKCU\\Run"),
        (Microsoft.Win32.Registry.LocalMachine, @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", "HKLM\\Run (x86)"),
    };

    foreach (var (root, path, location) in regPaths)
    {
        try
        {
            using var key = root.OpenSubKey(path);
            if (key == null) continue;
            foreach (var valueName in key.GetValueNames())
            {
                var cmd = key.GetValue(valueName)?.ToString() ?? "";
                if (!string.IsNullOrWhiteSpace(valueName) && !string.IsNullOrWhiteSpace(cmd))
                    entries.Add(new ConsoleFormatter.StartupEntry(valueName, cmd, location));
            }
        }
        catch { }
    }
    return entries;
}

static List<ConsoleFormatter.ScheduledTaskEntry> CollectScheduledTasks()
{
    var tasks = new List<ConsoleFormatter.ScheduledTaskEntry>();
    try
    {
        var psi = new System.Diagnostics.ProcessStartInfo("schtasks", "/query /fo CSV /nh")
        {
            RedirectStandardOutput = true,
            UseShellExecute = false,
            CreateNoWindow = true
        };
        using var proc = System.Diagnostics.Process.Start(psi);
        if (proc != null)
        {
            var output = proc.StandardOutput.ReadToEnd();
            proc.WaitForExit(10000);
            foreach (var line in output.Split('\n'))
            {
                var trimmed = line.Trim();
                if (string.IsNullOrEmpty(trimmed)) continue;
                var fields = ParseCsvLine(trimmed);
                if (fields.Count < 3) continue;
                var name = fields[0].Trim('"');
                var nextRun = fields[1].Trim('"');
                var state = fields[2].Trim('"');
                if (name.StartsWith(@"\Microsoft\Windows\")) continue;
                if (name == "TaskName") continue;
                tasks.Add(new ConsoleFormatter.ScheduledTaskEntry(name, state, nextRun, "—"));
            }
        }
    }
    catch { }
    return tasks;
}

static List<string> ParseCsvLine(string line)
{
    var fields = new List<string>();
    var current = new System.Text.StringBuilder();
    bool inQuotes = false;
    foreach (var ch in line)
    {
        if (ch == '"') { inQuotes = !inQuotes; current.Append(ch); }
        else if (ch == ',' && !inQuotes) { fields.Add(current.ToString()); current.Clear(); }
        else { current.Append(ch); }
    }
    fields.Add(current.ToString());
    return fields;
}

// ── Tag Management ───────────────────────────────────────────────

static string GetTagStorePath() =>
    Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "WinSentinel", "tags.json");

static FindingTagManager LoadTagManager()
{
    var manager = new FindingTagManager();
    var path = GetTagStorePath();
    if (File.Exists(path))
    {
        var json = File.ReadAllText(path);
        manager.ImportJson(json, merge: false);
    }
    return manager;
}

static void SaveTagManager(FindingTagManager manager)
{
    var path = GetTagStorePath();
    var dir = Path.GetDirectoryName(path)!;
    if (!Directory.Exists(dir))
        Directory.CreateDirectory(dir);
    File.WriteAllText(path, manager.ExportJson());
}

static int HandleTag(CliOptions options)
{
    var manager = LoadTagManager();

    return options.TagAction switch
    {
        TagAction.Add => HandleTagAdd(manager, options),
        TagAction.Remove => HandleTagRemove(manager, options),
        TagAction.List => HandleTagList(manager, options),
        TagAction.Search => HandleTagSearch(manager, options),
        TagAction.Report => HandleTagReport(manager, options),
        TagAction.AutoTag => HandleTagAutoTag(manager, options),
        TagAction.Rename => HandleTagRename(manager, options),
        TagAction.Delete => HandleTagDelete(manager, options),
        TagAction.Export => HandleTagExport(manager, options),
        TagAction.Import => HandleTagImport(manager, options),
        _ => HandleTagReport(manager, options)
    };
}

static int HandleTagAdd(FindingTagManager manager, CliOptions options)
{
    if (string.IsNullOrWhiteSpace(options.TagFindingTitle))
    {
        ConsoleFormatter.PrintError("--tag-finding is required for 'add'. Specify the finding title.");
        return 3;
    }
    if (options.TagValues.Count == 0)
    {
        ConsoleFormatter.PrintError("At least one --tag-value is required for 'add'.");
        return 3;
    }

    var category = options.TagFindingCategory ?? "Unknown";
    var tagged = manager.Tag(options.TagFindingTitle, category, options.TagValues.ToArray());

    // Also add annotation if provided
    if (!string.IsNullOrWhiteSpace(options.TagAnnotation))
    {
        manager.Annotate(options.TagFindingTitle, category, options.TagAnnotation, options.TagAuthor);
    }

    SaveTagManager(manager);

    if (options.Json)
    {
        var jsonOptions = new JsonSerializerOptions { WriteIndented = true, Converters = { new JsonStringEnumConverter() } };
        WriteOutput(JsonSerializer.Serialize(new
        {
            action = "tagged",
            finding = options.TagFindingTitle,
            category,
            tags = tagged.Tags.ToList(),
            totalTags = tagged.Tags.Count
        }, jsonOptions), options.OutputFile);
    }
    else
    {
        ConsoleFormatter.PrintTagAdded(options.TagFindingTitle, category, options.TagValues);
    }

    return 0;
}

static int HandleTagRemove(FindingTagManager manager, CliOptions options)
{
    if (string.IsNullOrWhiteSpace(options.TagFindingTitle))
    {
        ConsoleFormatter.PrintError("--tag-finding is required for 'remove'.");
        return 3;
    }
    if (options.TagValues.Count == 0)
    {
        ConsoleFormatter.PrintError("At least one --tag-value is required for 'remove'.");
        return 3;
    }

    var category = options.TagFindingCategory ?? "Unknown";
    var removed = manager.Untag(options.TagFindingTitle, category, options.TagValues.ToArray());

    SaveTagManager(manager);

    if (options.Json)
    {
        var jsonOptions = new JsonSerializerOptions { WriteIndented = true, Converters = { new JsonStringEnumConverter() } };
        WriteOutput(JsonSerializer.Serialize(new
        {
            action = "untagged",
            finding = options.TagFindingTitle,
            category,
            removedTags = options.TagValues,
            success = removed
        }, jsonOptions), options.OutputFile);
    }
    else
    {
        ConsoleFormatter.PrintTagRemoved(options.TagFindingTitle, category, options.TagValues, removed);
    }

    return 0;
}

static int HandleTagList(FindingTagManager manager, CliOptions options)
{
    IReadOnlyList<FindingTagManager.TaggedFinding> findings;

    if (options.TagValues.Count > 0)
    {
        // Filter by specific tag(s)
        findings = manager.GetByAnyTag(options.TagValues.ToArray());
    }
    else
    {
        findings = manager.Findings.Values
            .OrderByDescending(f => f.LastModifiedAt)
            .ToList();
    }

    if (options.Json)
    {
        var jsonOptions = new JsonSerializerOptions { WriteIndented = true, Converters = { new JsonStringEnumConverter() } };
        WriteOutput(JsonSerializer.Serialize(new
        {
            count = findings.Count,
            filter = options.TagValues.Count > 0 ? options.TagValues : null,
            findings = findings.Select(f => new
            {
                title = f.Title,
                category = f.Category,
                tags = f.Tags.ToList(),
                annotations = f.Annotations.Count,
                lastModified = f.LastModifiedAt
            })
        }, jsonOptions), options.OutputFile);
    }
    else
    {
        ConsoleFormatter.PrintTagList(findings, options.TagValues);
    }

    return 0;
}

static int HandleTagSearch(FindingTagManager manager, CliOptions options)
{
    var query = options.TagSearchQuery ?? options.TagFindingTitle ?? "";
    if (string.IsNullOrWhiteSpace(query))
    {
        ConsoleFormatter.PrintError("Provide a search query with --tag-search.");
        return 3;
    }

    var results = manager.Search(query);

    if (options.Json)
    {
        var jsonOptions = new JsonSerializerOptions { WriteIndented = true, Converters = { new JsonStringEnumConverter() } };
        WriteOutput(JsonSerializer.Serialize(new
        {
            query,
            count = results.Count,
            results = results.Select(f => new
            {
                title = f.Title,
                category = f.Category,
                tags = f.Tags.ToList(),
                annotations = f.Annotations.Count
            })
        }, jsonOptions), options.OutputFile);
    }
    else
    {
        ConsoleFormatter.PrintTagSearch(results, query);
    }

    return 0;
}

static int HandleTagReport(FindingTagManager manager, CliOptions options)
{
    var report = manager.GenerateReport();

    if (options.Json)
    {
        var jsonOptions = new JsonSerializerOptions { WriteIndented = true, Converters = { new JsonStringEnumConverter() } };
        WriteOutput(JsonSerializer.Serialize(new
        {
            generatedAt = report.GeneratedAt,
            totalFindings = report.TotalFindings,
            totalTags = report.TotalTags,
            totalAnnotations = report.TotalAnnotations,
            untaggedCount = report.UntaggedCount,
            tagCounts = report.TagCounts,
            recentlyModified = report.RecentlyModified.Select(f => new
            {
                title = f.Title,
                category = f.Category,
                tags = f.Tags.ToList(),
                lastModified = f.LastModifiedAt
            })
        }, jsonOptions), options.OutputFile);
    }
    else
    {
        ConsoleFormatter.PrintTagReport(report);
    }

    return 0;
}

static int HandleTagAutoTag(FindingTagManager manager, CliOptions options)
{
    // Run an audit and auto-tag all findings by severity
    var engine = BuildEngine(options.ModulesFilter);

    if (!options.Quiet && !options.Json)
    {
        ConsoleFormatter.PrintBanner();
        Console.WriteLine("  Running audit for auto-tagging...");
        Console.WriteLine();
    }

    var progress = options.Quiet || options.Json
        ? null
        : new Progress<(string module, int current, int total)>(p =>
            ConsoleFormatter.PrintProgress(p.module, p.current, p.total));

    var report = engine.RunFullAuditAsync(progress).GetAwaiter().GetResult();

    if (!options.Quiet && !options.Json)
    {
        ConsoleFormatter.PrintProgressDone(engine.Modules.Count, TimeSpan.Zero);
    }

    var count = manager.AutoTagBySeverity(report);

    // Also apply any custom tags from --tag-value
    if (options.TagValues.Count > 0)
    {
        count += manager.TagFromReport(report, options.TagValues.ToArray());
    }

    SaveTagManager(manager);

    if (options.Json)
    {
        var jsonOptions = new JsonSerializerOptions { WriteIndented = true, Converters = { new JsonStringEnumConverter() } };
        WriteOutput(JsonSerializer.Serialize(new
        {
            action = "auto-tagged",
            findingsTagged = count,
            totalTracked = manager.Count
        }, jsonOptions), options.OutputFile);
    }
    else
    {
        ConsoleFormatter.PrintTagAutoTagged(count, manager.Count);
    }

    return 0;
}

static int HandleTagRename(FindingTagManager manager, CliOptions options)
{
    if (string.IsNullOrWhiteSpace(options.TagRenameFrom) || string.IsNullOrWhiteSpace(options.TagRenameTo))
    {
        ConsoleFormatter.PrintError("Both --tag-rename-from and --tag-rename-to are required.");
        return 3;
    }

    var affected = manager.RenameTag(options.TagRenameFrom, options.TagRenameTo);
    SaveTagManager(manager);

    if (options.Json)
    {
        var jsonOptions = new JsonSerializerOptions { WriteIndented = true, Converters = { new JsonStringEnumConverter() } };
        WriteOutput(JsonSerializer.Serialize(new
        {
            action = "renamed",
            from = options.TagRenameFrom,
            to = options.TagRenameTo,
            findingsAffected = affected
        }, jsonOptions), options.OutputFile);
    }
    else
    {
        ConsoleFormatter.PrintTagRenamed(options.TagRenameFrom, options.TagRenameTo, affected);
    }

    return 0;
}

static int HandleTagDelete(FindingTagManager manager, CliOptions options)
{
    if (options.TagValues.Count == 0)
    {
        ConsoleFormatter.PrintError("At least one --tag-value is required for 'delete'.");
        return 3;
    }

    int total = 0;
    foreach (var tag in options.TagValues)
    {
        total += manager.DeleteTag(tag);
    }

    SaveTagManager(manager);

    if (options.Json)
    {
        var jsonOptions = new JsonSerializerOptions { WriteIndented = true, Converters = { new JsonStringEnumConverter() } };
        WriteOutput(JsonSerializer.Serialize(new
        {
            action = "deleted",
            deletedTags = options.TagValues,
            findingsAffected = total
        }, jsonOptions), options.OutputFile);
    }
    else
    {
        ConsoleFormatter.PrintTagDeleted(options.TagValues, total);
    }

    return 0;
}

static int HandleTagExport(FindingTagManager manager, CliOptions options)
{
    var json = manager.ExportJson();
    var outputPath = options.OutputFile ?? options.TagImportFile;

    if (outputPath != null)
    {
        File.WriteAllText(outputPath, json);
        if (!options.Quiet)
        {
            var orig = Console.ForegroundColor;
            Console.ForegroundColor = ConsoleColor.Green;
            Console.WriteLine($"  ✓ Tags exported to {outputPath} ({manager.Count} findings)");
            Console.ForegroundColor = orig;
        }
    }
    else
    {
        WriteOutput(json, null);
    }

    return 0;
}

static int HandleTagImport(FindingTagManager manager, CliOptions options)
{
    var importPath = options.TagImportFile ?? options.OutputFile;
    if (string.IsNullOrWhiteSpace(importPath) || !File.Exists(importPath))
    {
        ConsoleFormatter.PrintError("Provide a valid file path with --tag-file for import.");
        return 3;
    }

    var json = File.ReadAllText(importPath);
    var count = manager.ImportJson(json, options.TagMerge);
    SaveTagManager(manager);

    if (options.Json)
    {
        var jsonOptions = new JsonSerializerOptions { WriteIndented = true, Converters = { new JsonStringEnumConverter() } };
        WriteOutput(JsonSerializer.Serialize(new
        {
            action = "imported",
            file = importPath,
            findingsImported = count,
            merge = options.TagMerge,
            totalTracked = manager.Count
        }, jsonOptions), options.OutputFile);
    }
    else
    {
        var orig = Console.ForegroundColor;
        Console.ForegroundColor = ConsoleColor.Green;
        Console.WriteLine($"  ✓ Imported {count} findings from {importPath} (merge: {options.TagMerge})");
        Console.ForegroundColor = orig;
        Console.WriteLine($"  Total tracked findings: {manager.Count}");
        Console.WriteLine();
    }

    return 0;
}

// ── Hotspot Analysis ────────────────────────────────────────────────

static int HandleHotspots(CliOptions options)
{
    var historyService = new AuditHistoryService();
    historyService.EnsureDatabase();

    var runs = historyService.GetHistory(options.HotspotDays);

    if (runs.Count == 0)
    {
        if (options.Json)
        {
            WriteOutput("{\"error\": \"No audit history found. Run some audits first.\"}", options.OutputFile);
        }
        else if (!options.Quiet)
        {
            Console.WriteLine();
            ConsoleFormatter.PrintError("No audit history found. Run some audits first.");
        }
        return 1;
    }

    // Load full details for each run
    var detailedRuns = new List<AuditRunRecord>();
    foreach (var run in runs)
    {
        var detailed = historyService.GetRunDetails(run.Id);
        if (detailed != null)
            detailedRuns.Add(detailed);
    }

    var analyzer = new HotspotAnalyzer();
    var result = analyzer.Analyze(detailedRuns, options.HotspotMaxRuns);

    if (options.Json)
    {
        var jsonOptions = new JsonSerializerOptions { WriteIndented = true, Converters = { new JsonStringEnumConverter() } };
        WriteOutput(JsonSerializer.Serialize(result, jsonOptions), options.OutputFile);
        return 0;
    }

    if (options.Markdown)
    {
        var sb = new System.Text.StringBuilder();
        sb.AppendLine("# 🔥 Security Hotspot Analysis");
        sb.AppendLine();
        sb.AppendLine($"**Runs analyzed:** {result.RunsAnalyzed} (over {result.DaysSpan} days)");
        sb.AppendLine($"**Overall heat:** {result.OverallHeatLevel} ({result.OverallHeat:F1})");
        sb.AppendLine($"**Hottest category:** {result.HottestCategory}");
        sb.AppendLine($"**Hottest module:** {result.HottestModule}");
        sb.AppendLine();

        if (result.CategoryHotspots.Count > 0)
        {
            sb.AppendLine("## Category Hotspots");
            sb.AppendLine();
            sb.AppendLine("| # | Category | Heat | Level | Rate | C | W | I | Avg | Trend |");
            sb.AppendLine("|---|----------|------|-------|------|---|---|---|-----|-------|");
            var idx = 0;
            foreach (var h in result.CategoryHotspots.Take(options.HotspotTop))
            {
                idx++;
                sb.AppendLine($"| {idx} | {h.Name} | {h.HeatScore:F1} | {h.HeatLevel} | {h.AppearanceRate:F0}% | {h.CriticalFindings} | {h.WarningFindings} | {h.InfoFindings} | {h.AvgFindingsPerRun:F1} | {h.Trend} |");
            }
            sb.AppendLine();
        }

        if (result.ModuleHotspots.Count > 0)
        {
            sb.AppendLine("## Module Hotspots");
            sb.AppendLine();
            sb.AppendLine("| # | Module | Heat | Level | Rate | C | W | I | Avg | Trend |");
            sb.AppendLine("|---|--------|------|-------|------|---|---|---|-----|-------|");
            var idx = 0;
            foreach (var h in result.ModuleHotspots.Take(options.HotspotTop))
            {
                idx++;
                sb.AppendLine($"| {idx} | {h.Name} | {h.HeatScore:F1} | {h.HeatLevel} | {h.AppearanceRate:F0}% | {h.CriticalFindings} | {h.WarningFindings} | {h.InfoFindings} | {h.AvgFindingsPerRun:F1} | {h.Trend} |");
            }
        }

        WriteOutput(sb.ToString(), options.OutputFile);
        return 0;
    }

    ConsoleFormatter.PrintHotspotResult(result, options.Quiet, options.HotspotTop);
    return 0;
}

// ── KPI Dashboard ────────────────────────────────────────────────────

static int HandleKpi(CliOptions options)
{
    var historyService = new AuditHistoryService();
    historyService.EnsureDatabase();

    var runs = historyService.GetHistory(options.KpiDays);

    if (runs.Count == 0)
    {
        if (options.Json)
        {
            WriteOutput("{\"error\": \"No audit history found. Run some audits first.\"}", options.OutputFile);
        }
        else if (!options.Quiet)
        {
            Console.WriteLine();
            ConsoleFormatter.PrintError("No audit history found. Run some audits first.");
        }
        return 1;
    }

    // Load full details for each run
    var detailedRuns = new List<AuditRunRecord>();
    foreach (var run in runs)
    {
        var detailed = historyService.GetRunDetails(run.Id);
        if (detailed != null)
            detailedRuns.Add(detailed);
    }

    var kpiService = new SecurityKpiService();
    var result = kpiService.Compute(detailedRuns, options.KpiDays);

    if (options.Json)
    {
        var jsonOptions = new JsonSerializerOptions { WriteIndented = true, Converters = { new JsonStringEnumConverter() } };
        WriteOutput(JsonSerializer.Serialize(result, jsonOptions), options.OutputFile);
        return 0;
    }

    if (options.Markdown)
    {
        var sb = new System.Text.StringBuilder();
        sb.AppendLine("# 📊 Security KPI Dashboard");
        sb.AppendLine();
        sb.AppendLine($"**Period:** {result.PeriodStart:yyyy-MM-dd} → {result.PeriodEnd:yyyy-MM-dd} ({result.DaysSpan} days, {result.RunsAnalyzed} scans)");
        sb.AppendLine($"**Health:** {result.HealthRating} ({result.HealthScore}/100)");
        sb.AppendLine();

        sb.AppendLine("## Score KPIs");
        sb.AppendLine();
        sb.AppendLine($"| Metric | Value |");
        sb.AppendLine($"|--------|-------|");
        sb.AppendLine($"| Current Score | {result.CurrentScore} |");
        sb.AppendLine($"| Average Score | {result.AverageScore:F1} |");
        sb.AppendLine($"| Score Trend | {result.ScoreTrend} ({result.ScoreChange:+#;-#;0}) |");
        sb.AppendLine($"| Score Volatility | {result.ScoreVolatility} |");
        sb.AppendLine();

        sb.AppendLine("## Finding KPIs");
        sb.AppendLine();
        sb.AppendLine($"| Metric | Value |");
        sb.AppendLine($"|--------|-------|");
        sb.AppendLine($"| Current Findings | {result.CurrentFindings} |");
        sb.AppendLine($"| New Findings | {result.NewFindings} |");
        sb.AppendLine($"| Resolved Findings | {result.ResolvedFindings} |");
        sb.AppendLine($"| Net Change | {result.FindingNetChange:+#;-#;0} |");
        sb.AppendLine($"| Recurring Findings | {result.RecurringFindings} ({result.RecurrenceRate}%) |");
        sb.AppendLine();

        sb.AppendLine("## Severity & MTTR");
        sb.AppendLine();
        sb.AppendLine($"| Metric | Value |");
        sb.AppendLine($"|--------|-------|");
        sb.AppendLine($"| Current Critical | {result.CurrentCritical} |");
        sb.AppendLine($"| Current Warnings | {result.CurrentWarnings} |");
        sb.AppendLine($"| Peak Critical | {result.PeakCritical} |");
        sb.AppendLine($"| Avg Critical/Scan | {result.AvgCriticalPerScan} |");
        sb.AppendLine($"| MTTR Critical | {(result.MeanTimeToRemediateCritical.HasValue ? $"{result.MeanTimeToRemediateCritical:F1} days" : "N/A")} |");
        sb.AppendLine($"| MTTR Warning | {(result.MeanTimeToRemediateWarning.HasValue ? $"{result.MeanTimeToRemediateWarning:F1} days" : "N/A")} |");
        sb.AppendLine();

        sb.AppendLine("## Security Debt");
        sb.AppendLine();
        sb.AppendLine($"| Metric | Value |");
        sb.AppendLine($"|--------|-------|");
        sb.AppendLine($"| Current Debt | {result.SecurityDebt} |");
        sb.AppendLine($"| Debt Trend | {result.DebtTrend} ({result.DebtChange:+#.#;-#.#;0}) |");
        sb.AppendLine();

        sb.AppendLine("## Scan Cadence");
        sb.AppendLine();
        sb.AppendLine($"| Metric | Value |");
        sb.AppendLine($"|--------|-------|");
        sb.AppendLine($"| Scans/Week | {result.ScansPerWeek} |");
        sb.AppendLine($"| Avg Gap | {result.AvgDaysBetweenScans} days |");
        sb.AppendLine($"| Max Gap | {result.MaxScanGap} days |");
        sb.AppendLine();

        if (result.Recommendations.Count > 0)
        {
            sb.AppendLine("## Recommendations");
            sb.AppendLine();
            foreach (var rec in result.Recommendations)
                sb.AppendLine($"- {rec}");
        }

        WriteOutput(sb.ToString(), options.OutputFile);
        return 0;
    }

    ConsoleFormatter.PrintKpiReport(result, options.Quiet);
    return 0;
}

// ── SLA Tracker ──────────────────────────────────────────────────────

static async Task<int> HandleSla(CliOptions options)
{
    var engine = BuildEngine(options.ModulesFilter);
    var sw = Stopwatch.StartNew();

    if (!options.Quiet && !options.Json)
    {
        ConsoleFormatter.PrintBanner();
        Console.WriteLine("  Running audit for SLA tracking...");
        Console.WriteLine();
    }

    var progress = options.Quiet || options.Json
        ? null
        : new Progress<(string module, int current, int total)>(p =>
            ConsoleFormatter.PrintProgress(p.module, p.current, p.total));

    var report = await engine.RunFullAuditAsync(progress);
    sw.Stop();

    if (!options.Quiet && !options.Json)
    {
        ConsoleFormatter.PrintProgressDone(engine.Modules.Count, sw.Elapsed);
        ConsoleFormatter.PrintScore(report.SecurityScore);
        Console.WriteLine();
    }

    // Select SLA policy
    var policy = options.SlaPolicy switch
    {
        "strict" => SlaTracker.SlaPolicy.Strict,
        "relaxed" => SlaTracker.SlaPolicy.Relaxed,
        _ => SlaTracker.SlaPolicy.Enterprise
    };

    var tracker = new SlaTracker(policy);

    // Load existing tracked findings from history if available
    var slaDataPath = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "WinSentinel", "sla-tracking.json");

    if (File.Exists(slaDataPath))
    {
        try
        {
            var existingJson = File.ReadAllText(slaDataPath);
            tracker.ImportJson(existingJson);
        }
        catch
        {
            // Ignore corrupt data, start fresh
        }
    }

    // Track new findings from current scan
    var tracked = tracker.TrackReport(report);

    // Auto-resolve findings that are no longer present
    var currentTitles = new HashSet<string>(
        report.Results.SelectMany(r => r.Findings)
            .Where(f => f.Severity != Severity.Pass)
            .Select(f => f.Title));

    var autoResolved = 0;
    foreach (var finding in tracker.GetOpen())
    {
        if (!currentTitles.Contains(finding.Title))
        {
            finding.ResolvedAt = DateTimeOffset.UtcNow;
            finding.ResolutionNotes = "Auto-resolved: finding no longer present in scan";
            autoResolved++;
        }
    }

    // Save updated tracking data
    var dir = Path.GetDirectoryName(slaDataPath);
    if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
    File.WriteAllText(slaDataPath, tracker.ExportJson());

    // Generate output based on action
    switch (options.SlaAction)
    {
        case SlaAction.Overdue:
            return HandleSlaOverdue(tracker, options);

        case SlaAction.Approaching:
            return HandleSlaApproaching(tracker, options);

        case SlaAction.Export:
            var exportJson = tracker.ExportJson();
            WriteOutput(exportJson, options.OutputFile);
            if (!options.Quiet && options.OutputFile != null)
            {
                Console.ForegroundColor = ConsoleColor.Green;
                Console.WriteLine($"  ✓ SLA tracking data exported to {options.OutputFile}");
                Console.ResetColor();
            }
            return 0;

        case SlaAction.Report:
        default:
            return HandleSlaReport(tracker, options, tracked, autoResolved);
    }
}

static int HandleSlaReport(SlaTracker tracker, CliOptions options, int newlyTracked, int autoResolved)
{
    var slaReport = tracker.GenerateReport();

    if (options.Json)
    {
        var jsonResult = new
        {
            policy = slaReport.PolicyName,
            generatedAt = slaReport.GeneratedAt,
            totalTracked = slaReport.TotalTracked,
            openCount = slaReport.OpenCount,
            resolvedCount = slaReport.ResolvedCount,
            overdueCount = slaReport.OverdueCount,
            approachingCount = slaReport.ApproachingCount,
            compliancePercent = slaReport.CompliancePercent,
            meanTimeToRemediate = slaReport.MeanTimeToRemediate?.TotalHours,
            newlyTracked,
            autoResolved,
            bySeverity = slaReport.BySeverity.ToDictionary(
                kv => kv.Key.ToString(),
                kv => new
                {
                    total = kv.Value.Total,
                    metSla = kv.Value.MetSla,
                    missedSla = kv.Value.MissedSla,
                    onTrack = kv.Value.OnTrack,
                    compliancePercent = kv.Value.CompliancePercent
                }),
            overdue = slaReport.TopOverdue.Select(a => new
            {
                id = a.Finding.Id,
                title = a.Finding.Title,
                severity = a.Finding.Severity.ToString(),
                category = a.Finding.Category,
                urgency = a.UrgencyLabel
            }),
            approaching = slaReport.ApproachingDeadline.Select(a => new
            {
                id = a.Finding.Id,
                title = a.Finding.Title,
                severity = a.Finding.Severity.ToString(),
                category = a.Finding.Category,
                urgency = a.UrgencyLabel
            })
        };

        var jsonOptions = new JsonSerializerOptions { WriteIndented = true, Converters = { new JsonStringEnumConverter() } };
        WriteOutput(JsonSerializer.Serialize(jsonResult, jsonOptions), options.OutputFile);
        return 0;
    }

    // Text report
    var orig = Console.ForegroundColor;

    Console.ForegroundColor = ConsoleColor.Cyan;
    Console.WriteLine("  ╔══════════════════════════════════════════════╗");
    Console.WriteLine("  ║       ⏱️  SLA Compliance Dashboard          ║");
    Console.WriteLine("  ╚══════════════════════════════════════════════╝");
    Console.ForegroundColor = orig;
    Console.WriteLine();

    // Policy info
    Console.Write("  Policy:         ");
    Console.ForegroundColor = ConsoleColor.White;
    Console.WriteLine(slaReport.PolicyName);
    Console.ForegroundColor = orig;

    // Compliance
    Console.Write("  SLA Compliance: ");
    Console.ForegroundColor = slaReport.CompliancePercent >= 90 ? ConsoleColor.Green :
                               slaReport.CompliancePercent >= 70 ? ConsoleColor.Yellow : ConsoleColor.Red;
    Console.WriteLine($"{slaReport.CompliancePercent}%");
    Console.ForegroundColor = orig;

    // Counts
    Console.Write("  Total Tracked:  ");
    Console.ForegroundColor = ConsoleColor.White;
    Console.WriteLine(slaReport.TotalTracked);
    Console.ForegroundColor = orig;

    Console.Write("  Open:           ");
    Console.ForegroundColor = slaReport.OpenCount > 0 ? ConsoleColor.Yellow : ConsoleColor.Green;
    Console.WriteLine(slaReport.OpenCount);
    Console.ForegroundColor = orig;

    Console.Write("  Resolved:       ");
    Console.ForegroundColor = ConsoleColor.Green;
    Console.WriteLine(slaReport.ResolvedCount);
    Console.ForegroundColor = orig;

    Console.Write("  Overdue:        ");
    Console.ForegroundColor = slaReport.OverdueCount > 0 ? ConsoleColor.Red : ConsoleColor.Green;
    Console.WriteLine(slaReport.OverdueCount);
    Console.ForegroundColor = orig;

    Console.Write("  Approaching:    ");
    Console.ForegroundColor = slaReport.ApproachingCount > 0 ? ConsoleColor.Yellow : ConsoleColor.DarkGray;
    Console.WriteLine(slaReport.ApproachingCount);
    Console.ForegroundColor = orig;

    if (slaReport.MeanTimeToRemediate.HasValue)
    {
        Console.Write("  Mean TTR:       ");
        Console.ForegroundColor = ConsoleColor.White;
        var mttr = slaReport.MeanTimeToRemediate.Value;
        if (mttr.TotalDays >= 1)
            Console.WriteLine($"{mttr.Days}d {mttr.Hours}h");
        else
            Console.WriteLine($"{(int)mttr.TotalHours}h {mttr.Minutes}m");
        Console.ForegroundColor = orig;
    }

    if (newlyTracked > 0 || autoResolved > 0)
    {
        Console.WriteLine();
        Console.ForegroundColor = ConsoleColor.DarkGray;
        Console.WriteLine($"  This scan: +{newlyTracked} tracked, {autoResolved} auto-resolved");
        Console.ForegroundColor = orig;
    }

    // Severity breakdown
    Console.WriteLine();
    Console.ForegroundColor = ConsoleColor.White;
    Console.WriteLine("  BY SEVERITY");
    Console.ForegroundColor = ConsoleColor.DarkGray;
    Console.WriteLine("  ──────────────────────────────────────────");
    Console.ForegroundColor = orig;

    foreach (var (sev, comp) in slaReport.BySeverity.OrderByDescending(kv => (int)kv.Key))
    {
        if (comp.Total == 0) continue;
        var sevColor = sev switch
        {
            Severity.Critical => ConsoleColor.Red,
            Severity.Warning => ConsoleColor.Yellow,
            _ => ConsoleColor.Cyan
        };
        Console.ForegroundColor = sevColor;
        Console.Write($"  {sev,-10}");
        Console.ForegroundColor = orig;
        Console.Write($"  Total: {comp.Total} | Met SLA: ");
        Console.ForegroundColor = ConsoleColor.Green;
        Console.Write(comp.MetSla);
        Console.ForegroundColor = orig;
        Console.Write(" | Missed: ");
        Console.ForegroundColor = comp.MissedSla > 0 ? ConsoleColor.Red : ConsoleColor.DarkGray;
        Console.Write(comp.MissedSla);
        Console.ForegroundColor = orig;
        Console.Write(" | On Track: ");
        Console.ForegroundColor = ConsoleColor.Green;
        Console.Write(comp.OnTrack);
        Console.ForegroundColor = orig;
        Console.Write($" | {comp.CompliancePercent}%");
        Console.WriteLine();
    }

    // Overdue items
    if (slaReport.TopOverdue.Count > 0)
    {
        Console.WriteLine();
        Console.ForegroundColor = ConsoleColor.Red;
        Console.WriteLine("  ⚠️  OVERDUE FINDINGS");
        Console.ForegroundColor = ConsoleColor.DarkGray;
        Console.WriteLine("  ──────────────────────────────────────────");
        Console.ForegroundColor = orig;

        foreach (var a in slaReport.TopOverdue.Take(options.SlaTop))
        {
            var sevColor = a.Finding.Severity == Severity.Critical ? ConsoleColor.Red : ConsoleColor.Yellow;
            Console.Write("  ");
            Console.ForegroundColor = sevColor;
            Console.Write($"[{a.Finding.Severity}]");
            Console.ForegroundColor = ConsoleColor.White;
            Console.Write($" {a.Finding.Title}");
            Console.ForegroundColor = ConsoleColor.DarkGray;
            Console.Write($"  ({a.Finding.Category})");
            Console.ForegroundColor = orig;
            Console.WriteLine();
            Console.ForegroundColor = ConsoleColor.Red;
            Console.WriteLine($"    {a.UrgencyLabel}");
            Console.ForegroundColor = orig;
        }
    }

    // Approaching deadline
    if (slaReport.ApproachingDeadline.Count > 0)
    {
        Console.WriteLine();
        Console.ForegroundColor = ConsoleColor.Yellow;
        Console.WriteLine("  ⏳ APPROACHING DEADLINE");
        Console.ForegroundColor = ConsoleColor.DarkGray;
        Console.WriteLine("  ──────────────────────────────────────────");
        Console.ForegroundColor = orig;

        foreach (var a in slaReport.ApproachingDeadline.Take(options.SlaTop))
        {
            var sevColor = a.Finding.Severity == Severity.Critical ? ConsoleColor.Red : ConsoleColor.Yellow;
            Console.Write("  ");
            Console.ForegroundColor = sevColor;
            Console.Write($"[{a.Finding.Severity}]");
            Console.ForegroundColor = ConsoleColor.White;
            Console.Write($" {a.Finding.Title}");
            Console.ForegroundColor = ConsoleColor.DarkGray;
            Console.Write($"  ({a.Finding.Category})");
            Console.ForegroundColor = orig;
            Console.WriteLine();
            Console.ForegroundColor = ConsoleColor.Yellow;
            Console.WriteLine($"    {a.UrgencyLabel}");
            Console.ForegroundColor = orig;
        }
    }

    Console.WriteLine();
    Console.ForegroundColor = ConsoleColor.DarkGray;
    Console.WriteLine("  Options: --sla overdue | --sla approaching | --sla export");
    Console.WriteLine("           --sla-policy strict|enterprise|relaxed");
    Console.ForegroundColor = orig;
    Console.WriteLine();

    // Save audit to history
    using var historyService = new AuditHistoryService();
    historyService.EnsureDatabase();

    return slaReport.OverdueCount > 0 ? 1 : 0;
}

static int HandleSlaOverdue(SlaTracker tracker, CliOptions options)
{
    var overdue = tracker.GetOverdue();

    if (options.Json)
    {
        var jsonResult = overdue.Select(f => new
        {
            id = f.Id,
            title = f.Title,
            severity = f.Severity.ToString(),
            category = f.Category,
            detectedAt = f.DetectedAt,
            deadline = f.Deadline,
            overdueBy = (DateTimeOffset.UtcNow - f.Deadline).TotalHours
        });
        var jsonOptions = new JsonSerializerOptions { WriteIndented = true, Converters = { new JsonStringEnumConverter() } };
        WriteOutput(JsonSerializer.Serialize(jsonResult, jsonOptions), options.OutputFile);
        return 0;
    }

    var orig = Console.ForegroundColor;
    Console.WriteLine();

    if (overdue.Count == 0)
    {
        Console.ForegroundColor = ConsoleColor.Green;
        Console.WriteLine("  ✓ No overdue findings. All within SLA!");
        Console.ForegroundColor = orig;
        Console.WriteLine();
        return 0;
    }

    Console.ForegroundColor = ConsoleColor.Red;
    Console.WriteLine($"  ⚠️  {overdue.Count} OVERDUE FINDING(S)");
    Console.ForegroundColor = ConsoleColor.DarkGray;
    Console.WriteLine("  ──────────────────────────────────────────");
    Console.ForegroundColor = orig;
    Console.WriteLine();

    foreach (var f in overdue.Take(options.SlaTop))
    {
        var overdueBy = DateTimeOffset.UtcNow - f.Deadline;
        var sevColor = f.Severity == Severity.Critical ? ConsoleColor.Red : ConsoleColor.Yellow;

        Console.Write($"  {f.Id}  ");
        Console.ForegroundColor = sevColor;
        Console.Write($"[{f.Severity}]");
        Console.ForegroundColor = ConsoleColor.White;
        Console.WriteLine($" {f.Title}");
        Console.ForegroundColor = ConsoleColor.DarkGray;
        Console.Write($"    Category: {f.Category}");
        Console.ForegroundColor = ConsoleColor.Red;
        Console.Write($"  | Overdue by: ");
        if (overdueBy.TotalDays >= 1)
            Console.Write($"{overdueBy.Days}d {overdueBy.Hours}h");
        else
            Console.Write($"{(int)overdueBy.TotalHours}h {overdueBy.Minutes}m");
        Console.ForegroundColor = orig;
        Console.WriteLine();
    }

    Console.WriteLine();
    return 1;
}

static int HandleSlaApproaching(SlaTracker tracker, CliOptions options)
{
    var approaching = tracker.GetApproaching();

    if (options.Json)
    {
        var jsonResult = approaching.Select(f => new
        {
            id = f.Id,
            title = f.Title,
            severity = f.Severity.ToString(),
            category = f.Category,
            detectedAt = f.DetectedAt,
            deadline = f.Deadline,
            hoursRemaining = (f.Deadline - DateTimeOffset.UtcNow).TotalHours
        });
        var jsonOptions = new JsonSerializerOptions { WriteIndented = true, Converters = { new JsonStringEnumConverter() } };
        WriteOutput(JsonSerializer.Serialize(jsonResult, jsonOptions), options.OutputFile);
        return 0;
    }

    var orig = Console.ForegroundColor;
    Console.WriteLine();

    if (approaching.Count == 0)
    {
        Console.ForegroundColor = ConsoleColor.Green;
        Console.WriteLine("  ✓ No findings approaching their deadline.");
        Console.ForegroundColor = orig;
        Console.WriteLine();
        return 0;
    }

    Console.ForegroundColor = ConsoleColor.Yellow;
    Console.WriteLine($"  ⏳ {approaching.Count} FINDING(S) APPROACHING DEADLINE");
    Console.ForegroundColor = ConsoleColor.DarkGray;
    Console.WriteLine("  ──────────────────────────────────────────");
    Console.ForegroundColor = orig;
    Console.WriteLine();

    foreach (var f in approaching.Take(options.SlaTop))
    {
        var remaining = f.Deadline - DateTimeOffset.UtcNow;
        var sevColor = f.Severity == Severity.Critical ? ConsoleColor.Red : ConsoleColor.Yellow;

        Console.Write($"  {f.Id}  ");
        Console.ForegroundColor = sevColor;
        Console.Write($"[{f.Severity}]");
        Console.ForegroundColor = ConsoleColor.White;
        Console.WriteLine($" {f.Title}");
        Console.ForegroundColor = ConsoleColor.DarkGray;
        Console.Write($"    Category: {f.Category}");
        Console.ForegroundColor = ConsoleColor.Yellow;
        Console.Write($"  | Time left: ");
        if (remaining.TotalDays >= 1)
            Console.Write($"{remaining.Days}d {remaining.Hours}h");
        else
            Console.Write($"{(int)remaining.TotalHours}h {remaining.Minutes}m");
        Console.ForegroundColor = orig;
        Console.WriteLine();
    }

    Console.WriteLine();
    return 0;
}

// ── Coverage Map ─────────────────────────────────────────────────────

static async Task<int> HandleCoverage(CliOptions options)
{
    var engine = BuildEngine(options.ModulesFilter);
    var sw = Stopwatch.StartNew();

    if (!options.Quiet)
    {
        ConsoleFormatter.PrintBanner();
        Console.WriteLine("  Running audit to generate coverage map...");
        Console.WriteLine();
    }

    var progress = options.Quiet
        ? null
        : new Progress<(string module, int current, int total)>(p =>
            ConsoleFormatter.PrintProgress(p.module, p.current, p.total));

    var report = await engine.RunFullAuditAsync(progress);
    sw.Stop();

    if (!options.Quiet)
    {
        ConsoleFormatter.PrintProgressDone(engine.Modules.Count, sw.Elapsed);
    }

    var coverageService = new SecurityCoverageService();
    var coverage = coverageService.Analyze(report);

    // Filter to gaps only if requested
    if (options.CoverageGapsOnly)
    {
        coverage = coverage with
        {
            Domains = coverage.Domains.Where(d => d.HasGap).ToList()
        };
    }

    if (options.Json)
    {
        var jsonOptions = new JsonSerializerOptions { WriteIndented = true, Converters = { new JsonStringEnumConverter() } };
        WriteOutput(JsonSerializer.Serialize(coverage, jsonOptions), options.OutputFile);
        return 0;
    }

    if (options.Markdown)
    {
        WriteOutput(ConsoleFormatter.FormatCoverageMarkdown(coverage), options.OutputFile);
        return 0;
    }

    if (!options.Quiet)
    {
        ConsoleFormatter.PrintCoverage(coverage);
    }

    return coverage.GapDomains > 0 ? 1 : 0;
}

// ── Risk Matrix ──────────────────────────────────────────────────────

static async Task<int> HandleRiskMatrix(CliOptions options)
{
    var engine = BuildEngine(options.ModulesFilter);

    if (!options.Quiet)
    {
        ConsoleFormatter.PrintBanner();
        Console.WriteLine("  Running audit to build risk matrix...");
        Console.WriteLine();
    }

    var progress = options.Quiet
        ? null
        : new Progress<(string module, int current, int total)>(p =>
            ConsoleFormatter.PrintProgress(p.module, p.current, p.total));

    var report = await engine.RunFullAuditAsync(progress);

    if (options.Json)
    {
        // Build the matrix data as JSON
        var matrixData = BuildRiskMatrixData(report);
        var jsonOpts = new JsonSerializerOptions
        {
            WriteIndented = true,
            Converters = { new JsonStringEnumConverter() }
        };
        Console.WriteLine(JsonSerializer.Serialize(matrixData, jsonOpts));
        return 0;
    }

    ConsoleFormatter.PrintRiskMatrix(report, options.RiskMatrixCounts);
    return 0;
}

static object BuildRiskMatrixData(SecurityReport report)
{
    // Classify findings into a likelihood × impact matrix
    // Impact: derived from severity (Critical=High, Warning=Medium, Info=Low)
    // Likelihood: derived from category frequency (how many findings in that category)
    var allFindings = report.Results.SelectMany(r => r.Findings)
        .Where(f => f.Severity != Severity.Pass)
        .ToList();

    var categoryGroups = allFindings.GroupBy(f => f.Category).ToList();
    var maxCount = categoryGroups.Any() ? categoryGroups.Max(g => g.Count()) : 0;

    var cells = new List<object>();
    foreach (var group in categoryGroups)
    {
        var likelihood = maxCount <= 1 ? "Low"
            : group.Count() >= maxCount * 0.66 ? "High"
            : group.Count() >= maxCount * 0.33 ? "Medium"
            : "Low";

        foreach (var finding in group)
        {
            var impact = finding.Severity switch
            {
                Severity.Critical => "High",
                Severity.Warning => "Medium",
                _ => "Low"
            };
            cells.Add(new { finding.Title, finding.Category, Impact = impact, Likelihood = likelihood, finding.Severity });
        }
    }

    return new
    {
        GeneratedAt = DateTimeOffset.UtcNow,
        TotalFindings = allFindings.Count,
        Matrix = cells
    };
}

// ── Noise Analyzer ──────────────────────────────────────────────────

static int HandleNoise(CliOptions options)
{
    var historyService = new AuditHistoryService();
    historyService.EnsureDatabase();

    var runs = historyService.GetHistory(options.NoiseDays);

    if (runs.Count == 0)
    {
        if (options.Json)
        {
            WriteOutput("{\"error\": \"No audit history found. Run some audits first.\"}", options.OutputFile);
        }
        else if (!options.Quiet)
        {
            Console.WriteLine();
            ConsoleFormatter.PrintError("No audit history found. Run some audits first.");
        }
        return 1;
    }

    var detailedRuns = new List<AuditRunRecord>();
    foreach (var run in runs)
    {
        var detailed = historyService.GetRunDetails(run.Id);
        if (detailed != null)
            detailedRuns.Add(detailed);
    }

    var analyzer = new NoiseAnalyzer();
    var result = analyzer.Analyze(detailedRuns, options.NoiseTop);

    if (options.Json)
    {
        var jsonOptions = new JsonSerializerOptions { WriteIndented = true, Converters = { new JsonStringEnumConverter() } };
        WriteOutput(JsonSerializer.Serialize(result, jsonOptions), options.OutputFile);
        return 0;
    }

    if (options.Markdown)
    {
        var sb = new System.Text.StringBuilder();
        sb.AppendLine("# 🔊 Noise Analysis Report");
        sb.AppendLine();
        sb.AppendLine($"**Period:** {options.NoiseDays} days ({result.RunsAnalyzed} scans)");
        sb.AppendLine($"**Noise Level:** {result.Stats.NoiseLevelRating}");
        sb.AppendLine($"**Total Finding Occurrences:** {result.TotalFindingOccurrences} ({result.UniqueFindingTitles} unique)");
        sb.AppendLine($"**Avg Findings/Scan:** {result.Stats.AvgFindingsPerScan}");
        sb.AppendLine();

        if (result.TopNoisyFindings.Count > 0)
        {
            sb.AppendLine("## Noisiest Findings");
            sb.AppendLine();
            sb.AppendLine("| # | Finding | Module | Severity | Hits | Rate | Action |");
            sb.AppendLine("|---|---------|--------|----------|------|------|--------|");
            for (int i = 0; i < result.TopNoisyFindings.Count; i++)
            {
                var f = result.TopNoisyFindings[i];
                var perennial = f.IsPerennial ? " 🔁" : "";
                sb.AppendLine($"| {i + 1} | {f.Title}{perennial} | {f.ModuleName} | {f.Severity} | {f.Occurrences} | {f.OccurrenceRate}% | {f.SuggestedAction} |");
            }
            sb.AppendLine();
        }

        if (result.TopNoisyModules.Count > 0)
        {
            sb.AppendLine("## Noisiest Modules");
            sb.AppendLine();
            sb.AppendLine("| Module | Category | Total | Avg/Scan | Unique | Share |");
            sb.AppendLine("|--------|----------|-------|----------|--------|-------|");
            foreach (var m in result.TopNoisyModules)
            {
                sb.AppendLine($"| {m.ModuleName} | {m.Category} | {m.TotalFindings} | {m.AvgFindingsPerScan} | {m.UniqueFindingTitles} | {m.NoiseShare}% |");
            }
            sb.AppendLine();
        }

        sb.AppendLine("## Summary");
        sb.AppendLine();
        sb.AppendLine($"- **Perennial findings** (100% of scans): {result.Stats.PerennialFindings}");
        sb.AppendLine($"- **High-frequency** (>80%): {result.Stats.HighFrequencyFindings}");
        sb.AppendLine($"- **Low-frequency** (<20%): {result.Stats.LowFrequencyFindings}");
        sb.AppendLine($"- **Estimated suppressible:** {result.Stats.EstimatedSuppressibleFindings}");

        WriteOutput(sb.ToString(), options.OutputFile);
        return 0;
    }

    ConsoleFormatter.PrintNoise(result, options);
    return 0;
}

// ── Gamification ─────────────────────────────────────────────────────

static int HandleGamify(CliOptions options)
{
    using var historyService = new AuditHistoryService();
    historyService.EnsureDatabase();

    var runs = historyService.GetHistory(options.GamifyDays);

    if (runs.Count == 0)
    {
        if (options.Json)
        {
            WriteOutput("{\"error\": \"No audit history found. Run some audits to start earning XP!\"}", options.OutputFile);
        }
        else if (!options.Quiet)
        {
            Console.WriteLine();
            ConsoleFormatter.PrintError("No audit history found. Run some audits to start earning XP!");
        }
        return 1;
    }

    var service = new GamificationService();
    var profile = service.Analyze(runs);

    if (options.Json)
    {
        var jsonOptions = new JsonSerializerOptions { WriteIndented = true, Converters = { new JsonStringEnumConverter() } };
        WriteOutput(JsonSerializer.Serialize(profile, jsonOptions), options.OutputFile);
        return 0;
    }

    if (options.Markdown)
    {
        var sb = new System.Text.StringBuilder();
        sb.AppendLine("# 🎮 Security Gamification Profile");
        sb.AppendLine();
        sb.AppendLine($"**Level:** {profile.Level} | **XP:** {profile.TotalXp:N0}");
        if (profile.XpToNextLevel > 0)
            sb.AppendLine($"**XP to next level:** {profile.XpToNextLevel:N0}");
        else
            sb.AppendLine("**🌟 MAX LEVEL REACHED!**");
        sb.AppendLine();
        sb.AppendLine("## Stats");
        sb.AppendLine();
        sb.AppendLine($"- Total Audits: {profile.TotalAudits}");
        sb.AppendLine($"- Latest Score: {profile.LatestScore}");
        sb.AppendLine($"- Highest Score: {profile.HighestScore}");
        sb.AppendLine($"- Average Score: {profile.AverageScore}");
        sb.AppendLine($"- Criticals Fixed: {profile.TotalCriticalFixed}");
        sb.AppendLine();
        sb.AppendLine("## Streaks");
        sb.AppendLine();
        sb.AppendLine($"- 🔥 Improvement: {profile.CurrentImprovementStreak} current / {profile.BestImprovementStreak} best");
        sb.AppendLine($"- 💪 Perfect (90+): {profile.CurrentPerfectStreak} current / {profile.BestPerfectStreak} best");
        sb.AppendLine();
        sb.AppendLine("## Achievements");
        sb.AppendLine();
        foreach (var a in profile.Achievements)
        {
            sb.AppendLine($"- {a.Icon} **{a.Name}** — {a.Description}");
        }
        WriteOutput(sb.ToString(), options.OutputFile);
        return 0;
    }

    ConsoleFormatter.PrintGamification(profile);
    return 0;
}

static int HandleHeatmap(CliOptions options)
{
    using var historyService = new AuditHistoryService();
    historyService.EnsureDatabase();

    var days = options.HeatmapWeeks * 7;
    var runs = historyService.GetHistory(days);

    if (runs.Count == 0)
    {
        if (options.Json)
        {
            WriteOutput("{\"error\": \"No audit history found. Run some audits to see your heatmap!\"}", options.OutputFile);
        }
        else if (!options.Quiet)
        {
            Console.WriteLine();
            ConsoleFormatter.PrintError("No audit history found. Run some audits to see your heatmap!");
        }
        return 1;
    }

    var service = new CalendarHeatmapService();
    var heatmap = service.Analyze(runs, options.HeatmapWeeks);

    if (options.Json)
    {
        var jsonOptions = new JsonSerializerOptions { WriteIndented = true, Converters = { new JsonStringEnumConverter() } };
        WriteOutput(JsonSerializer.Serialize(heatmap, jsonOptions), options.OutputFile);
        return 0;
    }

    if (options.Markdown)
    {
        var sb = new System.Text.StringBuilder();
        sb.AppendLine("# 📅 Audit Activity Heatmap");
        sb.AppendLine();
        sb.AppendLine($"- **Total Audits:** {heatmap.TotalAudits}");
        sb.AppendLine($"- **Active Days:** {heatmap.ActiveDays}");
        sb.AppendLine($"- **Best Score:** {heatmap.BestScore}/100");
        sb.AppendLine($"- **Worst Score:** {heatmap.WorstScore}/100");
        sb.AppendLine($"- **Current Streak:** {heatmap.CurrentStreak} days 🔥");
        sb.AppendLine($"- **Longest Streak:** {heatmap.LongestStreak} days 🏆");
        sb.AppendLine();
        sb.AppendLine("## Weekly Activity");
        sb.AppendLine();

        // Group by week
        var weekGroups = heatmap.Days.GroupBy(d => System.Globalization.CultureInfo.CurrentCulture.Calendar.GetWeekOfYear(
            d.Date.ToDateTime(TimeOnly.MinValue), System.Globalization.CalendarWeekRule.FirstDay, DayOfWeek.Sunday));
        foreach (var week in weekGroups.TakeLast(4))
        {
            var weekAudits = week.Sum(d => d.AuditCount);
            var weekFindings = week.Sum(d => d.TotalFindings);
            var weekCritical = week.Sum(d => d.CriticalCount);
            var start = week.First().Date;
            sb.AppendLine($"- **{start:MMM dd}**: {weekAudits} audits, {weekFindings} findings" +
                (weekCritical > 0 ? $", ⚠️ {weekCritical} critical" : ""));
        }

        WriteOutput(sb.ToString(), options.OutputFile);
        return 0;
    }

    ConsoleFormatter.PrintCalendarHeatmap(heatmap);
    return 0;
}

// ── Maturity Assessment ──────────────────────────────────────────────

static async Task<int> HandleMaturity(CliOptions options)
{
    var (report, engine, elapsed) = await RunAuditAsync(options, suppressOutput: options.Quiet,
        bannerMessage: "Running audit to assess security maturity...");

    var service = new MaturityAssessmentService();
    var assessment = service.Assess(report);

    if (options.Json)
    {
        var jsonOptions = new JsonSerializerOptions { WriteIndented = true, Converters = { new JsonStringEnumConverter() } };
        WriteOutput(JsonSerializer.Serialize(assessment, jsonOptions), options.OutputFile);
        return 0;
    }

    if (options.Markdown)
    {
        var sb = new System.Text.StringBuilder();
        sb.AppendLine("# 🏛️ Security Maturity Assessment");
        sb.AppendLine();
        sb.AppendLine($"- **Overall Grade:** {assessment.Grade} (Level {(int)assessment.OverallLevel} – {assessment.OverallLevel})");
        sb.AppendLine($"- **Score:** {assessment.OverallScore:F1}/5.0");
        sb.AppendLine($"- **Findings:** {assessment.TotalFindings} total, {assessment.CriticalFindings} critical, {assessment.WarningFindings} warnings");
        sb.AppendLine();
        sb.AppendLine("## Domain Breakdown");
        sb.AppendLine();
        sb.AppendLine("| Domain | Level | Score | Status |");
        sb.AppendLine("|--------|-------|-------|--------|");
        foreach (var d in assessment.Domains.OrderBy(d => (int)d.Level))
        {
            var emoji = d.Level switch
            {
                MaturityLevel.Optimizing => "🟢",
                MaturityLevel.Managed => "🟡",
                MaturityLevel.Defined => "🟠",
                _ => "🔴",
            };
            sb.AppendLine($"| {d.Name} | L{(int)d.Level} – {d.Level} | {d.Percentage:F0}% | {emoji} |");
        }
        sb.AppendLine();

        if (assessment.TopPriorities.Length > 0)
        {
            sb.AppendLine("## Top Priorities");
            sb.AppendLine();
            foreach (var p in assessment.TopPriorities)
                sb.AppendLine($"1. {p}");
        }

        WriteOutput(sb.ToString(), options.OutputFile);
        return 0;
    }

    ConsoleFormatter.PrintMaturity(assessment, options.MaturityGapsOnly);
    return 0;
}

// ── Watch (Continuous Monitor) ───────────────────────────────────────

static async Task<int> HandleWatch(CliOptions options)
{
    var orig = Console.ForegroundColor;

    Console.ForegroundColor = ConsoleColor.Cyan;
    Console.WriteLine("╔══════════════════════════════════════════════════════════════╗");
    Console.WriteLine("║          🔭  WinSentinel Watch — Live Monitor               ║");
    Console.WriteLine("╚══════════════════════════════════════════════════════════════╝");
    Console.ForegroundColor = orig;
    Console.WriteLine();
    Console.ForegroundColor = ConsoleColor.DarkGray;
    Console.Write("  Interval: ");
    Console.ForegroundColor = ConsoleColor.White;
    Console.Write($"{options.WatchIntervalSeconds}s");
    Console.ForegroundColor = ConsoleColor.DarkGray;
    if (options.WatchMaxRuns > 0)
    {
        Console.Write($"  │  Max runs: {options.WatchMaxRuns}");
    }
    Console.WriteLine($"  │  Press Ctrl+C to stop");
    Console.ForegroundColor = orig;
    Console.WriteLine();

    SecurityReport? previousReport = null;
    int runCount = 0;

    var cts = new CancellationTokenSource();
    Console.CancelKeyPress += (_, e) => { e.Cancel = true; cts.Cancel(); };

    while (!cts.Token.IsCancellationRequested)
    {
        runCount++;

        // Run audit silently
        var engine = BuildEngine(options.ModulesFilter);
        SecurityReport report;
        try
        {
            report = await engine.RunFullAuditAsync(null);
        }
        catch (Exception ex)
        {
            Console.ForegroundColor = ConsoleColor.Red;
            Console.WriteLine($"  [{DateTime.Now:HH:mm:ss}] Audit error: {ex.Message}");
            Console.ForegroundColor = orig;
            await Task.Delay(options.WatchIntervalSeconds * 1000, cts.Token).ConfigureAwait(false);
            continue;
        }

        // Pure delta computation — see WinSentinel.Cli.Watch.WatchDeltaCalculator
        // for the unit-tested data layer that drives this status line.
        var delta = WinSentinel.Cli.Watch.WatchDeltaCalculator.Compute(previousReport, report);
        var newFindings = delta.NewFindings;
        var resolvedFindings = delta.ResolvedFindings;
        var scoreChange = delta.ScoreChange;

        // Print status line
        Console.Write($"  [{DateTime.Now:HH:mm:ss}] ");

        var scoreColor = report.SecurityScore switch
        {
            >= 80 => ConsoleColor.Green,
            >= 60 => ConsoleColor.Yellow,
            _ => ConsoleColor.Red
        };

        Console.ForegroundColor = scoreColor;
        Console.Write($"Score: {report.SecurityScore}/100");
        Console.ForegroundColor = orig;

        Console.Write($"  ({SecurityScorer.GetGrade(report.SecurityScore)})");

        if (!delta.IsBaseline)
        {
            if (delta.ScoreImproved)
            {
                Console.ForegroundColor = ConsoleColor.Green;
                Console.Write($"  ↑+{scoreChange}");
            }
            else if (delta.ScoreRegressed)
            {
                Console.ForegroundColor = ConsoleColor.Red;
                Console.Write($"  ↓{scoreChange}");
            }
            else
            {
                Console.ForegroundColor = ConsoleColor.DarkGray;
                Console.Write("  →0");
            }
            Console.ForegroundColor = orig;
        }

        Console.Write($"  │  ");
        Console.ForegroundColor = ConsoleColor.Red;
        Console.Write($"{report.TotalCritical}C");
        Console.ForegroundColor = orig;
        Console.Write("/");
        Console.ForegroundColor = ConsoleColor.Yellow;
        Console.Write($"{report.TotalWarnings}W");
        Console.ForegroundColor = orig;

        if (delta.HasNew || delta.HasResolved)
        {
            Console.Write("  │  ");
            if (delta.HasNew)
            {
                Console.ForegroundColor = ConsoleColor.Red;
                Console.Write($"+{newFindings.Count} new");
                Console.ForegroundColor = orig;
            }
            if (delta.HasNew && delta.HasResolved) Console.Write(", ");
            if (delta.HasResolved)
            {
                Console.ForegroundColor = ConsoleColor.Green;
                Console.Write($"-{resolvedFindings.Count} resolved");
                Console.ForegroundColor = orig;
            }
        }

        Console.WriteLine();

        // Detail new/resolved findings
        foreach (var f in newFindings)
        {
            Console.ForegroundColor = ConsoleColor.Red;
            Console.WriteLine($"           ⚠  NEW: {f}");
            Console.ForegroundColor = orig;
        }
        foreach (var f in resolvedFindings)
        {
            Console.ForegroundColor = ConsoleColor.Green;
            Console.WriteLine($"           ✓  RESOLVED: {f}");
            Console.ForegroundColor = orig;
        }

        // Beep on new critical/warning findings
        if (options.WatchBeep && delta.HasNew)
        {
            Console.Beep();
        }

        // Save to history
        using (var historyService = new AuditHistoryService())
        {
            historyService.SaveAuditResult(report);
        }

        previousReport = report;

        // Check max runs
        if (options.WatchMaxRuns > 0 && runCount >= options.WatchMaxRuns)
        {
            Console.WriteLine();
            Console.ForegroundColor = ConsoleColor.Cyan;
            Console.WriteLine($"  Watch complete — {runCount} runs finished.");
            Console.ForegroundColor = orig;
            break;
        }

        // Wait for next interval
        try
        {
            await Task.Delay(options.WatchIntervalSeconds * 1000, cts.Token).ConfigureAwait(false);
        }
        catch (TaskCanceledException)
        {
            break;
        }
    }

    Console.WriteLine();
    Console.ForegroundColor = ConsoleColor.DarkGray;
    Console.WriteLine($"  Watch stopped after {runCount} run(s).");
    Console.ForegroundColor = orig;
    Console.WriteLine();

    return 0;
}

// ── Attack Surface Analyzer ──────────────────────────────────────────

static async Task<int> HandleAttackSurface(CliOptions options)
{
    var (report, engine, elapsed) = await RunAuditAsync(options, suppressOutput: options.Quiet,
        bannerMessage: "Running audit for attack surface analysis...");

    var analyzer = new AttackSurfaceAnalyzer();
    var surfaceReport = analyzer.Analyze(report);

    if (options.Json)
    {
        var jsonOptions = new JsonSerializerOptions
        {
            WriteIndented = true,
            Converters = { new JsonStringEnumConverter() },
            DefaultIgnoreCondition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull
        };
        var json = JsonSerializer.Serialize(surfaceReport, jsonOptions);

        if (!string.IsNullOrWhiteSpace(options.OutputFile))
        {
            await File.WriteAllTextAsync(options.OutputFile, json);
            if (!options.Quiet)
                Console.WriteLine($"  Attack surface report saved to {options.OutputFile}");
        }
        else
        {
            Console.WriteLine(json);
        }

        return 0;
    }

    ConsoleFormatter.PrintAttackSurface(surfaceReport, options.AttackSurfaceTop);

    return 0;
}

// ── Incident Response Playbook ───────────────────────────────────────

static async Task<int> HandlePlaybook(CliOptions options)
{
    var playbook = new IncidentResponsePlaybook();

    // --playbook-list: show all built-in playbooks without running an audit
    if (options.PlaybookListAll)
    {
        if (options.Json)
        {
            var data = playbook.AllPlaybooks.Select(p => new
            {
                p.Id,
                p.Name,
                p.Description,
                DefaultPriority = p.DefaultPriority.ToString(),
                TriggerCategories = p.TriggerCategories,
                StepCount = p.Steps.Count
            });
            Console.WriteLine(JsonSerializer.Serialize(data,
                new JsonSerializerOptions { WriteIndented = true, Converters = { new JsonStringEnumConverter() } }));
            return 0;
        }

        ConsoleFormatter.PrintPlaybookList(playbook.AllPlaybooks, options.PlaybookVerbose);
        return 0;
    }

    // --playbook-id: show a specific playbook's details without audit
    if (options.PlaybookId is not null && options.PlaybookFormat == "text")
    {
        var pb = playbook.GetPlaybook(options.PlaybookId);
        if (pb is null)
        {
            Console.Error.WriteLine($"Unknown playbook ID: {options.PlaybookId}");
            Console.Error.WriteLine($"Use --playbook-list to see available playbooks.");
            return 1;
        }

        ConsoleFormatter.PrintPlaybookDetail(pb);
        return 0;
    }

    // Run audit and generate incident response plan
    var (report, _, _) = await RunAuditAsync(options, suppressOutput: options.Quiet,
        bannerMessage: "Running audit to generate incident response plan...");

    var plan = playbook.GeneratePlan(report);

    if (options.Json)
    {
        var jsonOpts = new JsonSerializerOptions
        {
            WriteIndented = true,
            Converters = { new JsonStringEnumConverter() }
        };
        var json = JsonSerializer.Serialize(plan, jsonOpts);

        if (!string.IsNullOrWhiteSpace(options.OutputFile))
        {
            await File.WriteAllTextAsync(options.OutputFile, json);
            if (!options.Quiet)
                Console.WriteLine($"  Incident response plan saved to {options.OutputFile}");
        }
        else
        {
            Console.WriteLine(json);
        }

        return 0;
    }

    ConsoleFormatter.PrintPlaybookPlan(plan, options.PlaybookVerbose);
    return 0;
}

// ── Security Habit Tracker ───────────────────────────────────────────

static int HandleHabits(CliOptions options)
{
    var tracker = new SecurityHabitTracker();

    try
    {
        switch (options.HabitAction)
        {
            case HabitAction.Add:
                if (string.IsNullOrWhiteSpace(options.HabitName))
                {
                    ConsoleFormatter.PrintError("--habit-name is required. Example: --habits add --habit-name \"Check Windows Update\"");
                    return 1;
                }
                tracker.AddHabit(options.HabitName, options.HabitCategory, options.HabitFrequency);
                if (!options.Quiet)
                    Console.WriteLine($"\n  Added habit: {options.HabitName}\n");
                return 0;

            case HabitAction.Remove:
                if (string.IsNullOrWhiteSpace(options.HabitName))
                {
                    ConsoleFormatter.PrintError("--habit-name is required.");
                    return 1;
                }
                tracker.RemoveHabit(options.HabitName);
                if (!options.Quiet)
                    Console.WriteLine($"\n  Removed habit: {options.HabitName}\n");
                return 0;

            case HabitAction.Complete:
                if (string.IsNullOrWhiteSpace(options.HabitName))
                {
                    ConsoleFormatter.PrintError("--habit-name is required.");
                    return 1;
                }
                tracker.Complete(options.HabitName, options.HabitDate);
                if (!options.Quiet)
                {
                    var day = options.HabitDate ?? DateTime.UtcNow.ToString("yyyy-MM-dd");
                    Console.WriteLine($"\n  Completed '{options.HabitName}' for {day}\n");
                }
                return 0;

            case HabitAction.List:
                var data = tracker.Load();
                if (options.Json)
                {
                    var jsonOpts = new JsonSerializerOptions { WriteIndented = true };
                    WriteOutput(JsonSerializer.Serialize(data.Habits, jsonOpts), options.OutputFile);
                }
                else
                {
                    ConsoleFormatter.PrintHabitList(data.Habits);
                }
                return 0;

            case HabitAction.Report:
            default:
                var report = tracker.GetReport(options.HabitDays);
                if (options.Json)
                {
                    var jsonOpts = new JsonSerializerOptions { WriteIndented = true };
                    WriteOutput(JsonSerializer.Serialize(report, jsonOpts), options.OutputFile);
                }
                else
                {
                    ConsoleFormatter.PrintHabits(report);
                }
                return 0;
        }
    }
    catch (InvalidOperationException ex)
    {
        ConsoleFormatter.PrintError(ex.Message);
        return 1;
    }
}

// ── Grep (Finding Search) ───────────────────────────────────────────

static async Task<int> HandleGrep(CliOptions options)
{
    if (string.IsNullOrWhiteSpace(options.GrepPattern))
    {
        ConsoleFormatter.PrintError("Missing search pattern. Usage: winsentinel grep <pattern>");
        return 1;
    }

    System.Text.RegularExpressions.Regex regex;
    try
    {
        var regexOptions = options.GrepCaseSensitive
            ? System.Text.RegularExpressions.RegexOptions.None
            : System.Text.RegularExpressions.RegexOptions.IgnoreCase;
        regex = new System.Text.RegularExpressions.Regex(options.GrepPattern, regexOptions);
    }
    catch (System.Text.RegularExpressions.RegexParseException ex)
    {
        ConsoleFormatter.PrintError($"Invalid regex pattern: {ex.Message}");
        return 1;
    }

    var (report, _, elapsed) = await RunAuditAsync(options, suppressOutput: true,
        bannerMessage: "Scanning for matching findings...");

    var allFindings = report.Results
        .SelectMany(m => m.Findings.Select(f => new { Module = m.ModuleName, Finding = f }))
        .ToList();

    // Apply severity filter
    if (!string.IsNullOrEmpty(options.GrepSeverityFilter))
    {
        if (Enum.TryParse<Severity>(options.GrepSeverityFilter, true, out var sevFilter))
        {
            allFindings = allFindings.Where(f => f.Finding.Severity == sevFilter).ToList();
        }
    }

    // Apply module filter
    if (!string.IsNullOrEmpty(options.GrepModuleFilter))
    {
        allFindings = allFindings
            .Where(f => f.Module.Contains(options.GrepModuleFilter, StringComparison.OrdinalIgnoreCase))
            .ToList();
    }

    // Search across title, description, and remediation
    var matches = allFindings
        .Where(f =>
            regex.IsMatch(f.Finding.Title ?? "") ||
            regex.IsMatch(f.Finding.Description ?? "") ||
            regex.IsMatch(f.Finding.Remediation ?? ""))
        .Take(options.GrepMaxResults)
        .ToList();

    if (options.GrepCountOnly)
    {
        if (options.Json)
        {
            WriteOutput($"{{\"pattern\": \"{options.GrepPattern}\", \"matches\": {matches.Count}, \"total\": {allFindings.Count}}}", options.OutputFile);
        }
        else
        {
            Console.WriteLine();
            Console.ForegroundColor = ConsoleColor.Cyan;
            Console.Write($"  {matches.Count}");
            Console.ResetColor();
            Console.WriteLine($" findings match '{options.GrepPattern}' (of {allFindings.Count} total)");
        }
        return 0;
    }

    if (options.Json)
    {
        var jsonOpts = new JsonSerializerOptions
        {
            WriteIndented = true,
            Converters = { new JsonStringEnumConverter() }
        };
        var output = matches.Select(m => new
        {
            module = m.Module,
            title = m.Finding.Title,
            severity = m.Finding.Severity.ToString(),
            description = m.Finding.Description,
            recommendation = m.Finding.Remediation
        });
        WriteOutput(JsonSerializer.Serialize(output, jsonOpts), options.OutputFile);
        return 0;
    }

    ConsoleFormatter.PrintGrepResults(matches.Select(m => (m.Module, m.Finding)).ToList(),
        options.GrepPattern, regex, allFindings.Count, options.GrepShowContext, elapsed);
    return 0;
}

// ── Finding Dependency Graph ────────────────────────────────────────────────

static async Task<int> HandleDepGraph(CliOptions options)
{
    var (report, engine, elapsed) = await RunAuditAsync(options, suppressOutput: options.Quiet,
        bannerMessage: "Running audit for dependency analysis...");

    var analyzer = new FindingDependencyAnalyzer();
    var result = analyzer.Analyze(report.Results, options.DepGraphTop);

    if (options.Json || options.DepGraphFormat == "json")
    {
        var jsonOptions = new JsonSerializerOptions { WriteIndented = true, Converters = { new JsonStringEnumConverter() } };
        WriteOutput(JsonSerializer.Serialize(result, jsonOptions), options.OutputFile);
        return 0;
    }

    if (options.Markdown || options.DepGraphFormat == "markdown")
    {
        var sb = new System.Text.StringBuilder();
        sb.AppendLine("# 🔗 Finding Dependency Graph");
        sb.AppendLine();
        sb.AppendLine($"**Findings Analyzed:** {result.TotalFindings}");
        sb.AppendLine($"**Root Causes:** {result.RootFindings}");
        sb.AppendLine($"**Cascade-Resolvable:** {result.EstimatedAutoResolve}");
        sb.AppendLine();

        if (result.TopCascadeImpacts.Count > 0)
        {
            sb.AppendLine("## Top Cascade Impacts");
            sb.AppendLine();
            sb.AppendLine("| # | Finding | Module | Severity | Cascade | Score Impact | Auto-Fix |");
            sb.AppendLine("|---|---------|--------|----------|---------|-------------|----------|");
            for (int i = 0; i < result.TopCascadeImpacts.Count; i++)
            {
                var impact = result.TopCascadeImpacts[i];
                sb.AppendLine($"| {i + 1} | {impact.Title} | {impact.Module} | {impact.Severity} | {impact.CascadeCount} | +{impact.ScoreImpact:F1} | {(impact.HasAutoFix ? "✅" : "❌")} |");
            }
            sb.AppendLine();
        }

        if (result.Clusters.Count > 0)
        {
            sb.AppendLine("## Dependency Clusters");
            sb.AppendLine();
            foreach (var cluster in result.Clusters.Take(options.DepGraphTop))
            {
                sb.AppendLine($"### Cluster {cluster.ClusterId}: {cluster.RootTitle}");
                sb.AppendLine($"- **Module:** {cluster.RootModule}");
                sb.AppendLine($"- **Severity:** {cluster.RootSeverity}");
                sb.AppendLine($"- **Relationship:** {cluster.RelationshipType}");
                sb.AppendLine($"- **Dependents:** {cluster.CascadeCount}");
                sb.AppendLine();
                foreach (var dep in cluster.Dependents)
                {
                    sb.AppendLine($"  - [{dep.Severity}] {dep.Title} ({dep.Module}) — {dep.Reason}");
                }
                sb.AppendLine();
            }
        }

        WriteOutput(sb.ToString(), options.OutputFile);
        return 0;
    }

    ConsoleFormatter.PrintDepGraph(result, options);
    return 0;
}

// 🎯 Triage (Prioritized Finding Queue) ═══════════════════════════════════════

static async Task<int> HandleTriage(CliOptions options)
{
    var (report, _, elapsed) = await RunAuditAsync(options, suppressOutput: options.Quiet,
        bannerMessage: "Running audit for triage analysis...");

    // Collect all non-pass findings
    var allFindings = report.Results
        .SelectMany(r => r.Findings.Where(f => f.Severity != Severity.Pass)
            .Select(f => (Module: r.ModuleName, Finding: f)))
        .ToList();

    // Apply severity filter
    if (!string.IsNullOrEmpty(options.TriageSeverityFilter))
    {
        if (Enum.TryParse<Severity>(options.TriageSeverityFilter, true, out var sevFilter))
        {
            allFindings = allFindings.Where(f => f.Finding.Severity == sevFilter).ToList();
        }
    }

    // Apply module filter
    if (!string.IsNullOrEmpty(options.TriageModuleFilter))
    {
        allFindings = allFindings
            .Where(f => f.Module.Contains(options.TriageModuleFilter, StringComparison.OrdinalIgnoreCase))
            .ToList();
    }

    // Apply fixable-only filter
    if (options.TriageFixableOnly)
    {
        allFindings = allFindings.Where(f => !string.IsNullOrEmpty(f.Finding.FixCommand)).ToList();
    }

    // Score each finding: Critical=100, Warning=60, Info=20, then boost if fixable
    var scored = allFindings.Select(f =>
    {
        int baseScore = f.Finding.Severity switch
        {
            Severity.Critical => 100,
            Severity.Warning => 60,
            Severity.Info => 20,
            _ => 0
        };
        bool fixable = !string.IsNullOrEmpty(f.Finding.FixCommand);
        // Fixable items get a small boost (easier to act on)
        int priorityScore = fixable ? baseScore + 10 : baseScore;
        string tier = priorityScore >= 90 ? "IMMEDIATE" :
                      priorityScore >= 50 ? "SOON" :
                      priorityScore >= 20 ? "LATER" : "MONITOR";

        return (f.Module, f.Finding, PriorityScore: priorityScore, Fixable: fixable, Tier: tier);
    })
    .OrderByDescending(f => f.PriorityScore)
    .ThenBy(f => f.Module)
    .Take(options.TriageTop)
    .ToList();

    if (options.Json)
    {
        var jsonOptions = new JsonSerializerOptions { WriteIndented = true, Converters = { new JsonStringEnumConverter() } };
        var output = new
        {
            generatedAt = DateTimeOffset.UtcNow,
            elapsed = elapsed.TotalSeconds,
            totalFindings = allFindings.Count,
            triaged = scored.Count,
            items = scored.Select(s => new
            {
                tier = s.Tier,
                priorityScore = s.PriorityScore,
                module = s.Module,
                severity = s.Finding.Severity.ToString(),
                title = s.Finding.Title,
                description = s.Finding.Description,
                remediation = s.Finding.Remediation,
                fixable = s.Fixable,
                fixCommand = s.Finding.FixCommand
            })
        };
        WriteOutput(JsonSerializer.Serialize(output, jsonOptions), options.OutputFile);
        return 0;
    }

    ConsoleFormatter.PrintTriage(scored.Select(s =>
        (s.Module, s.Finding, s.PriorityScore, s.Fixable, s.Tier)).ToList(),
        allFindings.Count, elapsed);
    return 0;
}

// 📖 Remediation Cookbook ─────────────────────────────────────────────────

static async Task<int> HandleCookbook(CliOptions options)
{
    var (report, _, elapsed) = await RunAuditAsync(options, suppressOutput: options.Quiet,
        bannerMessage: "Running audit to generate remediation cookbook...");

    // Collect all non-pass findings
    var allFindings = report.Results
        .SelectMany(r => r.Findings.Where(f => f.Severity != Severity.Pass)
            .Select(f => (Module: r.ModuleName, Finding: f)))
        .ToList();

    // Apply severity filter
    if (!string.IsNullOrEmpty(options.CookbookSeverityFilter))
    {
        if (Enum.TryParse<Severity>(options.CookbookSeverityFilter, true, out var sevFilter))
        {
            allFindings = allFindings.Where(f => f.Finding.Severity == sevFilter).ToList();
        }
    }

    // Apply module filter
    if (!string.IsNullOrEmpty(options.CookbookModuleFilter))
    {
        allFindings = allFindings
            .Where(f => f.Module.Contains(options.CookbookModuleFilter, StringComparison.OrdinalIgnoreCase))
            .ToList();
    }

    // Apply category filter
    if (!string.IsNullOrEmpty(options.CookbookCategoryFilter))
    {
        allFindings = allFindings
            .Where(f => f.Finding.Category.Contains(options.CookbookCategoryFilter, StringComparison.OrdinalIgnoreCase))
            .ToList();
    }

    // Apply fixable-only filter
    if (options.CookbookFixableOnly)
    {
        allFindings = allFindings.Where(f => !string.IsNullOrEmpty(f.Finding.FixCommand)).ToList();
    }

    // Group by category, then sort groups by highest severity in each
    var grouped = allFindings
        .GroupBy(f => string.IsNullOrEmpty(f.Finding.Category) ? "Uncategorized" : f.Finding.Category)
        .Select(g => new CookbookRecipeGroup
        {
            Category = g.Key,
            Recipes = g.Select(f => new CookbookRecipe
            {
                Module = f.Module,
                Title = f.Finding.Title,
                Description = f.Finding.Description,
                Severity = f.Finding.Severity,
                Remediation = f.Finding.Remediation,
                FixCommand = f.Finding.FixCommand,
                Effort = EstimateEffort(f.Finding)
            })
            .OrderByDescending(r => r.Severity)
            .ThenBy(r => r.Effort)
            .ToList(),
            HighestSeverity = g.Max(f => f.Finding.Severity)
        })
        .OrderByDescending(g => g.HighestSeverity)
        .ThenBy(g => g.Category)
        .ToList();

    if (options.Json)
    {
        var jsonOptions = new JsonSerializerOptions { WriteIndented = true, Converters = { new JsonStringEnumConverter() } };
        var output = new
        {
            generatedAt = DateTimeOffset.UtcNow,
            elapsed = elapsed.TotalSeconds,
            totalFindings = allFindings.Count,
            categories = grouped.Count,
            recipes = grouped.Select(g => new
            {
                category = g.Category,
                highestSeverity = g.HighestSeverity.ToString(),
                items = g.Recipes.Select(r => new
                {
                    severity = r.Severity.ToString(),
                    title = r.Title,
                    module = r.Module,
                    description = r.Description,
                    effort = r.Effort,
                    remediation = r.Remediation,
                    fixCommand = r.FixCommand,
                    hasAutoFix = !string.IsNullOrEmpty(r.FixCommand)
                })
            })
        };
        WriteOutput(JsonSerializer.Serialize(output, jsonOptions), options.OutputFile);
        return 0;
    }

    ConsoleFormatter.PrintCookbook(grouped, allFindings.Count, elapsed);
    return 0;
}

static string EstimateEffort(Finding finding)
{
    if (!string.IsNullOrEmpty(finding.FixCommand))
        return "⚡ Auto-fix (~1 min)";

    if (finding.Severity == Severity.Info)
        return "🟢 Low (~5 min)";

    if (!string.IsNullOrEmpty(finding.Remediation))
    {
        var steps = finding.Remediation.Split('\n', StringSplitOptions.RemoveEmptyEntries).Length;
        if (steps <= 2)
            return "🟡 Medium (~10 min)";
        return "🟠 High (~30 min)";
    }

    return finding.Severity == Severity.Critical ? "🔴 Investigation needed" : "🟡 Medium (~15 min)";
}

// ── Finding Cluster ──────────────────────────────────────────────────

static async Task<int> HandleCluster(CliOptions options)
{
    var (report, engine, elapsed) = await RunAuditAsync(options, suppressOutput: options.Quiet,
        bannerMessage: "Running audit to cluster findings...");

    var allFindings = report.Results
        .SelectMany(r => r.Findings.Select(f => (Module: r.ModuleName, Finding: f)))
        .ToList();

    // Apply severity filter
    if (!string.IsNullOrEmpty(options.ClusterSeverityFilter))
    {
        if (Enum.TryParse<Severity>(options.ClusterSeverityFilter, true, out var sevFilter))
            allFindings = allFindings.Where(f => f.Finding.Severity == sevFilter).ToList();
    }

    // Apply module filter
    if (!string.IsNullOrEmpty(options.ClusterModuleFilter))
    {
        var modFilter = options.ClusterModuleFilter.ToLowerInvariant();
        allFindings = allFindings.Where(f => f.Module.ToLowerInvariant().Contains(modFilter)).ToList();
    }

    if (allFindings.Count == 0)
    {
        if (options.Json)
        {
            WriteOutput("{\"clusters\": [], \"totalFindings\": 0}", options.OutputFile);
        }
        else if (!options.Quiet)
        {
            Console.WriteLine();
            ConsoleFormatter.PrintError("No findings to cluster.");
        }
        return 0;
    }

    // Cluster findings by title similarity using normalized Levenshtein distance
    var clusters = ClusterFindings(allFindings, options.ClusterThreshold, options.ClusterTop);

    if (options.Json)
    {
        var jsonOptions = new JsonSerializerOptions { WriteIndented = true, Converters = { new JsonStringEnumConverter() } };
        var output = new
        {
            totalFindings = allFindings.Count,
            clusterCount = clusters.Count,
            threshold = options.ClusterThreshold,
            clusters = clusters.Select((c, i) => new
            {
                id = i + 1,
                label = c.Label,
                size = c.Items.Count,
                highestSeverity = c.HighestSeverity.ToString(),
                modules = c.Modules.Distinct().ToList(),
                hasAutoFix = c.Items.Any(it => !string.IsNullOrEmpty(it.Finding.FixCommand)),
                items = c.Items.Select(it => new
                {
                    title = it.Finding.Title,
                    module = it.Module,
                    severity = it.Finding.Severity.ToString()
                })
            })
        };
        WriteOutput(JsonSerializer.Serialize(output, jsonOptions), options.OutputFile);
        return 0;
    }

    if (options.Markdown)
    {
        var sb = new System.Text.StringBuilder();
        sb.AppendLine("# 🔗 Finding Clusters Report");
        sb.AppendLine();
        sb.AppendLine($"**Total Findings:** {allFindings.Count} | **Clusters:** {clusters.Count} | **Threshold:** {options.ClusterThreshold:F1}");
        sb.AppendLine();
        for (int i = 0; i < clusters.Count; i++)
        {
            var c = clusters[i];
            sb.AppendLine($"## Cluster {i + 1}: {c.Label} ({c.Items.Count} findings)");
            sb.AppendLine();
            sb.AppendLine($"Highest severity: **{c.HighestSeverity}** | Modules: {string.Join(", ", c.Modules.Distinct())}");
            sb.AppendLine();
            sb.AppendLine("| Finding | Module | Severity |");
            sb.AppendLine("|---------|--------|----------|");
            foreach (var item in c.Items)
                sb.AppendLine($"| {item.Finding.Title} | {item.Module} | {item.Finding.Severity} |");
            sb.AppendLine();
        }
        WriteOutput(sb.ToString(), options.OutputFile);
        return 0;
    }

    ConsoleFormatter.PrintCluster(clusters, allFindings.Count, options.ClusterThreshold, elapsed);
    return 0;
}

static List<FindingCluster> ClusterFindings(
    List<(string Module, Finding Finding)> findings,
    double threshold,
    int maxClusters)
{
    var clusters = new List<FindingCluster>();
    var assigned = new bool[findings.Count];

    for (int i = 0; i < findings.Count; i++)
    {
        if (assigned[i]) continue;

        var cluster = new FindingCluster
        {
            Label = findings[i].Finding.Title,
            Items = [(findings[i].Module, findings[i].Finding)],
            Modules = [findings[i].Module],
            HighestSeverity = findings[i].Finding.Severity
        };
        assigned[i] = true;

        for (int j = i + 1; j < findings.Count; j++)
        {
            if (assigned[j]) continue;

            var similarity = ComputeSimilarity(
                findings[i].Finding.Title.ToLowerInvariant(),
                findings[j].Finding.Title.ToLowerInvariant());

            if (similarity >= threshold)
            {
                cluster.Items.Add((findings[j].Module, findings[j].Finding));
                cluster.Modules.Add(findings[j].Module);
                if (findings[j].Finding.Severity > cluster.HighestSeverity)
                    cluster.HighestSeverity = findings[j].Finding.Severity;
                assigned[j] = true;
            }
        }

        clusters.Add(cluster);
    }

    // Return top N clusters sorted by size descending, then by severity
    return clusters
        .Where(c => c.Items.Count > 1)
        .OrderByDescending(c => c.Items.Count)
        .ThenByDescending(c => c.HighestSeverity)
        .Take(maxClusters)
        .ToList();
}

static double ComputeSimilarity(string a, string b)
{
    if (a == b) return 1.0;
    if (a.Length == 0 || b.Length == 0) return 0.0;

    // Also check word-level overlap (Jaccard)
    var wordsA = a.Split(' ', StringSplitOptions.RemoveEmptyEntries).ToHashSet();
    var wordsB = b.Split(' ', StringSplitOptions.RemoveEmptyEntries).ToHashSet();
    var intersection = wordsA.Intersect(wordsB).Count();
    var union = wordsA.Union(wordsB).Count();
    var jaccard = union > 0 ? (double)intersection / union : 0.0;

    // Levenshtein-based similarity
    var maxLen = Math.Max(a.Length, b.Length);
    var dist = LevenshteinDistance(a, b);
    var levenSim = 1.0 - (double)dist / maxLen;

    // Return the higher of the two (either structural or word overlap can indicate similarity)
    return Math.Max(jaccard, levenSim);
}

static int LevenshteinDistance(string a, string b)
{
    var n = a.Length;
    var m = b.Length;
    var dp = new int[n + 1, m + 1];

    for (int i = 0; i <= n; i++) dp[i, 0] = i;
    for (int j = 0; j <= m; j++) dp[0, j] = j;

    for (int i = 1; i <= n; i++)
    {
        for (int j = 1; j <= m; j++)
        {
            var cost = a[i - 1] == b[j - 1] ? 0 : 1;
            dp[i, j] = Math.Min(
                Math.Min(dp[i - 1, j] + 1, dp[i, j - 1] + 1),
                dp[i - 1, j - 1] + cost);
        }
    }

    return dp[n, m];
}

// ── Security Forecast ────────────────────────────────────────────────

static int HandleForecast(CliOptions options)
{
    using var history = new AuditHistoryService();
    history.EnsureDatabase();

    var runs = history.GetHistory(options.ForecastHistoryDays);

    if (runs.Count < 2)
    {
        ConsoleFormatter.PrintWarning("Need at least 2 audit runs for forecasting. Run --score or --audit first.");
        return 1;
    }

    // Build data points: (dayOffset, score, findings)
    var earliest = runs.Min(r => r.Timestamp);
    var dataPoints = runs
        .OrderBy(r => r.Timestamp)
        .Select(r => new
        {
            DayOffset = (r.Timestamp - earliest).TotalDays,
            Score = (double)r.OverallScore,
            Findings = (double)r.TotalFindings,
            Critical = (double)r.CriticalCount,
            Warnings = (double)r.WarningCount
        })
        .ToList();

    // Linear regression helper
    static (double slope, double intercept, double r2) LinearRegression(double[] x, double[] y)
    {
        int n = x.Length;
        double sumX = x.Sum(), sumY = y.Sum();
        double sumXY = x.Zip(y, (a, b) => a * b).Sum();
        double sumX2 = x.Sum(a => a * a);
        double sumY2 = y.Sum(b => b * b);

        double denom = n * sumX2 - sumX * sumX;
        if (Math.Abs(denom) < 1e-10)
            return (0, sumY / n, 0);

        double slope = (n * sumXY - sumX * sumY) / denom;
        double intercept = (sumY - slope * sumX) / n;

        // R² calculation
        double ssRes = x.Zip(y, (xi, yi) => Math.Pow(yi - (slope * xi + intercept), 2)).Sum();
        double meanY = sumY / n;
        double ssTot = y.Sum(yi => Math.Pow(yi - meanY, 2));
        double r2 = ssTot > 0 ? 1 - ssRes / ssTot : 0;

        return (slope, intercept, r2);
    }

    var xDays = dataPoints.Select(p => p.DayOffset).ToArray();
    var scoreReg = LinearRegression(xDays, dataPoints.Select(p => p.Score).ToArray());
    var findingsReg = LinearRegression(xDays, dataPoints.Select(p => p.Findings).ToArray());
    var criticalReg = LinearRegression(xDays, dataPoints.Select(p => p.Critical).ToArray());

    var lastDay = dataPoints.Last().DayOffset;
    var forecastDays = options.ForecastDays;
    var interval = options.ForecastWeekly ? 7 : 1;

    // Generate forecast points
    var forecasts = new List<(int day, double score, double findings, double critical)>();
    for (int d = interval; d <= forecastDays; d += interval)
    {
        var futureX = lastDay + d;
        var predScore = Math.Clamp(scoreReg.slope * futureX + scoreReg.intercept, 0, 100);
        var predFindings = Math.Max(0, findingsReg.slope * futureX + findingsReg.intercept);
        var predCritical = Math.Max(0, criticalReg.slope * futureX + criticalReg.intercept);
        forecasts.Add((d, predScore, predFindings, predCritical));
    }

    // Determine trend direction
    string ScoreTrend()
    {
        if (scoreReg.slope > 0.5) return "improving";
        if (scoreReg.slope < -0.5) return "declining";
        return "stable";
    }

    var currentScore = dataPoints.Last().Score;
    var projectedScore = Math.Clamp(scoreReg.slope * (lastDay + forecastDays) + scoreReg.intercept, 0, 100);

    if (options.Json)
    {
        var result = new
        {
            historyDays = options.ForecastHistoryDays,
            forecastDays,
            dataPoints = runs.Count,
            currentScore,
            projectedScore = Math.Round(projectedScore, 1),
            trend = ScoreTrend(),
            confidence = new
            {
                scoreR2 = Math.Round(scoreReg.r2, 3),
                findingsR2 = Math.Round(findingsReg.r2, 3),
            },
            regressionCoefficients = new
            {
                scoreSlopePerDay = Math.Round(scoreReg.slope, 4),
                findingsSlopePerDay = Math.Round(findingsReg.slope, 4),
                criticalSlopePerDay = Math.Round(criticalReg.slope, 4),
            },
            projections = forecasts.Select(f => new
            {
                daysFromNow = f.day,
                date = DateTimeOffset.UtcNow.AddDays(f.day).ToString("yyyy-MM-dd"),
                predictedScore = Math.Round(f.score, 1),
                predictedFindings = (int)Math.Round(f.findings),
                predictedCritical = (int)Math.Round(f.critical),
            }).ToArray()
        };
        var jsonOptions = new JsonSerializerOptions { WriteIndented = true };
        var json = JsonSerializer.Serialize(result, jsonOptions);
        WriteOutput(json, options.OutputFile);
        return 0;
    }

    ConsoleFormatter.PrintForecast(
        runs.Count,
        options.ForecastHistoryDays,
        forecastDays,
        currentScore,
        projectedScore,
        ScoreTrend(),
        scoreReg.r2,
        scoreReg.slope,
        findingsReg.slope,
        criticalReg.slope,
        forecasts);

    return 0;
}

// ── Report Card ──────────────────────────────────────────────────────

static async Task<int> HandleReportCard(CliOptions options)
{
    var engine = BuildEngine(options.ModulesFilter);
    var sw = Stopwatch.StartNew();

    if (!options.Quiet)
    {
        ConsoleFormatter.PrintBanner();
        Console.WriteLine("  Generating security report card...");
        Console.WriteLine();
    }

    var progress = options.Quiet
        ? null
        : new Progress<(string module, int current, int total)>(p =>
            ConsoleFormatter.PrintProgress(p.module, p.current, p.total));

    var report = await engine.RunFullAuditAsync(progress);
    sw.Stop();

    if (!options.Quiet)
    {
        ConsoleFormatter.PrintProgressDone(engine.Modules.Count, sw.Elapsed);
    }

    // Build per-module grades
    var moduleGrades = report.Results
        .OrderBy(r => r.Score)
        .Select(r => new ConsoleFormatter.ModuleGrade
        {
            ModuleName = r.ModuleName,
            Category = r.Category,
            Score = r.Score,
            Grade = SecurityScorer.GetGrade(r.Score),
            CriticalCount = r.CriticalCount,
            WarningCount = r.WarningCount,
            InfoCount = r.InfoCount,
            PassCount = r.PassCount,
            TopIssue = r.Findings
                .Where(f => f.Severity is Severity.Critical or Severity.Warning)
                .OrderByDescending(f => f.Severity)
                .Select(f => f.Title)
                .FirstOrDefault()
        })
        .ToList();

    // Load history for trend comparison
    using var historyService = new AuditHistoryService();
    var history = historyService.GetHistory(options.ReportCardDays);
    int? previousScore = history.Count > 1 ? history[1].OverallScore : null;
    var previousModuleScores = new Dictionary<string, int>();
    if (history.Count > 1)
    {
        foreach (var finding in history[1].Findings)
        {
            // Approximate previous module scores from finding data
            // We'll just track the overall previous score
        }
    }

    var card = new ConsoleFormatter.ReportCardData
    {
        MachineName = Environment.MachineName,
        GeneratedAt = DateTimeOffset.Now,
        OverallScore = report.SecurityScore,
        OverallGrade = SecurityScorer.GetGrade(report.SecurityScore),
        PreviousScore = previousScore,
        TotalModules = report.Results.Count,
        TotalFindings = report.TotalFindings,
        TotalCritical = report.TotalCritical,
        TotalWarnings = report.TotalWarnings,
        ModuleGrades = moduleGrades,
        TopActions = report.Results
            .SelectMany(r => r.Findings)
            .Where(f => f.Severity is Severity.Critical or Severity.Warning)
            .OrderByDescending(f => f.Severity)
            .ThenBy(f => f.Title)
            .Take(5)
            .Select(f => $"[{f.Severity}] {f.Title}")
            .ToList(),
        ScanDuration = sw.Elapsed,
        HistoryDays = options.ReportCardDays,
        RunsInPeriod = history.Count
    };

    if (options.ReportCardFormat == "json")
    {
        var jsonOptions = new JsonSerializerOptions
        {
            WriteIndented = true,
            Converters = { new JsonStringEnumConverter() }
        };
        var json = JsonSerializer.Serialize(card, jsonOptions);
        WriteOutput(json, options.OutputFile);
    }
    else if (options.ReportCardFormat is "md" or "markdown")
    {
        var md = ConsoleFormatter.RenderReportCardMarkdown(card);
        WriteOutput(md, options.OutputFile);
    }
    else
    {
        ConsoleFormatter.PrintReportCard(card);
    }

    // Save this run to history
    historyService.SaveAuditResult(report);

    return 0;
}
// 📉 Burndown ──────────────────────────────────────────────────────

static int HandleBurndown(CliOptions options)
{
    using var history = new AuditHistoryService();
    history.EnsureDatabase();

    var runs = history.GetHistory(options.BurndownDays);

    if (runs.Count < 2)
    {
        ConsoleFormatter.PrintWarning("Need at least 2 audit runs for burndown. Run --score or --audit first.");
        return 1;
    }

    var dataPoints = runs
        .OrderBy(r => r.Timestamp)
        .Select(r =>
        {
            var findings = r.Findings ?? [];
            var total = findings.Count;
            var critical = findings.Count(f => string.Equals(f.Severity, "Critical", StringComparison.OrdinalIgnoreCase));
            var high = findings.Count(f => string.Equals(f.Severity, "High", StringComparison.OrdinalIgnoreCase));
            var medium = findings.Count(f => string.Equals(f.Severity, "Medium", StringComparison.OrdinalIgnoreCase));
            var low = findings.Count(f => string.Equals(f.Severity, "Low", StringComparison.OrdinalIgnoreCase));
            return (date: r.Timestamp, total, critical, high, medium, low);
        })
        .ToList();

    var filteredCounts = dataPoints
        .Select(p => GetBurndownFilteredCount(p, options.BurndownSeverityFilter))
        .ToList();

    var earliest = dataPoints[0].date;
    var xs = dataPoints.Select(p => (p.date - earliest).TotalDays).ToArray();
    var ys = filteredCounts.Select(c => (double)c).ToArray();

    // Linear regression
    static (double slope, double intercept, double r2) LinReg(double[] x, double[] y)
    {
        int n = x.Length;
        double sumX = x.Sum(), sumY = y.Sum();
        double sumXY = x.Zip(y, (a, b) => a * b).Sum();
        double sumX2 = x.Sum(a => a * a);
        double denom = n * sumX2 - sumX * sumX;
        if (Math.Abs(denom) < 1e-10)
            return (0, sumY / n, 0);
        double slope = (n * sumXY - sumX * sumY) / denom;
        double intercept = (sumY - slope * sumX) / n;
        double ssRes = x.Zip(y, (xi, yi) => Math.Pow(yi - (slope * xi + intercept), 2)).Sum();
        double meanY = sumY / n;
        double ssTot = y.Sum(yi => Math.Pow(yi - meanY, 2));
        double r2 = ssTot > 0 ? 1 - ssRes / ssTot : 0;
        return (slope, intercept, r2);
    }

    var (slope, intercept, _) = LinReg(xs, ys);

    DateTimeOffset? projectedZero = null;
    if (slope < 0 && intercept > 0)
    {
        var daysToZero = -intercept / slope;
        projectedZero = earliest.AddDays(daysToZero);
        if (projectedZero < DateTimeOffset.UtcNow)
            projectedZero = null;
    }

    if (options.Json)
    {
        var result = new
        {
            historyDays = options.BurndownDays,
            dataPoints = dataPoints.Select(p => new
            {
                date = p.date.ToString("yyyy-MM-dd"),
                total = p.total,
                critical = p.critical,
                high = p.high,
                medium = p.medium,
                low = p.low
            }),
            burnRate = Math.Round(slope, 4),
            projectedZeroDate = projectedZero?.ToString("yyyy-MM-dd"),
            severityFilter = options.BurndownSeverityFilter ?? "all"
        };
        var jsonOptions = new JsonSerializerOptions
        {
            WriteIndented = true,
            Converters = { new JsonStringEnumConverter() }
        };
        var json = JsonSerializer.Serialize(result, jsonOptions);
        WriteOutput(json, options.OutputFile);
    }
    else
    {
        ConsoleFormatter.PrintBurndown(
            options.BurndownDays,
            dataPoints,
            options.BurndownWidth,
            options.BurndownSeverityFilter,
            projectedZero,
            slope);
    }

    return 0;
}

static int GetBurndownFilteredCount(
    (DateTimeOffset date, int total, int critical, int high, int medium, int low) point,
    string? severityFilter)
{
    return severityFilter switch
    {
        "critical" => point.critical,
        "high" => point.high,
        "medium" => point.medium,
        "low" => point.low,
        _ => point.total
    };
}

// ── Security Changelog ───────────────────────────────────────────

static int HandleChangelog(CliOptions options)
{
    using var history = new AuditHistoryService();
    history.EnsureDatabase();

    var runs = history.GetHistory(options.ChangelogDays);

    if (runs.Count < 2)
    {
        ConsoleFormatter.PrintWarning("Need at least 2 audit runs for changelog. Run --score or --audit first.");
        return 1;
    }

    var ordered = runs.OrderBy(r => r.Timestamp).ToList();

    // Group runs into periods (week or month)
    var periods = new List<ChangelogPeriod>();
    var groupedRuns = options.ChangelogGroupBy switch
    {
        "month" => ordered.GroupBy(r => new { r.Timestamp.Year, r.Timestamp.Month })
            .Select(g => (
                label: $"{g.First().Timestamp:yyyy-MM}",
                runs: g.ToList()
            )),
        "day" => ordered.GroupBy(r => r.Timestamp.Date)
            .Select(g => (
                label: $"{g.First().Timestamp:yyyy-MM-dd}",
                runs: g.ToList()
            )),
        _ => ordered.GroupBy(r =>
            {
                var cal = System.Globalization.CultureInfo.InvariantCulture.Calendar;
                var week = cal.GetWeekOfYear(r.Timestamp.DateTime, System.Globalization.CalendarWeekRule.FirstDay, DayOfWeek.Monday);
                return new { r.Timestamp.Year, Week = week };
            })
            .Select(g => (
                label: $"Week of {g.First().Timestamp:yyyy-MM-dd}",
                runs: g.ToList()
            ))
    };

    var totalNew = 0;
    var totalResolved = 0;
    var moduleNewCounts = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
    var moduleResolvedCounts = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);

    // For each period, compare first vs last run to find new/resolved findings
    AuditRunRecord? previousPeriodLast = null;

    foreach (var (label, periodRuns) in groupedRuns)
    {
        var first = periodRuns.First();
        var last = periodRuns.Last();

        // Compare against end of previous period (or first run of this period)
        var baseline = previousPeriodLast ?? first;
        var current = last;

        var baselineFindings = new HashSet<string>(
            (baseline.Findings ?? []).Select(f => $"{f.ModuleName}::{f.Title}"),
            StringComparer.OrdinalIgnoreCase);

        var currentFindings = new HashSet<string>(
            (current.Findings ?? []).Select(f => $"{f.ModuleName}::{f.Title}"),
            StringComparer.OrdinalIgnoreCase);

        var newKeys = currentFindings.Except(baselineFindings).ToList();
        var resolvedKeys = baselineFindings.Except(currentFindings).ToList();

        var currentFindingsLookup = (current.Findings ?? [])
            .GroupBy(f => $"{f.ModuleName}::{f.Title}", StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);

        var baselineFindingsLookup = (baseline.Findings ?? [])
            .GroupBy(f => $"{f.ModuleName}::{f.Title}", StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);

        var period = new ChangelogPeriod
        {
            Label = label,
            AuditCount = periodRuns.Count,
            StartScore = baseline.OverallScore,
            EndScore = current.OverallScore,
            NewFindings = newKeys
                .Where(k => currentFindingsLookup.ContainsKey(k))
                .Select(k =>
                {
                    var f = currentFindingsLookup[k];
                    return new ChangelogFinding { Title = f.Title, Severity = f.Severity, Module = f.ModuleName };
                })
                .OrderByDescending(f => SeverityRank(f.Severity))
                .ToList(),
            ResolvedFindings = resolvedKeys
                .Where(k => baselineFindingsLookup.ContainsKey(k))
                .Select(k =>
                {
                    var f = baselineFindingsLookup[k];
                    return new ChangelogFinding { Title = f.Title, Severity = f.Severity, Module = f.ModuleName };
                })
                .OrderByDescending(f => SeverityRank(f.Severity))
                .ToList()
        };

        // Track module impact
        foreach (var f in period.NewFindings)
        {
            moduleNewCounts.TryGetValue(f.Module, out var c);
            moduleNewCounts[f.Module] = c + 1;
        }
        foreach (var f in period.ResolvedFindings)
        {
            moduleResolvedCounts.TryGetValue(f.Module, out var c);
            moduleResolvedCounts[f.Module] = c + 1;
        }

        totalNew += period.NewFindings.Count;
        totalResolved += period.ResolvedFindings.Count;

        // Only add periods with changes (or if it's the only period)
        if (period.NewFindings.Count > 0 || period.ResolvedFindings.Count > 0)
            periods.Add(period);

        previousPeriodLast = last;
    }

    // Build module impact
    var allModules = moduleNewCounts.Keys.Union(moduleResolvedCounts.Keys, StringComparer.OrdinalIgnoreCase);
    var moduleImpact = allModules.Select(m => new ModuleImpactEntry
    {
        Module = m,
        NewCount = moduleNewCounts.GetValueOrDefault(m),
        ResolvedCount = moduleResolvedCounts.GetValueOrDefault(m)
    }).Where(e => e.NewCount > 0 || e.ResolvedCount > 0).ToList();

    var report = new ChangelogReport
    {
        StartDate = ordered.First().Timestamp,
        EndDate = ordered.Last().Timestamp,
        TotalDays = options.ChangelogDays,
        TotalAudits = ordered.Count,
        StartScore = ordered.First().OverallScore,
        EndScore = ordered.Last().OverallScore,
        TotalNew = totalNew,
        TotalResolved = totalResolved,
        Periods = periods,
        ModuleImpact = moduleImpact
    };

    if (options.Json)
    {
        var jsonOptions = new JsonSerializerOptions
        {
            WriteIndented = true,
            Converters = { new JsonStringEnumConverter() }
        };
        var json = JsonSerializer.Serialize(report, jsonOptions);
        WriteOutput(json, options.OutputFile);
    }
    else
    {
        ConsoleFormatter.PrintChangelog(report);
    }

    return 0;

    static int SeverityRank(string severity) => severity.ToLowerInvariant() switch
    {
        "critical" => 3,
        "warning" => 2,
        "info" => 1,
        _ => 0
    };
}

// ── Security Pulse ──────────────────────────────────────────────────

static int HandlePulse(CliOptions options)
{
    using var history = new AuditHistoryService();
    history.EnsureDatabase();

    var runs = history.GetHistory(options.PulseDays);

    if (runs.Count < 2)
    {
        ConsoleFormatter.PrintWarning("Need at least 2 audit runs for pulse. Run --score or --audit first.");
        return 1;
    }

    var dataPoints = runs
        .OrderBy(r => r.Timestamp)
        .Select(r =>
        {
            var findings = r.Findings ?? [];
            var critical = findings.Count(f => string.Equals(f.Severity, "Critical", StringComparison.OrdinalIgnoreCase));
            var high = findings.Count(f => string.Equals(f.Severity, "High", StringComparison.OrdinalIgnoreCase));
            var medium = findings.Count(f => string.Equals(f.Severity, "Medium", StringComparison.OrdinalIgnoreCase));
            var low = findings.Count(f => string.Equals(f.Severity, "Low", StringComparison.OrdinalIgnoreCase));
            return (date: r.Timestamp, score: r.OverallScore, total: findings.Count, critical, high, medium, low);
        })
        .ToList();

    if (options.Json)
    {
        var report = new
        {
            command = "pulse",
            period = new { days = options.PulseDays, from = dataPoints[0].date, to = dataPoints[^1].date },
            alertThreshold = options.PulseAlertBelow,
            points = dataPoints.Select(p => new
            {
                date = p.date,
                score = p.score,
                findings = p.total,
                critical = p.critical,
                high = p.high,
                medium = p.medium,
                low = p.low
            })
        };
        var jsonOptions = new JsonSerializerOptions
        {
            WriteIndented = true,
            Converters = { new JsonStringEnumConverter() }
        };
        var json = JsonSerializer.Serialize(report, jsonOptions);
        WriteOutput(json, options.OutputFile);
    }
    else
    {
        ConsoleFormatter.PrintPulse(dataPoints, options.PulseWidth, options.PulseAlertBelow, options.PulseShowFindings);
    }

    return 0;
}

// ── Security Calendar ────────────────────────────────────────────────

static int HandleCalendar(CliOptions options)
{
    using var history = new AuditHistoryService();
    history.EnsureDatabase();

    var runs = history.GetHistory(options.CalendarDays);
    var ordered = runs.OrderBy(r => r.Timestamp).ToList();
    var now = DateTimeOffset.Now;
    var forecastEnd = now.AddDays(options.CalendarForecastDays);

    var intervals = new List<double>();
    for (int idx = 1; idx < ordered.Count; idx++)
        intervals.Add((ordered[idx].Timestamp - ordered[idx - 1].Timestamp).TotalDays);
    var avgInterval = intervals.Count > 0 ? intervals.Average() : 7.0;
    var recommendedInterval = Math.Max(1, Math.Round(avgInterval));

    var latestRun = ordered.LastOrDefault();
    var criticalFindings = (latestRun?.Findings ?? [])
        .Where(f => f.Severity is "Critical" or "High")
        .ToList();

    var events = new List<CalendarEvent>();

    if (options.CalendarIncludeAudits)
    {
        var nextAudit = now.AddDays(recommendedInterval);
        var auditNum = 1;
        while (nextAudit <= forecastEnd)
        {
            events.Add(new CalendarEvent
            {
                Title = $"Scheduled Security Audit #{auditNum}",
                Start = nextAudit,
                Duration = TimeSpan.FromMinutes(30),
                Description = $"Regular WinSentinel audit (every {recommendedInterval} days based on history)",
                Category = "Audit",
                Priority = "Normal"
            });
            nextAudit = nextAudit.AddDays(recommendedInterval);
            auditNum++;
        }
    }

    if (options.CalendarIncludeSla && criticalFindings.Count > 0)
    {
        foreach (var finding in criticalFindings)
        {
            var slaDays = finding.Severity == "Critical" ? 3 : 14;
            var deadline = now.AddDays(slaDays);
            if (deadline <= forecastEnd)
            {
                events.Add(new CalendarEvent
                {
                    Title = $"SLA Deadline: {CalTruncate(finding.Title, 50)}",
                    Start = deadline,
                    Duration = TimeSpan.FromMinutes(15),
                    Description = $"[{finding.Severity}] {finding.Title}\nModule: {finding.ModuleName}\n\nRemediation: {finding.Remediation ?? "See audit details"}",
                    Category = "SLA",
                    Priority = finding.Severity == "Critical" ? "High" : "Normal"
                });

                if (slaDays > 1)
                {
                    events.Add(new CalendarEvent
                    {
                        Title = $"SLA Warning: {CalTruncate(finding.Title, 50)} (due tomorrow)",
                        Start = deadline.AddDays(-1),
                        Duration = TimeSpan.FromMinutes(10),
                        Description = $"Reminder: {finding.Severity} finding due tomorrow.\n{finding.Title}",
                        Category = "SLA Reminder",
                        Priority = "High"
                    });
                }
            }
        }
    }

    if (options.CalendarIncludeReviews)
    {
        var nextSunday = now.AddDays(((int)DayOfWeek.Sunday - (int)now.DayOfWeek + 7) % 7);
        if (nextSunday == now) nextSunday = nextSunday.AddDays(7);
        while (nextSunday <= forecastEnd)
        {
            events.Add(new CalendarEvent
            {
                Title = "Weekly Security Review",
                Start = nextSunday.Date.AddHours(10),
                Duration = TimeSpan.FromMinutes(30),
                Description = "Review WinSentinel trends, check for regressions, plan remediation.\nRun: winsentinel --reportcard",
                Category = "Review",
                Priority = "Normal"
            });
            nextSunday = nextSunday.AddDays(7);
        }

        var nextMonth = new DateTimeOffset(now.Year, now.Month, 1, 14, 0, 0, now.Offset).AddMonths(1);
        while (nextMonth <= forecastEnd)
        {
            events.Add(new CalendarEvent
            {
                Title = "Monthly Security Deep Review",
                Start = nextMonth,
                Duration = TimeSpan.FromHours(1),
                Description = "Comprehensive review: compliance, maturity, baseline.\nRun: winsentinel --compliance\nRun: winsentinel --maturity\nRun: winsentinel --baseline save monthly",
                Category = "Review",
                Priority = "Normal"
            });
            nextMonth = nextMonth.AddMonths(1);
        }
    }

    events = events.OrderBy(e => e.Start).ToList();

    if (options.Json)
    {
        var report = new
        {
            generated = now,
            historyDays = options.CalendarDays,
            forecastDays = options.CalendarForecastDays,
            auditHistory = new
            {
                totalRuns = ordered.Count,
                averageIntervalDays = Math.Round(avgInterval, 1),
                recommendedIntervalDays = recommendedInterval,
                latestScore = latestRun?.OverallScore ?? 0
            },
            events = events.Select(e => new
            {
                title = e.Title,
                start = e.Start,
                durationMinutes = e.Duration.TotalMinutes,
                description = e.Description,
                category = e.Category,
                priority = e.Priority
            })
        };
        var jsonOptions = new JsonSerializerOptions { WriteIndented = true, Converters = { new JsonStringEnumConverter() } };
        var json = JsonSerializer.Serialize(report, jsonOptions);
        WriteOutput(json, options.OutputFile);
    }
    else if (options.CalendarFormat == "ics")
    {
        var ics = GenerateIcs(events, now);
        var outputFile = options.OutputFile ?? "winsentinel-calendar.ics";
        WriteOutput(ics, outputFile);
        Console.WriteLine();
        Console.ForegroundColor = ConsoleColor.Green;
        Console.WriteLine($"  Calendar exported to: {outputFile}");
        Console.ResetColor();
        Console.WriteLine($"     {events.Count} events generated for next {options.CalendarForecastDays} days");
        Console.WriteLine($"     Import into Outlook, Google Calendar, or Apple Calendar");
        Console.WriteLine();
    }
    else
    {
        ConsoleFormatter.PrintCalendar(events, ordered.Count, avgInterval, recommendedInterval,
            latestRun?.OverallScore ?? 0, criticalFindings.Count, options.CalendarForecastDays);
    }

    return 0;
}

static string GenerateIcs(List<CalendarEvent> events, DateTimeOffset now)
{
    var sb = new System.Text.StringBuilder();
    sb.AppendLine("BEGIN:VCALENDAR");
    sb.AppendLine("VERSION:2.0");
    sb.AppendLine("PRODID:-//WinSentinel//Security Calendar//EN");
    sb.AppendLine("CALSCALE:GREGORIAN");
    sb.AppendLine("METHOD:PUBLISH");
    sb.AppendLine("X-WR-CALNAME:WinSentinel Security");

    foreach (var evt in events)
    {
        sb.AppendLine("BEGIN:VEVENT");
        sb.AppendLine($"UID:{Guid.NewGuid()}@winsentinel");
        sb.AppendLine($"DTSTAMP:{now.UtcDateTime:yyyyMMdd'T'HHmmss'Z'}");
        sb.AppendLine($"DTSTART:{evt.Start.UtcDateTime:yyyyMMdd'T'HHmmss'Z'}");
        sb.AppendLine($"DTEND:{evt.Start.Add(evt.Duration).UtcDateTime:yyyyMMdd'T'HHmmss'Z'}");
        sb.AppendLine($"SUMMARY:{EscapeIcs(evt.Title)}");
        sb.AppendLine($"DESCRIPTION:{EscapeIcs(evt.Description)}");
        sb.AppendLine($"CATEGORIES:{evt.Category}");
        if (evt.Priority == "High")
            sb.AppendLine("PRIORITY:1");
        if (evt.Category is "SLA" or "SLA Reminder")
        {
            sb.AppendLine("BEGIN:VALARM");
            sb.AppendLine("TRIGGER:-PT15M");
            sb.AppendLine("ACTION:DISPLAY");
            sb.AppendLine($"DESCRIPTION:Reminder: {EscapeIcs(evt.Title)}");
            sb.AppendLine("END:VALARM");
        }
        sb.AppendLine("END:VEVENT");
    }

    sb.AppendLine("END:VCALENDAR");
    return sb.ToString();
}

static string EscapeIcs(string text) =>
    text.Replace("\\", "\\\\").Replace("\n", "\\n").Replace(",", "\\,").Replace(";", "\\;");

static string CalTruncate(string text, int maxLength) =>
    text.Length <= maxLength ? text : text[..(maxLength - 3)] + "...";

// 💳 Security Debt Calculator

static async Task<int> HandleDebt(CliOptions options)
{
    var (report, _, elapsed) = await RunAuditAsync(options, suppressOutput: options.Quiet,
        bannerMessage: "Running audit for security debt analysis...");

    // Collect all non-pass findings
    var allFindings = report.Results
        .SelectMany(r => r.Findings.Where(f => f.Severity != Severity.Pass)
            .Select(f => (Module: r.ModuleName, Finding: f)))
        .ToList();

    // Apply severity filter
    if (!string.IsNullOrEmpty(options.DebtSeverityFilter))
    {
        if (Enum.TryParse<Severity>(options.DebtSeverityFilter, true, out var sevFilter))
        {
            allFindings = allFindings.Where(f => f.Finding.Severity == sevFilter).ToList();
        }
    }

    // Apply module filter
    if (!string.IsNullOrEmpty(options.DebtModuleFilter))
    {
        allFindings = allFindings
            .Where(f => f.Module.Contains(options.DebtModuleFilter, StringComparison.OrdinalIgnoreCase))
            .ToList();
    }

    // Estimate remediation effort per finding
    var debtItems = allFindings.Select(f =>
    {
        // Estimate hours based on severity and whether auto-fixable
        bool fixable = !string.IsNullOrEmpty(f.Finding.FixCommand);
        double baseHours = f.Finding.Severity switch
        {
            Severity.Critical => fixable ? 0.25 : 4.0,
            Severity.Warning => fixable ? 0.15 : 2.0,
            Severity.Info => fixable ? 0.1 : 0.5,
            _ => 0.25
        };

        // Boost estimate if remediation text is long (suggests complexity)
        if (!string.IsNullOrEmpty(f.Finding.Remediation) && f.Finding.Remediation.Length > 200)
            baseHours *= 1.5;

        // ROI = severity_weight / effort  (higher = better payoff per hour)
        double sevWeight = f.Finding.Severity switch
        {
            Severity.Critical => 10.0,
            Severity.Warning => 5.0,
            Severity.Info => 1.0,
            _ => 0.5
        };
        double roi = baseHours > 0 ? sevWeight / baseHours : 0;
        if (fixable) roi *= 2; // auto-fixable items are higher ROI

        return new DebtItem
        {
            Module = f.Module,
            Title = f.Finding.Title ?? "(untitled)",
            Severity = f.Finding.Severity.ToString(),
            EstimatedHours = baseHours,
            RoiScore = roi,
            IsFixable = fixable,
            Remediation = f.Finding.Remediation
        };
    }).ToList();

    // Sort
    debtItems = options.DebtSortBy.ToLowerInvariant() switch
    {
        "effort" or "hours" => debtItems.OrderByDescending(d => d.EstimatedHours).ToList(),
        "severity" => debtItems.OrderByDescending(d => d.Severity == "Critical" ? 3 : d.Severity == "Warning" ? 2 : 1)
            .ThenByDescending(d => d.RoiScore).ToList(),
        _ => debtItems.OrderByDescending(d => d.RoiScore).ToList() // default: roi
    };

    var totalDebt = debtItems.Sum(d => d.EstimatedHours);

    var moduleBreakdown = debtItems
        .GroupBy(d => d.Module)
        .Select(g => (Module: g.Key, Hours: g.Sum(d => d.EstimatedHours), Count: g.Count()))
        .OrderByDescending(m => m.Hours)
        .ToList();

    var severityBreakdown = debtItems
        .GroupBy(d => d.Severity)
        .Select(g => (Severity: g.Key, Hours: g.Sum(d => d.EstimatedHours), Count: g.Count()))
        .OrderByDescending(s => s.Severity == "Critical" ? 3 : s.Severity == "Warning" ? 2 : 1)
        .ToList();

    var displayItems = debtItems.Take(options.DebtTop).ToList();

    if (options.Json)
    {
        var jsonOptions = new JsonSerializerOptions { WriteIndented = true, Converters = { new JsonStringEnumConverter() } };
        var output = new
        {
            generatedAt = DateTimeOffset.UtcNow,
            elapsed = elapsed.TotalSeconds,
            totalFindings = allFindings.Count,
            totalDebtHours = totalDebt,
            debtLevel = totalDebt > 80 ? "CRITICAL" : totalDebt > 40 ? "HIGH" : totalDebt > 10 ? "MODERATE" : "LOW",
            sortedBy = options.DebtSortBy,
            severityBreakdown = severityBreakdown.Select(s => new { severity = s.Severity, hours = s.Hours, count = s.Count }),
            moduleBreakdown = moduleBreakdown.Select(m => new { module = m.Module, hours = m.Hours, count = m.Count }),
            items = displayItems.Select(d => new
            {
                module = d.Module,
                title = d.Title,
                severity = d.Severity,
                estimatedHours = d.EstimatedHours,
                roiScore = d.RoiScore,
                isFixable = d.IsFixable,
                remediation = d.Remediation
            }),
            quickWins = debtItems.Where(i => i.EstimatedHours <= 0.5 && i.RoiScore >= 5).Count()
        };
        WriteOutput(JsonSerializer.Serialize(output, jsonOptions), options.OutputFile);
        return 0;
    }

    ConsoleFormatter.PrintDebt(displayItems, allFindings.Count, totalDebt,
        moduleBreakdown, severityBreakdown, options.DebtSortBy, elapsed);
    return 0;
}

// ── Anomaly Watchdog ─────────────────────────────────────────────

static int HandleWatchdog(CliOptions options)
{
    ConsoleFormatter.PrintBanner();

    using var historyService = new AuditHistoryService();
    historyService.EnsureDatabase();

    var runs = historyService.GetHistory(options.WatchdogDays);

    if (runs.Count < 2)
    {
        if (options.Json)
        {
            WriteOutput("{\"error\": \"Need at least 2 audit runs for anomaly detection.\"}", options.OutputFile);
        }
        else if (!options.Quiet)
        {
            Console.WriteLine();
            ConsoleFormatter.PrintError("Need at least 2 audit runs for anomaly detection. Run more audits!");
        }
        return 1;
    }

    var service = new AnomalyWatchdogService(options.WatchdogWarnZ, options.WatchdogCritZ);
    var report = service.Analyze(runs, options.WatchdogDays);

    if (options.Json)
    {
        var jsonOptions = new JsonSerializerOptions { WriteIndented = true, Converters = { new JsonStringEnumConverter() } };
        Console.WriteLine(JsonSerializer.Serialize(report, jsonOptions));
        return 0;
    }

    ConsoleFormatter.PrintWatchdog(report);
    return 0;
}

// ── Security Patrol ──────────────────────────────────────────────────

static async Task<int> HandlePatrol(CliOptions options)
{
    await Task.CompletedTask; // satisfy async signature
    using var history = new AuditHistoryService();
    history.EnsureDatabase();

    var runs = history.GetHistory(options.PatrolDays);
    var ordered = runs.OrderBy(r => r.Timestamp).ToList();

    var report = new PatrolReport
    {
        LookbackDays = options.PatrolDays,
        RunsAnalyzed = ordered.Count
    };

    if (ordered.Count == 0)
    {
        ConsoleFormatter.PrintWarning("No audit history found. Run 'winsentinel --audit' first, then patrol.");
        return 1;
    }

    var latest = ordered.Last();
    var latestFindings = latest.Findings ?? [];

    // ── Checkpoint 1: Score Health ──
    {
        var cp = new PatrolCheckpoint { Name = "Score Health" };
        var score = latest.OverallScore;
        if (score >= 80)
        {
            cp.Status = PatrolStatus.Pass;
            cp.Summary = $"Current score: {score}/100 — healthy";
        }
        else if (score >= 50)
        {
            cp.Status = PatrolStatus.Warn;
            cp.Summary = $"Current score: {score}/100 — below target";
            report.RecommendedActions.Add(new PatrolAction
            {
                Priority = "medium",
                Description = "Score is below 80. Review findings and remediate high-severity issues.",
                Command = "winsentinel --audit"
            });
        }
        else
        {
            cp.Status = PatrolStatus.Fail;
            cp.Summary = $"Current score: {score}/100 — critical";
            report.RecommendedActions.Add(new PatrolAction
            {
                Priority = "high",
                Description = "Score is critically low. Immediate remediation required.",
                Command = "winsentinel --fixall"
            });
        }

        if (ordered.Count >= 2)
        {
            var prev = ordered[^2].OverallScore;
            var delta = score - prev;
            var trend = delta > 0 ? $"+{delta}" : delta.ToString();
            cp.Details.Add($"Trend: {trend} since last audit");
        }
        report.Checkpoints.Add(cp);
    }

    // ── Checkpoint 2: Critical & High Findings ──
    {
        var cp = new PatrolCheckpoint { Name = "Critical Exposure" };
        var criticals = latestFindings.Count(f => string.Equals(f.Severity, "Critical", StringComparison.OrdinalIgnoreCase));
        var highs = latestFindings.Count(f => string.Equals(f.Severity, "High", StringComparison.OrdinalIgnoreCase));
        var total = criticals + highs;

        if (total == 0)
        {
            cp.Status = PatrolStatus.Pass;
            cp.Summary = "No critical or high severity findings";
        }
        else if (criticals == 0)
        {
            cp.Status = PatrolStatus.Warn;
            cp.Summary = $"{highs} high severity finding(s), 0 critical";
            cp.Details.AddRange(latestFindings
                .Where(f => string.Equals(f.Severity, "High", StringComparison.OrdinalIgnoreCase))
                .Take(3)
                .Select(f => f.Title));
            report.RecommendedActions.Add(new PatrolAction
            {
                Priority = "medium",
                Description = $"Address {highs} high-severity finding(s)",
                Command = "winsentinel --triage"
            });
        }
        else
        {
            cp.Status = PatrolStatus.Fail;
            cp.Summary = $"{criticals} critical + {highs} high severity finding(s)";
            cp.Details.AddRange(latestFindings
                .Where(f => string.Equals(f.Severity, "Critical", StringComparison.OrdinalIgnoreCase))
                .Take(3)
                .Select(f => f.Title));
            report.RecommendedActions.Add(new PatrolAction
            {
                Priority = "high",
                Description = $"Remediate {criticals} critical finding(s) immediately",
                Command = "winsentinel --fixall"
            });
        }
        report.Checkpoints.Add(cp);
    }

    // ── Checkpoint 3: Finding Velocity ──
    {
        var cp = new PatrolCheckpoint { Name = "Finding Velocity" };
        if (ordered.Count >= 3)
        {
            var recentCounts = ordered.TakeLast(5).Select(r => (r.Findings ?? []).Count).ToList();
            var first = recentCounts.First();
            var last = recentCounts.Last();
            var avgChange = (double)(last - first) / Math.Max(recentCounts.Count - 1, 1);

            if (avgChange <= 0)
            {
                cp.Status = PatrolStatus.Pass;
                cp.Summary = $"Findings trending down (avg {avgChange:+0.0;-0.0;0} per run)";
            }
            else if (avgChange <= 2)
            {
                cp.Status = PatrolStatus.Warn;
                cp.Summary = $"Findings slowly increasing (avg +{avgChange:0.0} per run)";
            }
            else
            {
                cp.Status = PatrolStatus.Fail;
                cp.Summary = $"Findings growing fast (avg +{avgChange:0.0} per run)";
                report.RecommendedActions.Add(new PatrolAction
                {
                    Priority = "high",
                    Description = "Finding count is accelerating. Review recent changes.",
                    Command = "winsentinel --changelog"
                });
            }
            cp.Details.Add($"Recent counts: {string.Join(" → ", recentCounts)}");
        }
        else
        {
            cp.Status = PatrolStatus.Skip;
            cp.Summary = "Not enough history for velocity analysis (need 3+ runs)";
        }
        report.Checkpoints.Add(cp);
    }

    // ── Checkpoint 4: Module Coverage ──
    {
        var cp = new PatrolCheckpoint { Name = "Module Coverage" };
        var modulesHit = latestFindings.Select(f => f.ModuleName).Where(m => !string.IsNullOrEmpty(m)).Distinct().ToList();
        var knownModules = new[] { "Defender", "Firewall", "Update", "Account", "Network", "Encryption", "Browser", "Privacy" };
        var missing = knownModules.Where(m => !modulesHit.Any(h => h != null && h.Contains(m, StringComparison.OrdinalIgnoreCase))).ToList();

        // Modules with no findings could mean they're clean OR not scanned
        cp.Status = PatrolStatus.Pass;
        cp.Summary = $"{modulesHit.Count} modules reported findings in last audit";
        if (modulesHit.Count > 0)
            cp.Details.Add($"Active: {string.Join(", ", modulesHit.Take(6))}");
        report.Checkpoints.Add(cp);
    }

    // ── Checkpoint 5: Audit Frequency ──
    {
        var cp = new PatrolCheckpoint { Name = "Audit Frequency" };
        if (ordered.Count >= 2)
        {
            var lastAuditAge = (DateTimeOffset.Now - ordered.Last().Timestamp).TotalDays;
            var intervals = new List<double>();
            for (int j = 1; j < ordered.Count; j++)
                intervals.Add((ordered[j].Timestamp - ordered[j - 1].Timestamp).TotalDays);
            var avgInterval = intervals.Average();

            if (lastAuditAge <= 7)
            {
                cp.Status = PatrolStatus.Pass;
                cp.Summary = $"Last audit: {lastAuditAge:0.0} days ago (avg interval: {avgInterval:0.0} days)";
            }
            else if (lastAuditAge <= 14)
            {
                cp.Status = PatrolStatus.Warn;
                cp.Summary = $"Last audit: {lastAuditAge:0.0} days ago — consider running more frequently";
                report.RecommendedActions.Add(new PatrolAction
                {
                    Priority = "low",
                    Description = "Audit cadence has slowed. Schedule regular scans.",
                    Command = "winsentinel --schedule-optimize"
                });
            }
            else
            {
                cp.Status = PatrolStatus.Fail;
                cp.Summary = $"Last audit: {lastAuditAge:0.0} days ago — overdue!";
                report.RecommendedActions.Add(new PatrolAction
                {
                    Priority = "high",
                    Description = "No recent audit. Run one now.",
                    Command = "winsentinel --audit"
                });
            }
        }
        else
        {
            cp.Status = PatrolStatus.Warn;
            cp.Summary = "Only 1 audit on record — establish a regular cadence";
        }
        report.Checkpoints.Add(cp);
    }

    // ── Checkpoint 6: Severity Distribution ──
    {
        var cp = new PatrolCheckpoint { Name = "Severity Distribution" };
        var total = latestFindings.Count;
        if (total > 0)
        {
            var critPct = latestFindings.Count(f => string.Equals(f.Severity, "Critical", StringComparison.OrdinalIgnoreCase)) * 100.0 / total;
            var highPct = latestFindings.Count(f => string.Equals(f.Severity, "High", StringComparison.OrdinalIgnoreCase)) * 100.0 / total;
            var medPct = latestFindings.Count(f => string.Equals(f.Severity, "Medium", StringComparison.OrdinalIgnoreCase)) * 100.0 / total;
            var lowPct = latestFindings.Count(f => string.Equals(f.Severity, "Low", StringComparison.OrdinalIgnoreCase)) * 100.0 / total;

            cp.Details.Add($"Critical: {critPct:0}%  High: {highPct:0}%  Medium: {medPct:0}%  Low: {lowPct:0}%");

            if (critPct + highPct > 50)
            {
                cp.Status = PatrolStatus.Fail;
                cp.Summary = $"Severity skews dangerous — {critPct + highPct:0}% are critical/high";
            }
            else if (critPct + highPct > 25)
            {
                cp.Status = PatrolStatus.Warn;
                cp.Summary = $"{critPct + highPct:0}% of findings are critical/high";
            }
            else
            {
                cp.Status = PatrolStatus.Pass;
                cp.Summary = $"Healthy distribution — only {critPct + highPct:0}% critical/high";
            }
        }
        else
        {
            cp.Status = PatrolStatus.Pass;
            cp.Summary = "No findings — clean slate";
        }
        report.Checkpoints.Add(cp);
    }

    // ── Output ──
    if (options.Json || options.PatrolFormat == "json")
    {
        var jsonOptions = new JsonSerializerOptions
        {
            WriteIndented = true,
            Converters = { new JsonStringEnumConverter() }
        };
        var json = JsonSerializer.Serialize(report, jsonOptions);
        WriteOutput(json, options.OutputFile);
    }
    else
    {
        ConsoleFormatter.PrintPatrol(report);
    }

    return report.OverallVerdict == PatrolVerdict.Alert ? 1 : 0;
}

static int HandleRadar(CliOptions options)
{
    using var history = new AuditHistoryService();
    history.EnsureDatabase();

    var runs = history.GetHistory(options.RadarDays);

    if (runs.Count == 0)
    {
        ConsoleFormatter.PrintWarning("No audit data found. Run --audit first.");
        return 1;
    }

    // Latest run for current scores
    var latest = runs.OrderByDescending(r => r.Timestamp).First();
    // Earliest run for comparison
    var earliest = runs.OrderBy(r => r.Timestamp).First();

    var currentModules = latest.ModuleScores
        .OrderBy(m => m.ModuleName)
        .Select(m => (name: m.ModuleName, score: m.Score))
        .ToList();

    var previousLookup = earliest.ModuleScores.ToDictionary(m => m.ModuleName, m => m.Score);
    var previousScores = currentModules
        .Select(m => previousLookup.TryGetValue(m.name, out var s) ? s : (int?)null)
        .ToList();

    if (options.Json)
    {
        var report = new
        {
            command = "radar",
            period = new { days = options.RadarDays, from = earliest.Timestamp, to = latest.Timestamp },
            modules = currentModules.Select((m, i) => new
            {
                name = m.name,
                currentScore = m.score,
                previousScore = previousScores[i],
                delta = previousScores[i].HasValue ? m.score - previousScores[i]!.Value : (int?)null
            }),
            overallScore = latest.OverallScore,
            auditRuns = runs.Count
        };
        var jsonOptions = new JsonSerializerOptions
        {
            WriteIndented = true,
            Converters = { new JsonStringEnumConverter() }
        };
        var json = JsonSerializer.Serialize(report, jsonOptions);
        WriteOutput(json, options.OutputFile);
    }
    else
    {
        ConsoleFormatter.PrintRadar(
            currentModules,
            previousScores,
            latest.OverallScore,
            earliest.Timestamp,
            latest.Timestamp,
            runs.Count,
            options.RadarSize);
    }

    return 0;
}

// 🧬 Security Genome

static int HandleGenome(CliOptions options)
{
    using var history = new AuditHistoryService();
    history.EnsureDatabase();

    var runs = history.GetHistory(options.GenomeDays);
    var ordered = runs.OrderBy(r => r.Timestamp).ToList();

    if (ordered.Count == 0)
    {
        ConsoleFormatter.PrintWarning("No audit history found. Run 'winsentinel --audit' first.");
        return 1;
    }

    var latest = ordered.Last();
    var latestModules = latest.ModuleScores.OrderBy(m => m.ModuleName).ToList();

    // Build previous snapshot for mutation detection
    var previous = ordered.Count > 1 ? ordered[^2] : null;
    var prevLookup = previous?.ModuleScores.ToDictionary(m => m.ModuleName, m => m.Score)
                     ?? new Dictionary<string, int>();

    var modules = latestModules.Select(m => new GenomeModule
    {
        Name = m.ModuleName,
        Score = m.Score,
        Mutation = prevLookup.TryGetValue(m.ModuleName, out var ps) ? m.Score - ps : 0
    }).ToList();

    var mutationCount = modules.Count(m => m.Mutation != 0);
    var stabilityPercent = modules.Count > 0
        ? (int)Math.Round(100.0 * (modules.Count - mutationCount) / modules.Count)
        : 100;

    // Build history
    var historySnapshots = ordered.Select(r => new GenomeSnapshot
    {
        Date = r.Timestamp,
        Genes = r.ModuleScores.OrderBy(m => m.ModuleName).Select(m => m.Score).ToList(),
        OverallScore = r.OverallScore
    }).ToList();

    // Recommendations
    var recommendations = new List<string>();
    var declining = modules.Where(m => m.Mutation < -10).ToList();
    if (declining.Count > 0)
        recommendations.Add($"Sharp decline in {string.Join(", ", declining.Select(m => m.Name))} \u2014 investigate recent changes");
    var weak = modules.Where(m => m.Score < 40).ToList();
    if (weak.Count > 0)
        recommendations.Add($"Critical genes: {string.Join(", ", weak.Select(m => m.Name))} \u2014 prioritize remediation");
    if (stabilityPercent < 50)
        recommendations.Add("High genome instability \u2014 security posture is volatile, consider more frequent audits");
    if (historySnapshots.Count >= 3)
    {
        var recentScores = historySnapshots.TakeLast(3).Select(h => h.OverallScore).ToList();
        if (recentScores[0] > recentScores[1] && recentScores[1] > recentScores[2])
            recommendations.Add("Declining trend detected across recent audits \u2014 posture is degrading");
    }
    if (recommendations.Count == 0 && stabilityPercent >= 80)
        recommendations.Add("Genome is stable \u2014 maintain current security practices");

    var report = new GenomeReport
    {
        Modules = modules,
        OverallScore = latest.OverallScore,
        StabilityPercent = stabilityPercent,
        MutationCount = mutationCount,
        History = historySnapshots,
        Recommendations = recommendations,
        LookbackDays = options.GenomeDays,
        RunsAnalyzed = ordered.Count
    };

    if (options.Json)
    {
        var jsonOptions = new JsonSerializerOptions
        {
            WriteIndented = true,
            Converters = { new JsonStringEnumConverter() }
        };
        var json = JsonSerializer.Serialize(report, jsonOptions);
        WriteOutput(json, options.OutputFile);
    }
    else
    {
        ConsoleFormatter.PrintGenome(report);
    }

    return 0;
}

// 🔗 Security Correlation Engine

static async Task<int> HandleCorrelate(CliOptions options)
{
    var (report, engine, elapsed) = await RunAuditAsync(options, suppressOutput: options.Quiet,
        bannerMessage: "Running audit to correlate cross-module findings...");

    var allFindings = report.Results
        .SelectMany(r => r.Findings.Select(f => (Module: r.ModuleName, Finding: f)))
        .ToList();

    // Apply severity filter
    if (!string.IsNullOrEmpty(options.CorrelateSeverityFilter))
    {
        if (Enum.TryParse<Severity>(options.CorrelateSeverityFilter, true, out var sevFilter))
            allFindings = allFindings.Where(f => f.Finding.Severity == sevFilter).ToList();
    }

    if (allFindings.Count == 0)
    {
        if (options.Json)
            WriteOutput("{\"correlations\": [], \"totalFindings\": 0}", options.OutputFile);
        else if (!options.Quiet)
        {
            Console.WriteLine();
            ConsoleFormatter.PrintError("No findings to correlate.");
        }
        return 0;
    }

    var modules = allFindings.Select(f => f.Module).Distinct().ToList();

    // Correlation rules
    var rules = GetCorrelationRules();
    var correlations = new List<CorrelationResult>();

    foreach (var rule in rules)
    {
        var matchedModules = new List<string>();
        var matchedFindings = new List<Finding>();

        foreach (var modulePattern in rule.ModulePatterns)
        {
            var modFindings = allFindings
                .Where(f => f.Module.Contains(modulePattern, StringComparison.OrdinalIgnoreCase))
                .ToList();

            if (modFindings.Count == 0) continue;

            // Check finding keyword patterns
            var keywordMatches = modFindings
                .Where(f => rule.FindingKeywords.Any(kw =>
                    f.Finding.Title.Contains(kw, StringComparison.OrdinalIgnoreCase)))
                .ToList();

            if (keywordMatches.Count > 0)
            {
                matchedModules.AddRange(keywordMatches.Select(f => f.Module).Distinct());
                matchedFindings.AddRange(keywordMatches.Select(f => f.Finding));
            }
        }

        matchedModules = matchedModules.Distinct().ToList();

        if (matchedModules.Count >= options.CorrelateMinModules)
        {
            correlations.Add(new CorrelationResult
            {
                Name = rule.Name,
                CompoundRisk = rule.CompoundRisk,
                ModulesInvolved = matchedModules,
                ContributingFindings = matchedFindings.DistinctBy(f => f.Title).ToList(),
                Narrative = rule.Narrative,
                RecommendedAction = rule.Action
            });
        }
    }

    // Also detect generic multi-module repeated findings
    var findingsByTitle = allFindings
        .GroupBy(f => f.Finding.Title)
        .Where(g => g.Select(x => x.Module).Distinct().Count() >= options.CorrelateMinModules)
        .ToList();

    foreach (var group in findingsByTitle.Take(3))
    {
        var mods = group.Select(x => x.Module).Distinct().ToList();
        if (!correlations.Any(c => c.ContributingFindings.Any(f => f.Title == group.Key)))
        {
            correlations.Add(new CorrelationResult
            {
                Name = $"Repeated: {(group.Key.Length > 40 ? group.Key[..37] + "..." : group.Key)}",
                CompoundRisk = "Elevated",
                ModulesInvolved = mods,
                ContributingFindings = group.Select(x => x.Finding).Take(5).ToList(),
                Narrative = $"Same finding appears across {mods.Count} modules, indicating a systemic issue.",
                RecommendedAction = "Address the root cause centrally rather than per-module."
            });
        }
    }

    correlations = correlations
        .OrderByDescending(c => c.CompoundRisk == "Critical" ? 3 : c.CompoundRisk == "High" ? 2 : 1)
        .Take(options.CorrelateTop)
        .ToList();

    if (options.Json)
    {
        var jsonCorrelations = correlations.Select(c => new
        {
            name = c.Name,
            compoundRisk = c.CompoundRisk,
            modulesInvolved = c.ModulesInvolved,
            contributingFindings = c.ContributingFindings.Select(f => new { title = f.Title, severity = f.Severity.ToString() }),
            narrative = c.Narrative,
            recommendedAction = c.RecommendedAction
        });
        var json = System.Text.Json.JsonSerializer.Serialize(new
        {
            correlations = jsonCorrelations,
            totalFindings = allFindings.Count,
            modulesAnalyzed = modules.Count,
            elapsed = elapsed.TotalSeconds
        }, new System.Text.Json.JsonSerializerOptions { WriteIndented = true });
        WriteOutput(json, options.OutputFile);
    }
    else
    {
        ConsoleFormatter.PrintCorrelate(correlations, allFindings.Count, modules.Count, elapsed);
    }

    return 0;
}

static List<CorrelationRule> GetCorrelationRules() => new()
{
    new("Weak Authentication + Network Exposure",
        new[] { "Auth", "Firewall", "Network" },
        new[] { "password", "credential", "auth", "login", "port", "firewall", "open", "exposed" },
        "Critical",
        "Weak authentication combined with network exposure creates direct remote compromise paths.",
        "Enforce MFA and restrict network access to critical services immediately."),
    new("Missing Updates + Disabled Antivirus",
        new[] { "Update", "Antivirus", "Defender" },
        new[] { "update", "patch", "outdated", "antivirus", "defender", "disabled", "expired" },
        "Critical",
        "Unpatched systems without antivirus protection are defenseless against known exploits.",
        "Enable real-time AV protection and apply pending security updates."),
    new("Excessive Permissions + Audit Gaps",
        new[] { "Permission", "Audit", "Log" },
        new[] { "admin", "privilege", "permission", "audit", "log", "monitor", "disabled" },
        "High",
        "Overprivileged accounts with no audit trail enable undetectable malicious activity.",
        "Implement least-privilege and enable comprehensive audit logging."),
    new("Encryption Weakness + Data Exposure",
        new[] { "Encrypt", "TLS", "Share", "Data" },
        new[] { "encrypt", "tls", "ssl", "certificate", "share", "exposed", "plaintext" },
        "Critical",
        "Weak encryption with exposed data shares enables data exfiltration at rest and in transit.",
        "Enforce TLS 1.2+ and encrypt all shared data with proper access controls."),
    new("Service Misconfiguration + Missing Patches",
        new[] { "Service", "Update", "Patch" },
        new[] { "service", "misconfigur", "unquoted", "update", "patch", "outdated" },
        "High",
        "Misconfigured services on unpatched systems provide privilege escalation vectors.",
        "Patch systems and audit service configurations for security weaknesses."),
    new("Weak Passwords + Remote Access",
        new[] { "Password", "Remote", "RDP" },
        new[] { "password", "weak", "policy", "rdp", "remote", "ssh", "access" },
        "Critical",
        "Weak password policies with open remote access are the #1 initial access vector.",
        "Enforce strong passwords, enable NLA for RDP, and restrict remote access."),
    new("Firewall Gaps + Running Services",
        new[] { "Firewall", "Service" },
        new[] { "firewall", "rule", "allow", "service", "listen", "port", "open" },
        "High",
        "Services exposed through firewall gaps increase the attack surface significantly.",
        "Review firewall rules and disable unnecessary services."),
    new("Missing Backups + Ransomware Risk",
        new[] { "Backup", "Update", "Antivirus" },
        new[] { "backup", "recovery", "restore", "update", "antivirus", "ransomware" },
        "High",
        "No backup strategy combined with weak defenses makes ransomware attacks devastating.",
        "Implement 3-2-1 backup strategy and test restore procedures."),
    new("Privilege Escalation Path",
        new[] { "UAC", "Service", "Permission" },
        new[] { "uac", "admin", "elevat", "service", "permission", "unquoted", "writable" },
        "Critical",
        "Multiple privilege escalation vectors combine into reliable local-to-admin paths.",
        "Fix unquoted service paths, restrict writable directories, and enforce UAC."),
    new("Supply Chain Risk",
        new[] { "Signature", "Autorun", "Startup" },
        new[] { "unsigned", "unverified", "autorun", "startup", "scheduled", "unknown" },
        "High",
        "Unsigned executables in auto-start locations enable persistent supply chain compromise.",
        "Enforce code signing and audit all auto-start entries."),
    new("Lateral Movement Enablers",
        new[] { "Share", "SMB", "Auth", "Network" },
        new[] { "share", "smb", "netbios", "credential", "pass", "hash", "lateral" },
        "Critical",
        "Open shares with reusable credentials enable rapid lateral movement across the network.",
        "Disable unnecessary shares, implement credential guard, and segment the network."),
    new("Compliance Gap Cluster",
        new[] { "Policy", "Audit", "Encrypt", "Password" },
        new[] { "policy", "compliance", "requirement", "standard", "regulation", "missing" },
        "Elevated",
        "Multiple compliance failures across modules indicate systemic governance issues.",
        "Conduct a comprehensive compliance review and establish a remediation roadmap.")
};

// ── Drift Monitor ────────────────────────────────────────────────────

static async Task<int> HandleDrift(CliOptions options)
{
    var (report, engine, elapsed) = await RunAuditAsync(options, suppressOutput: options.Quiet,
        bannerMessage: "Running audit to detect configuration drift...");

    using var historyService = new AuditHistoryService();
    historyService.EnsureDatabase();
    var runs = historyService.GetHistory(options.DriftDays);

    // Current findings from fresh audit
    var currentFindings = report.Results
        .SelectMany(r => r.Findings.Select(f => (Module: r.ModuleName, Finding: f)))
        .ToList();

    if (!string.IsNullOrEmpty(options.DriftSeverityFilter))
    {
        if (Enum.TryParse<Severity>(options.DriftSeverityFilter, true, out var sevFilter))
            currentFindings = currentFindings.Where(f => f.Finding.Severity == sevFilter).ToList();
    }
    if (!string.IsNullOrEmpty(options.DriftModuleFilter))
    {
        var modFilter = options.DriftModuleFilter.ToLowerInvariant();
        currentFindings = currentFindings.Where(f => f.Module.ToLowerInvariant().Contains(modFilter)).ToList();
    }

    var driftEntries = new List<DriftEntry>();

    if (runs.Count >= 1)
    {
        // Get previous run details
        var previousRun = historyService.GetRunDetails(runs[0].Id);
        var previousFindings = new HashSet<string>();
        var previousSeverities = new Dictionary<string, string>();

        if (previousRun != null)
        {
            foreach (var finding in previousRun.Findings)
            {
                var key = $"{finding.ModuleName}::{finding.Title}";
                previousFindings.Add(key);
                previousSeverities[key] = finding.Severity;
            }
        }

        var currentKeys = new HashSet<string>();

        foreach (var (module, finding) in currentFindings)
        {
            var key = $"{module}::{finding.Title}";
            currentKeys.Add(key);

            if (!previousFindings.Contains(key))
            {
                // Check if recurring in older history
                var appearedBefore = false;
                foreach (var olderRun in runs.Skip(1).Take(5))
                {
                    var details = historyService.GetRunDetails(olderRun.Id);
                    if (details != null && details.Findings.Any(f => f.ModuleName == module && f.Title == finding.Title))
                    {
                        appearedBefore = true;
                        break;
                    }
                }

                driftEntries.Add(new DriftEntry
                {
                    Title = finding.Title,
                    Module = module,
                    Type = appearedBefore ? DriftType.Recurring : DriftType.New,
                    NewSeverity = finding.Severity,
                    Category = finding.Category,
                    DetectedAt = DateTime.Now,
                    FixCommand = finding.FixCommand,
                    Recommendation = appearedBefore
                        ? "Recurring issue - investigate root cause to prevent drift"
                        : "New finding detected - review and remediate"
                });
            }
            else if (previousSeverities.TryGetValue(key, out var oldSevStr))
            {
                if (Enum.TryParse<Severity>(oldSevStr, true, out var oldSev) && oldSev != finding.Severity)
                {
                    driftEntries.Add(new DriftEntry
                    {
                        Title = finding.Title,
                        Module = module,
                        Type = finding.Severity > oldSev ? DriftType.Escalated : DriftType.Deescalated,
                        OldSeverity = oldSev,
                        NewSeverity = finding.Severity,
                        Category = finding.Category,
                        DetectedAt = DateTime.Now,
                        FixCommand = finding.FixCommand,
                        Recommendation = finding.Severity > oldSev
                            ? $"Severity escalated from {oldSev} to {finding.Severity} - prioritize remediation"
                            : $"Severity reduced from {oldSev} to {finding.Severity} - partial progress"
                    });
                }
            }
        }

        foreach (var prevKey in previousFindings)
        {
            if (!currentKeys.Contains(prevKey))
            {
                var parts = prevKey.Split("::", 2);
                var module = parts[0];
                var title = parts.Length > 1 ? parts[1] : prevKey;

                if (!string.IsNullOrEmpty(options.DriftModuleFilter))
                {
                    var modFilter = options.DriftModuleFilter.ToLowerInvariant();
                    if (!module.ToLowerInvariant().Contains(modFilter)) continue;
                }

                Severity? oldSev = null;
                if (previousSeverities.TryGetValue(prevKey, out var sevStr))
                    if (Enum.TryParse<Severity>(sevStr, true, out var parsed))
                        oldSev = parsed;

                driftEntries.Add(new DriftEntry
                {
                    Title = title,
                    Module = module,
                    Type = DriftType.Resolved,
                    OldSeverity = oldSev,
                    Category = "",
                    DetectedAt = DateTime.Now,
                    Recommendation = "Finding resolved - verify intentional fix"
                });
            }
        }
    }
    else
    {
        foreach (var (module, finding) in currentFindings)
        {
            driftEntries.Add(new DriftEntry
            {
                Title = finding.Title,
                Module = module,
                Type = DriftType.New,
                NewSeverity = finding.Severity,
                Category = finding.Category,
                DetectedAt = DateTime.Now,
                FixCommand = finding.FixCommand,
                Recommendation = "First scan - establishing baseline"
            });
        }
    }

    if (options.DriftNewOnly)
        driftEntries = driftEntries.Where(d => d.Type == DriftType.New).ToList();
    if (options.DriftResolvedOnly)
        driftEntries = driftEntries.Where(d => d.Type == DriftType.Resolved).ToList();

    driftEntries = driftEntries
        .OrderBy(d => d.Type switch
        {
            DriftType.Escalated => 0,
            DriftType.New => 1,
            DriftType.Recurring => 2,
            DriftType.Deescalated => 3,
            DriftType.Resolved => 4,
            _ => 5
        })
        .ThenByDescending(d => d.NewSeverity ?? d.OldSeverity ?? Severity.Info)
        .Take(options.DriftTop)
        .ToList();

    if (options.Json)
    {
        var jsonObj = new
        {
            drift = driftEntries.Select(d => new
            {
                title = d.Title,
                module = d.Module,
                type = d.Type.ToString(),
                oldSeverity = d.OldSeverity?.ToString(),
                newSeverity = d.NewSeverity?.ToString(),
                category = d.Category,
                detectedAt = d.DetectedAt.ToString("o"),
                fixCommand = d.FixCommand,
                recommendation = d.Recommendation
            }),
            summary = new
            {
                totalDrift = driftEntries.Count,
                newFindings = driftEntries.Count(d => d.Type == DriftType.New),
                resolved = driftEntries.Count(d => d.Type == DriftType.Resolved),
                escalated = driftEntries.Count(d => d.Type == DriftType.Escalated),
                deescalated = driftEntries.Count(d => d.Type == DriftType.Deescalated),
                recurring = driftEntries.Count(d => d.Type == DriftType.Recurring),
                historyDays = options.DriftDays,
                historyRuns = runs.Count
            }
        };
        var json = JsonSerializer.Serialize(jsonObj, new JsonSerializerOptions { WriteIndented = true });
        WriteOutput(json, options.OutputFile);
    }
    else if (!options.Quiet)
    {
        ConsoleFormatter.PrintDrift(driftEntries, runs.Count, options.DriftDays, elapsed);
    }

    var hasCriticalDrift = driftEntries.Any(d =>
        (d.Type == DriftType.Escalated && d.NewSeverity == Severity.Critical) ||
        (d.Type == DriftType.New && d.NewSeverity == Severity.Critical));

    return hasCriticalDrift ? 1 : 0;
}

// 🎯 Security Mission Planner

static async Task<int> HandleMission(CliOptions options)
{
    await Task.CompletedTask;
    using var history = new AuditHistoryService();
    history.EnsureDatabase();
    var runs = history.GetHistory(options.MissionDays);

    if (runs.Count == 0)
    {
        ConsoleFormatter.PrintWarning("No audit data found. Run --audit first to establish baseline.");
        return 1;
    }

    var ordered = runs.OrderBy(r => r.Timestamp).ToList();
    var latest = ordered.Last();
    var earliest = ordered.First();
    var currentScore = latest.OverallScore;

    // Auto-calculate target if not specified
    var targetScore = options.MissionTarget > 0
        ? options.MissionTarget
        : Math.Min(100, currentScore + Math.Max(10, (100 - currentScore) / 2));

    // Mission codename
    var codenames = new[] { "IRON_SHIELD", "STEEL_GATE", "DARK_FORTRESS", "SILENT_GUARDIAN",
        "FROST_WALL", "THUNDER_LOCK", "SHADOW_VAULT", "EAGLE_EYE", "WOLF_PACK", "STORM_BREAK" };
    var codename = codenames[DateTime.Now.DayOfYear % codenames.Length];

    // Analyze modules
    var moduleAnalysis = latest.ModuleScores
        .OrderBy(m => m.Score)
        .Select(m =>
        {
            var prevScore = earliest.ModuleScores
                .FirstOrDefault(e => e.ModuleName == m.ModuleName)?.Score;
            var trend = prevScore.HasValue
                ? (m.Score > prevScore.Value ? "improving" : m.Score < prevScore.Value ? "declining" : "stable")
                : "new";
            var gap = 100 - m.Score;
            var priority = gap >= 50 ? "CRITICAL" : gap >= 30 ? "HIGH" : gap >= 15 ? "MEDIUM" : "LOW";
            return new
            {
                Name = m.ModuleName,
                Score = m.Score,
                PrevScore = prevScore,
                Trend = trend,
                Gap = gap,
                Priority = priority
            };
        })
        .ToList();

    // Build phased objectives
    var phases = options.MissionPhases;
    var pointsNeeded = targetScore - currentScore;
    var modulesPerPhase = (int)Math.Ceiling((double)moduleAnalysis.Count / phases);

    var phaseList = new List<(string name, string description, List<(string module, int targetGain, string action)> objectives)>();
    var phaseNames = new[] { "Quick Wins", "Core Hardening", "Excellence Push", "Deep Defense", "Final Sweep" };
    var phaseDescs = new[] {
        "Low-effort, high-impact improvements to build momentum",
        "Address critical gaps in weakest modules",
        "Push remaining modules toward target excellence",
        "Fortify edge cases and advanced configurations",
        "Final polish to reach mission target"
    };

    // Sort: declining+critical first (quick wins = modules close to next threshold)
    var sortedForPhasing = moduleAnalysis
        .OrderByDescending(m => m.Gap)
        .ThenBy(m => m.Trend == "declining" ? 0 : m.Trend == "stable" ? 1 : 2)
        .ToList();

    for (int p = 0; p < phases; p++)
    {
        var phaseModules = sortedForPhasing.Skip(p * modulesPerPhase).Take(modulesPerPhase).ToList();
        var objectives = phaseModules.Select(m =>
        {
            var gain = Math.Min(m.Gap, (int)Math.Ceiling((double)pointsNeeded / moduleAnalysis.Count) + 5);
            var action = m.Priority switch
            {
                "CRITICAL" => $"Remediate critical findings, establish baseline controls",
                "HIGH" => $"Fix high-severity issues, add monitoring",
                "MEDIUM" => $"Optimize configuration, address warnings",
                _ => $"Fine-tune settings, harden edge cases"
            };
            return (module: m.Name, targetGain: gain, action: action);
        }).ToList();
        phaseList.Add((phaseNames[p], phaseDescs[p], objectives));
    }

    // Estimated timeline
    var weeksPerPhase = Math.Max(1, options.MissionDays / (phases * 7));

    if (options.Json)
    {
        var report = new
        {
            command = "mission",
            codename,
            generated = DateTime.Now,
            currentScore,
            targetScore,
            pointsNeeded,
            analysisPeriod = new { days = options.MissionDays, from = earliest.Timestamp, to = latest.Timestamp },
            auditRuns = runs.Count,
            modules = moduleAnalysis.Select(m => new
            {
                name = m.Name,
                score = m.Score,
                previousScore = m.PrevScore,
                trend = m.Trend,
                gap = m.Gap,
                priority = m.Priority
            }),
            phases = phaseList.Select((ph, i) => new
            {
                phase = i + 1,
                name = ph.name,
                description = ph.description,
                weeksEstimate = weeksPerPhase,
                objectives = ph.objectives.Select(o => new
                {
                    module = o.module,
                    targetGain = o.targetGain,
                    action = o.action
                })
            }),
            recommendations = GenerateMissionRecommendations(moduleAnalysis.Select(m => (m.Name, m.Score, m.Trend, m.Priority)).ToList())
        };
        var jsonOptions = new JsonSerializerOptions { WriteIndented = true, Converters = { new JsonStringEnumConverter() } };
        WriteOutput(JsonSerializer.Serialize(report, jsonOptions), options.OutputFile);
    }
    else
    {
        // Header
        Console.WriteLine();
        Console.WriteLine("\x1b[1;36m╔══════════════════════════════════════════════════════════════╗\x1b[0m");
        Console.WriteLine($"\x1b[1;36m║\x1b[0m  \x1b[1;33m🎯 MISSION: {codename,-44}\x1b[0m  \x1b[1;36m║\x1b[0m");
        Console.WriteLine($"\x1b[1;36m║\x1b[0m  \x1b[90mSecurity Improvement Plan — Generated {DateTime.Now:yyyy-MM-dd}\x1b[0m   \x1b[1;36m║\x1b[0m");
        Console.WriteLine("\x1b[1;36m╚══════════════════════════════════════════════════════════════╝\x1b[0m");
        Console.WriteLine();

        // Score progress bar
        var barWidth = 40;
        var filled = (int)(currentScore / 100.0 * barWidth);
        var targetMark = (int)(targetScore / 100.0 * barWidth);
        var bar = new string('█', filled) + new string('░', barWidth - filled);
        var scoreColor = currentScore >= 80 ? "32" : currentScore >= 60 ? "33" : "31";
        Console.WriteLine($"  Current: \x1b[1;{scoreColor}m{currentScore}\x1b[0m / Target: \x1b[1;36m{targetScore}\x1b[0m  (+{pointsNeeded} points needed)");
        Console.WriteLine($"  [\x1b[{scoreColor}m{bar}\x1b[0m]");
        Console.WriteLine();

        // Module ranking table
        Console.WriteLine("\x1b[1m  MODULE ASSESSMENT\x1b[0m");
        Console.WriteLine("\x1b[90m  ─────────────────────────────────────────────────────────\x1b[0m");
        Console.WriteLine($"  {"Module",-22} {"Score",5}  {"Trend",-10} {"Gap",4}  Priority");
        Console.WriteLine($"  {new string('─', 22)} {new string('─', 5)}  {new string('─', 10)} {new string('─', 4)}  {new string('─', 8)}");
        foreach (var m in moduleAnalysis)
        {
            var trendIcon = m.Trend switch { "improving" => "\x1b[32m▲\x1b[0m", "declining" => "\x1b[31m▼\x1b[0m", _ => "\x1b[90m─\x1b[0m" };
            var prioColor = m.Priority switch { "CRITICAL" => "31", "HIGH" => "33", "MEDIUM" => "36", _ => "90" };
            Console.WriteLine($"  {m.Name,-22} {m.Score,5}  {trendIcon} {m.Trend,-8} {m.Gap,4}  \x1b[{prioColor}m{m.Priority}\x1b[0m");
        }
        Console.WriteLine();

        // Phased plan
        Console.WriteLine("\x1b[1m  MISSION PHASES\x1b[0m");
        Console.WriteLine("\x1b[90m  ─────────────────────────────────────────────────────────\x1b[0m");
        for (int i = 0; i < phaseList.Count; i++)
        {
            var ph = phaseList[i];
            var startWeek = i * weeksPerPhase + 1;
            var endWeek = (i + 1) * weeksPerPhase;
            Console.WriteLine($"\n  \x1b[1;33mPhase {i + 1}: {ph.name}\x1b[0m  \x1b[90m(Weeks {startWeek}-{endWeek})\x1b[0m");
            Console.WriteLine($"  \x1b[90m{ph.description}\x1b[0m");
            foreach (var obj in ph.objectives)
            {
                Console.WriteLine($"    • \x1b[1m{obj.module}\x1b[0m: {obj.action} \x1b[90m(+{obj.targetGain} pts)\x1b[0m");
            }
        }
        Console.WriteLine();

        // Recommendations
        var recs = GenerateMissionRecommendations(moduleAnalysis.Select(m => (m.Name, m.Score, m.Trend, m.Priority)).ToList());
        Console.WriteLine("\x1b[1m  PROACTIVE RECOMMENDATIONS\x1b[0m");
        Console.WriteLine("\x1b[90m  ─────────────────────────────────────────────────────────\x1b[0m");
        foreach (var rec in recs)
        {
            Console.WriteLine($"  💡 {rec}");
        }
        Console.WriteLine();

        // Summary
        Console.WriteLine($"  \x1b[90mEstimated timeline: {phases * weeksPerPhase} weeks | Audit runs analyzed: {runs.Count} | Period: {earliest.Timestamp:MMM dd} → {latest.Timestamp:MMM dd}\x1b[0m");
        Console.WriteLine();
    }

    return 0;
}

static List<string> GenerateMissionRecommendations(List<(string Name, int Score, string Trend, string Priority)> modules)
{
    var recs = new List<string>();

    var declining = modules.Where(m => m.Trend == "declining").ToList();
    if (declining.Any())
        recs.Add($"Urgent: {string.Join(", ", declining.Select(m => m.Name))} are declining — investigate root cause before further degradation");

    var critical = modules.Where(m => m.Priority == "CRITICAL").ToList();
    if (critical.Any())
        recs.Add($"Schedule dedicated remediation sprint for: {string.Join(", ", critical.Select(m => m.Name))}");

    if (modules.All(m => m.Score >= 70))
        recs.Add("All modules above 70 — focus on consistency and preventing regression");
    else
        recs.Add("Set up automated --watchdog alerts for modules below 70 to catch regressions early");

    if (modules.Count(m => m.Trend == "improving") > modules.Count / 2)
        recs.Add("Positive momentum detected — maintain current cadence and expand coverage");

    recs.Add("Run --patrol weekly to ensure autonomous checkpoint validation");
    recs.Add("Use --correlate to identify compound risks across improving modules");

    return recs;
}

// ── Immune System ────────────────────────────────────────────────────

static int HandleImmune(CliOptions options)
{
    using var history = new AuditHistoryService();
    history.EnsureDatabase();

    var runs = history.GetHistory(options.ImmuneDays);

    if (runs.Count == 0)
    {
        ConsoleFormatter.PrintWarning("No audit data found. Run --audit first to build immunity.");
        return 1;
    }

    var immune = new SecurityImmuneSystem();
    var report = immune.BuildImmuneProfile(runs, options.ImmuneShowExpired);

    if (options.Json)
    {
        var jsonOptions = new JsonSerializerOptions { WriteIndented = true, Converters = { new JsonStringEnumConverter() } };
        var json = JsonSerializer.Serialize(report, jsonOptions);
        WriteOutput(json, options.OutputFile);
        return 0;
    }

    ConsoleFormatter.PrintImmuneReport(report, options);
    return 0;
}

static async Task<int> HandleSwarm(CliOptions options)
{
    var (report, engine, elapsed) = await RunAuditAsync(options, suppressOutput: options.Quiet,
        bannerMessage: "Running audit for swarm analysis...");

    using var history = new AuditHistoryService();
    history.EnsureDatabase();
    var swarm = new SecuritySwarmIntelligence(history);
    var swarmReport = swarm.Analyze(report, options.SwarmDays);

    if (options.Json)
    {
        var jsonOptions = new JsonSerializerOptions { WriteIndented = true, Converters = { new JsonStringEnumConverter() } };
        var json = JsonSerializer.Serialize(swarmReport, jsonOptions);
        WriteOutput(json, options.OutputFile);
        return 0;
    }

    ConsoleFormatter.PrintSwarmReport(swarmReport, options);
    return 0;
}

// ── Nerve Center ──────────────────────────────────────────────────

static async Task<int> HandleNerve(CliOptions options)
{
    var (report, engine, elapsed) = await RunAuditAsync(options, suppressOutput: options.Quiet,
        bannerMessage: "Running audit for nerve center analysis...");

    using var history = new AuditHistoryService();
    history.EnsureDatabase();
    var nerve = new SecurityNerveCenter(history);
    var nerveReport = nerve.Analyze(report, options.NerveDays);

    if (options.Json)
    {
        var jsonOptions = new JsonSerializerOptions { WriteIndented = true, Converters = { new JsonStringEnumConverter() } };
        var json = JsonSerializer.Serialize(nerveReport, jsonOptions);
        WriteOutput(json, options.OutputFile);
        return 0;
    }

    ConsoleFormatter.PrintNerveCenter(nerveReport, options);
    return 0;
}

// ── Autopsy ──────────────────────────────────────────────────

static async Task<int> HandleAutopsy(CliOptions options)
{
    var (report, engine, elapsed) = await RunAuditAsync(options, suppressOutput: options.Quiet,
        bannerMessage: "Running audit for forensic autopsy...");

    using var history = new AuditHistoryService();
    history.EnsureDatabase();
    var autopsy = new SecurityAutopsyService(history);
    var autopsyReport = autopsy.Analyze(report, options.AutopsyDays, options.AutopsyModule);

    if (options.Json)
    {
        var jsonOptions = new JsonSerializerOptions { WriteIndented = true, Converters = { new JsonStringEnumConverter() } };
        var json = JsonSerializer.Serialize(autopsyReport, jsonOptions);
        WriteOutput(json, options.OutputFile);
        return 0;
    }

    ConsoleFormatter.PrintAutopsy(autopsyReport, options);
    return 0;
}

static int HandleWeather(CliOptions options)
{
    using var history = new AuditHistoryService();
    history.EnsureDatabase();

    var runs = history.GetHistory(options.WeatherDays);

    if (runs.Count < 2)
    {
        ConsoleFormatter.PrintWarning("Need at least 2 audit runs for weather report. Run --score or --audit first.");
        return 1;
    }

    var dataPoints = runs
        .OrderBy(r => r.Timestamp)
        .Select(r =>
        {
            var findings = r.Findings ?? [];
            var critical = findings.Count(f => string.Equals(f.Severity, "Critical", StringComparison.OrdinalIgnoreCase));
            var high = findings.Count(f => string.Equals(f.Severity, "High", StringComparison.OrdinalIgnoreCase));
            var medium = findings.Count(f => string.Equals(f.Severity, "Medium", StringComparison.OrdinalIgnoreCase));
            var low = findings.Count(f => string.Equals(f.Severity, "Low", StringComparison.OrdinalIgnoreCase));
            return (date: r.Timestamp, score: r.OverallScore, total: findings.Count, critical, high, medium, low);
        })
        .ToList();

    // Compute modules scanned for coverage
    var latestRun = runs.OrderByDescending(r => r.Timestamp).First();
    var modulesScanned = latestRun.ModuleScores?.Count ?? 0;
    var totalModules = 25; // approximate total audit modules
    var coveragePct = totalModules > 0 ? Math.Clamp((int)(100.0 * modulesScanned / totalModules), 0, 100) : 0;

    // Recurring findings (appear in > 50% of runs)
    var findingCounts = new Dictionary<string, int>();
    foreach (var r in runs)
        foreach (var f in r.Findings ?? [])
        {
            var key = f.Title ?? f.Description ?? "";
            findingCounts[key] = findingCounts.GetValueOrDefault(key) + 1;
        }
    var recurringCount = findingCounts.Count(kv => kv.Value > runs.Count / 2);
    var totalUniqueFindings = findingCounts.Count;
    var humidityPct = totalUniqueFindings > 0 ? Math.Clamp((int)(100.0 * recurringCount / totalUniqueFindings), 0, 100) : 0;

    if (options.Json)
    {
        var current = dataPoints[^1];
        var daySpan = (dataPoints[^1].date - dataPoints[0].date).TotalDays;
        var findingsPerDay = daySpan > 0 ? dataPoints.Sum(p => p.total) / daySpan : 0;
        var json = JsonSerializer.Serialize(new
        {
            command = "weather",
            period = new { days = options.WeatherDays, from = dataPoints[0].date, to = dataPoints[^1].date },
            current = new { score = current.score, findings = current.total, critical = current.critical, high = current.high, medium = current.medium, low = current.low },
            conditions = ConsoleFormatter.GetWeatherCondition(current.score),
            temperature = current.score,
            windSpeed = Math.Round(findingsPerDay, 1),
            humidity = humidityPct,
            coverage = coveragePct,
            uvIndex = current.critical
        }, new JsonSerializerOptions { WriteIndented = true, DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull });
        WriteOutput(json, options.OutputFile);
        return 0;
    }

    ConsoleFormatter.PrintWeather(dataPoints, coveragePct, humidityPct, options.WeatherExtended);
    return 0;
}

// 🎓 Mentor ─────────────────────────────────────────

static int HandleMentor(CliOptions options)
{
    using var history = new AuditHistoryService();
    history.EnsureDatabase();

    var runs = history.GetHistory(options.HistoryDays);
    if (runs.Count == 0)
    {
        ConsoleFormatter.PrintWarning("No audit history found. Run --audit or --score first to build history.");
        return 1;
    }

    // We need a current report — run a fresh audit
    var (report, engine, elapsed) = RunAuditAsync(options, suppressOutput: options.Quiet,
        bannerMessage: "Running audit for mentor analysis...").GetAwaiter().GetResult();

    var mentor = new SecurityMentorService(history);
    var mentorReport = mentor.Analyze(report, options.HistoryDays);

    if (options.Json)
    {
        var jsonOpts = new JsonSerializerOptions { WriteIndented = true, Converters = { new JsonStringEnumConverter() } };
        var json = JsonSerializer.Serialize(mentorReport, jsonOpts);
        OutputHelper.WriteOutput(json, options.OutputFile);
        return 0;
    }

    ConsoleFormatter.PrintMentor(mentorReport, options);
    return 0;
}

static int HandleProphecy(CliOptions options)
{
    using var history = new AuditHistoryService();
    history.EnsureDatabase();

    var runs = history.GetHistory(options.ProphecyDays);
    if (runs.Count < 3)
    {
        ConsoleFormatter.PrintWarning("Need at least 3 audit runs for prophecy. Run --audit or --score first to build history.");
        return 1;
    }

    var (report, engine, elapsed) = RunAuditAsync(options, suppressOutput: options.Quiet,
        bannerMessage: "Running audit for prophecy analysis...").GetAwaiter().GetResult();

    var svc = new SecurityProphecyService(history);
    var prophecy = svc.Predict(report, options.ProphecyDays, options.ProphecyForecastDays);

    if (options.Json)
    {
        var jsonOpts = new JsonSerializerOptions { WriteIndented = true, Converters = { new JsonStringEnumConverter() } };
        OutputHelper.WriteOutput(JsonSerializer.Serialize(prophecy, jsonOpts), options.OutputFile);
        return 0;
    }

    ConsoleFormatter.PrintProphecy(prophecy, options);
    return 0;
}

static int HandleRhythm(CliOptions options)
{
    using var history = new AuditHistoryService();
    history.EnsureDatabase();

    var runs = history.GetHistory(options.RhythmDays);
    if (runs.Count < 3)
    {
        ConsoleFormatter.PrintWarning("Need at least 3 audit runs for rhythm analysis. Run --audit or --score first to build history.");
        return 1;
    }

    var svc = new SecurityRhythmService(history);
    var rhythm = svc.Analyze(options.RhythmDays, options.RhythmGranularity);

    if (options.Json)
    {
        var jsonOpts = new JsonSerializerOptions { WriteIndented = true, Converters = { new JsonStringEnumConverter() } };
        OutputHelper.WriteOutput(JsonSerializer.Serialize(rhythm, jsonOpts), options.OutputFile);
        return 0;
    }

    ConsoleFormatter.PrintRhythm(rhythm, options);
    return 0;
}

// ── Security Negotiator ──────────────────────────────────────────────

static int HandleNegotiate(CliOptions options)
{
    using var history = new AuditHistoryService();
    history.EnsureDatabase();

    var runs = history.GetHistory(options.NegotiateDays);
    if (runs.Count < 2)
    {
        ConsoleFormatter.PrintWarning("Need at least 2 audit runs for negotiation analysis. Run --audit or --score first.");
        return 1;
    }

    var svc = new SecurityNegotiatorService(history);
    var result = svc.Negotiate(options.NegotiateDays, options.NegotiateStrategy ?? "balanced", options.NegotiatePhases);

    if (options.Json)
    {
        var jsonOpts = new JsonSerializerOptions { WriteIndented = true, Converters = { new JsonStringEnumConverter() } };
        OutputHelper.WriteOutput(JsonSerializer.Serialize(result, jsonOpts), options.OutputFile);
        return 0;
    }

    ConsoleFormatter.PrintNegotiation(result, options);
    return 0;
}

static int HandleCompass(CliOptions options)
{
    using var history = new AuditHistoryService();
    history.EnsureDatabase();

    var runs = history.GetHistory(options.CompassDays);
    if (runs.Count < 2)
    {
        ConsoleFormatter.PrintWarning("Need at least 2 audit runs for compass analysis. Run --audit or --score first.");
        return 1;
    }

    var svc = new SecurityCompassService(history);
    var result = svc.Analyze(options.CompassDays);

    if (options.Json)
    {
        var jsonOpts = new JsonSerializerOptions { WriteIndented = true, Converters = { new JsonStringEnumConverter() } };
        OutputHelper.WriteOutput(JsonSerializer.Serialize(result, jsonOpts), options.OutputFile);
        return 0;
    }

    ConsoleFormatter.PrintCompass(result, options);
    return 0;
}

static int HandleTopology(CliOptions options)
{
    using var history = new AuditHistoryService();
    history.EnsureDatabase();

    var runs = history.GetHistory(options.TopologyDays);
    if (runs.Count < 3)
    {
        ConsoleFormatter.PrintWarning("Need at least 3 audit runs for topology analysis. Run --audit or --score first.");
        return 1;
    }

    var svc = new SecurityTopologyService(history);
    var result = svc.Analyze(options.TopologyDays);

    if (options.Json)
    {
        var jsonOpts = new JsonSerializerOptions { WriteIndented = true, Converters = { new JsonStringEnumConverter() } };
        OutputHelper.WriteOutput(JsonSerializer.Serialize(result, jsonOpts), options.OutputFile);
        return 0;
    }

    ConsoleFormatter.PrintTopology(result, options);
    return 0;
}

static int HandleReplay(CliOptions options)
{
    using var history = new AuditHistoryService();
    history.EnsureDatabase();

    var svc = new SecurityReplayService(history);
    ReplayResult result;

    if (options.ReplayBisect)
    {
        result = svc.Bisect(options.ReplayDays, options.ReplayBisectPattern, options.ReplayBisectThreshold);
    }
    else if (options.ReplayDiff)
    {
        result = svc.Diff(options.ReplayDays, options.ReplayDiffFrom, options.ReplayDiffTo);
    }
    else
    {
        result = svc.Snapshot(options.ReplayDays, options.ReplayTarget);
    }

    if (options.Json)
    {
        var jsonOpts = new JsonSerializerOptions { WriteIndented = true, Converters = { new JsonStringEnumConverter() } };
        OutputHelper.WriteOutput(JsonSerializer.Serialize(result, jsonOpts), options.OutputFile);
        return 0;
    }

    ConsoleFormatter.PrintReplay(result, options);
    return 0;
}

static int HandleFlightRecorder(CliOptions options)
{
    using var history = new AuditHistoryService();
    history.EnsureDatabase();

    var svc = new SecurityFlightRecorderService(history);
    var result = svc.Record(options.FlightRecorderDays, options.FlightRecorderCapacity,
        options.FlightRecorderSeverityFilter, options.FlightRecorderModuleFilter,
        options.FlightRecorderCriticalOnly);

    if (options.Json)
    {
        var jsonOpts = new JsonSerializerOptions { WriteIndented = true, Converters = { new JsonStringEnumConverter() } };
        OutputHelper.WriteOutput(JsonSerializer.Serialize(result, jsonOpts), options.OutputFile);
        return 0;
    }

    ConsoleFormatter.PrintFlightRecorder(result, options);
    return 0;
}

static int HandleShadow(CliOptions options)
{
    var svc = new ShadowItDetectorService();
    var result = svc.Detect();

    if (options.Json)
    {
        var jsonOpts = new JsonSerializerOptions { WriteIndented = true, Converters = { new JsonStringEnumConverter() } };
        OutputHelper.WriteOutput(JsonSerializer.Serialize(result, jsonOpts), options.OutputFile);
        return 0;
    }

    ConsoleFormatter.PrintShadowIt(result, options);
    return 0;
}

static int HandleVitals(CliOptions options)
{
    using var svc = new VitalSignsService();
    var result = svc.Assess(options.HistoryDays);

    if (options.Json)
    {
        var jsonOpts = new JsonSerializerOptions { WriteIndented = true, Converters = { new JsonStringEnumConverter() } };
        OutputHelper.WriteOutput(JsonSerializer.Serialize(result, jsonOpts), options.OutputFile);
        return 0;
    }

    ConsoleFormatter.PrintVitals(result);
    return 0;
}

static int HandleWarGame(CliOptions options)
{
    using var svc = new SecurityWarGameService();

    if (options.WarGameListScenarios)
    {
        var scenarios = svc.ListScenarios();
        if (options.Json)
        {
            var jsonOpts = new JsonSerializerOptions { WriteIndented = true };
            OutputHelper.WriteOutput(JsonSerializer.Serialize(scenarios, jsonOpts), options.OutputFile);
        }
        else
        {
            ConsoleFormatter.PrintWarGameScenarios(scenarios);
        }
        return 0;
    }

    var result = svc.Simulate(options.HistoryDays, options.WarGameRounds, options.WarGameScenario);

    if (options.Json)
    {
        var jsonOpts = new JsonSerializerOptions { WriteIndented = true };
        OutputHelper.WriteOutput(JsonSerializer.Serialize(result, jsonOpts), options.OutputFile);
        return 0;
    }

    ConsoleFormatter.PrintWarGame(result);
    return 0;
}

static int HandleCanary(CliOptions options)
{
    var svc = new SecurityCanaryService();
    var result = svc.Analyze();

    if (options.Json)
    {
        var jsonOpts = new JsonSerializerOptions { WriteIndented = true, Converters = { new JsonStringEnumConverter() } };
        OutputHelper.WriteOutput(JsonSerializer.Serialize(result, jsonOpts), options.OutputFile);
        return 0;
    }

    ConsoleFormatter.PrintCanary(result, options);
    return 0;
}

static async Task<int> HandleHunt(CliOptions options)
{
    var engine = new AuditEngine();
    var progress = options.Quiet || options.Json
        ? null
        : new Progress<(string module, int current, int total)>(p =>
            ConsoleFormatter.PrintProgress(p.module, p.current, p.total));
    var report = await engine.RunFullAuditAsync(progress);
    var history = new AuditHistoryService();
    var huntService = new ThreatHuntService(history);
    var huntReport = huntService.Hunt(report, options.HuntDays);

    if (options.Json)
    {
        var jsonOpts = new JsonSerializerOptions { WriteIndented = true, Converters = { new JsonStringEnumConverter() } };
        OutputHelper.WriteOutput(JsonSerializer.Serialize(huntReport, jsonOpts), options.OutputFile);
        return 0;
    }

    ConsoleFormatter.PrintHunt(huntReport, options);
    return huntReport.ConfirmedThreats > 0 ? 1 : 0;
}

// ── Lineage ────────────────────────────────────────────────────────

static async Task<int> HandleLineage(CliOptions options)
{
    var module = new WinSentinel.Core.Audits.ProcessLineageAudit();

    if (!options.Quiet && !options.Json)
    {
        Console.ForegroundColor = ConsoleColor.Cyan;
        Console.WriteLine();
        Console.WriteLine("  ╔══════════════════════════════════════════════════════╗");
        Console.WriteLine("  ║       🧬 WinSentinel — Process Lineage Audit        ║");
        Console.WriteLine("  ╚══════════════════════════════════════════════════════╝");
        Console.ResetColor();
        Console.WriteLine();
        Console.WriteLine("  Analyzing parent-child process relationships...");
        Console.WriteLine();
    }

    var result = await module.RunAuditAsync();

    if (options.Json)
    {
        var jsonOpts = new JsonSerializerOptions { WriteIndented = true, Converters = { new JsonStringEnumConverter() } };
        OutputHelper.WriteOutput(JsonSerializer.Serialize(result, jsonOpts), options.OutputFile);
        return 0;
    }

    ConsoleFormatter.PrintLineage(result, options);
    return result.Findings.Any(f => f.Severity == WinSentinel.Core.Models.Severity.Critical) ? 1 : 0;
}

// ── Beacon Detection ────────────────────────────────────────────────

static int HandleBeacon(CliOptions options)
{
    var service = new BeaconDetectionService();
    var report = service.AnalyzeCurrentConnections();

    if (options.Json)
    {
        var jsonOpts = new JsonSerializerOptions { WriteIndented = true, Converters = { new JsonStringEnumConverter() } };
        OutputHelper.WriteOutput(JsonSerializer.Serialize(report, jsonOpts), options.OutputFile);
        return 0;
    }

    ConsoleFormatter.PrintBeacon(report, options);
    return report.HighConfidenceBeacons > 0 ? 1 : 0;
}

static int HandleRegression(CliOptions options)
{
    using var history = new AuditHistoryService();
    history.EnsureDatabase();

    var runs = history.GetHistory(options.RegressionDays);
    if (runs.Count < 3)
    {
        ConsoleFormatter.PrintWarning("Need at least 3 audit runs for regression analysis. Run --audit or --score first to build history.");
        return 1;
    }

    var svc = new RegressionPredictorService(history);
    var report = svc.Analyze(options.RegressionDays, options.RegressionModuleFilter, options.RegressionTop);

    if (options.Json)
    {
        var jsonOpts = new JsonSerializerOptions { WriteIndented = true, Converters = { new JsonStringEnumConverter() } };
        OutputHelper.WriteOutput(JsonSerializer.Serialize(report, jsonOpts), options.OutputFile);
        return 0;
    }

    ConsoleFormatter.PrintRegression(report, options);
    return report.RegressionScore >= 75 ? 2 : report.RegressionScore >= 50 ? 1 : 0;
}

// 🧬 Threat DNA Profiler

static int HandleThreatDna(CliOptions options)
{
    using var history = new AuditHistoryService();
    history.EnsureDatabase();

    var runs = history.GetHistory(options.ThreatDnaDays);
    if (runs.Count < 1)
    {
        ConsoleFormatter.PrintWarning("No audit history found. Run --audit or --score first to build history.");
        return 1;
    }

    var svc = new ThreatDnaProfilerService(history);
    var report = svc.GenerateProfile(options.ThreatDnaDays, options.ThreatDnaTop);

    if (options.Json)
    {
        var jsonOpts = new JsonSerializerOptions { WriteIndented = true, Converters = { new JsonStringEnumConverter() } };
        OutputHelper.WriteOutput(JsonSerializer.Serialize(report, jsonOpts), options.OutputFile);
        return 0;
    }

    ConsoleFormatter.PrintThreatDna(report, options);
    return report.OverallResilienceScore < 40 ? 2 : report.OverallResilienceScore < 70 ? 1 : 0;
}

static async Task<int> HandleKillChain(CliOptions options)
{
    var (report, engine, elapsed) = await RunAuditAsync(options, suppressOutput: options.Quiet,
        bannerMessage: "Running audit for kill chain reconstruction...");

    var findings = report.Results.SelectMany(r => r.Findings).ToList();
    if (findings.Count == 0)
    {
        ConsoleFormatter.PrintWarning("No findings to analyze. System appears clean.");
        return 0;
    }

    var svc = new KillChainReconstructorService();
    var killChainReport = svc.Reconstruct(findings);

    if (options.Json)
    {
        var jsonOpts = new JsonSerializerOptions { WriteIndented = true, Converters = { new JsonStringEnumConverter() } };
        OutputHelper.WriteOutput(JsonSerializer.Serialize(killChainReport, jsonOpts), options.OutputFile);
        return 0;
    }

    ConsoleFormatter.PrintKillChain(killChainReport);

    return killChainReport.ThreatLevel switch
    {
        "Critical" => 3,
        "High" => 2,
        "Moderate" => 1,
        _ => 0
    };
}

// ── Insider Threat ───────────────────────────────────────────────────

static async Task<int> HandleInsiderThreat(CliOptions options)
{
    var (report, engine, elapsed) = await RunAuditAsync(options, suppressOutput: options.Quiet,
        bannerMessage: "Running audit for insider threat behavioral profiling...");

    var history = new AuditHistoryService();
    var profiler = new InsiderThreatProfiler(history);
    var insiderReport = profiler.Profile(report, options.HistoryDays);

    if (options.Json)
    {
        var jsonOpts = new JsonSerializerOptions { WriteIndented = true, Converters = { new JsonStringEnumConverter() } };
        OutputHelper.WriteOutput(JsonSerializer.Serialize(insiderReport, jsonOpts), options.OutputFile);
        return 0;
    }

    ConsoleFormatter.PrintInsiderThreat(insiderReport);

    return insiderReport.RiskTier switch
    {
        "Critical" => 3,
        "High" => 2,
        "Elevated" => 1,
        _ => 0
    };
}

static async Task<int> HandleMomentum(CliOptions options)
{
    var (report, engine, elapsed) = await RunAuditAsync(options, suppressOutput: options.Quiet,
        bannerMessage: "Running audit for posture momentum analysis...");

    var history = new AuditHistoryService();
    var analyzer = new PostureMomentumAnalyzer(history);
    var momentumReport = analyzer.Analyze(report, options.HistoryDays);

    if (options.Json)
    {
        var jsonOpts = new JsonSerializerOptions { WriteIndented = true, Converters = { new JsonStringEnumConverter() } };
        OutputHelper.WriteOutput(JsonSerializer.Serialize(momentumReport, jsonOpts), options.OutputFile);
        return 0;
    }

    ConsoleFormatter.PrintMomentum(momentumReport);

    return momentumReport.Phase switch
    {
        MomentumPhase.FreeFall => 3,
        MomentumPhase.Regressing => 2,
        MomentumPhase.FalsePlateau => 1,
        _ => 0
    };
}

static async Task<int> HandleLateralMovement(CliOptions options)
{
    var (report, engine, elapsed) = await RunAuditAsync(options, suppressOutput: options.Quiet,
        bannerMessage: "Running audit for lateral movement detection...");

    var history = new AuditHistoryService();
    var detector = new LateralMovementDetector(history);
    var lmReport = detector.Detect(report, options.LateralMovementDays);

    if (options.Json)
    {
        var jsonOpts = new JsonSerializerOptions { WriteIndented = true, Converters = { new JsonStringEnumConverter() } };
        OutputHelper.WriteOutput(JsonSerializer.Serialize(lmReport, jsonOpts), options.OutputFile);
        return 0;
    }

    ConsoleFormatter.PrintLateralMovement(lmReport, options);

    return lmReport.ThreatScore switch
    {
        >= 70 => 2,
        >= 40 => 1,
        _ => 0
    };
}

// ── Privilege Escalation ─────────────────────────────────────────────

static async Task<int> HandlePrivEsc(CliOptions options)
{
    var (report, engine, elapsed) = await RunAuditAsync(options, suppressOutput: options.Quiet,
        bannerMessage: "Running audit for privilege escalation detection...");

    var history = new AuditHistoryService();
    var detector = new PrivilegeEscalationDetector(history);
    var pescReport = detector.Detect(report, options.PrivEscDays);

    if (options.Json)
    {
        var jsonOpts = new JsonSerializerOptions { WriteIndented = true, Converters = { new JsonStringEnumConverter() } };
        OutputHelper.WriteOutput(JsonSerializer.Serialize(pescReport, jsonOpts), options.OutputFile);
        return 0;
    }

    ConsoleFormatter.PrintPrivEscReport(pescReport, options.PrivEscFormat);

    return pescReport.ThreatScore switch
    {
        >= 70 => 2,
        >= 40 => 1,
        _ => 0
    };
}

static async Task<int> HandleDecay(CliOptions options)
{
    var (report, engine, elapsed) = await RunAuditAsync(options, suppressOutput: options.Quiet,
        bannerMessage: "Running audit for security decay prediction...");

    var predictor = new SecurityDecayPredictor();
    var decayReport = predictor.Predict(report);

    if (options.Json)
    {
        var jsonOpts = new JsonSerializerOptions { WriteIndented = true, Converters = { new JsonStringEnumConverter() } };
        OutputHelper.WriteOutput(JsonSerializer.Serialize(decayReport, jsonOpts), options.OutputFile);
        return 0;
    }

    ConsoleFormatter.PrintDecay(decayReport);

    return decayReport.HealthScore switch
    {
        <= 30 => 2,
        <= 60 => 1,
        _ => 0
    };
}

static async Task<int> HandlePersist(CliOptions options)
{
    var (report, engine, elapsed) = await RunAuditAsync(options, suppressOutput: options.Quiet,
        bannerMessage: "Running audit for persistence mechanism scanning...");

    var history = new AuditHistoryService();
    var scanner = new PersistenceMechScanner(history);
    var persistReport = scanner.Scan(report, options.PersistDays);

    if (options.Json)
    {
        var jsonOpts = new JsonSerializerOptions { WriteIndented = true, Converters = { new JsonStringEnumConverter() } };
        OutputHelper.WriteOutput(JsonSerializer.Serialize(persistReport, jsonOpts), options.OutputFile);
        return 0;
    }

    ConsoleFormatter.PrintPersistMechReport(persistReport, options.PersistFormat);

    return persistReport.ThreatScore switch
    {
        >= 70 => 2,
        >= 40 => 1,
        _ => 0
    };
}

static async Task<int> HandleEvasion(CliOptions options)
{
    var (report, engine, elapsed) = await RunAuditAsync(options, suppressOutput: options.Quiet,
        bannerMessage: "Running audit for defense evasion detection...");

    var history = new AuditHistoryService();
    var detector = new DefenseEvasionDetector(history);
    var evasionReport = detector.Detect(report, options.EvasionDays);

    if (options.Json)
    {
        var jsonOpts = new JsonSerializerOptions { WriteIndented = true, Converters = { new JsonStringEnumConverter() } };
        OutputHelper.WriteOutput(JsonSerializer.Serialize(evasionReport, jsonOpts), options.OutputFile);
        return 0;
    }

    ConsoleFormatter.PrintEvasionReport(evasionReport, options.EvasionFormat);

    return evasionReport.ThreatScore switch
    {
        >= 70 => 2,
        >= 40 => 1,
        _ => 0
    };
}

// 📤 Data Exfiltration ════════════════════════════════════════════════════════

static async Task<int> HandleExfil(CliOptions options)
{
    var (report, engine, elapsed) = await RunAuditAsync(options, suppressOutput: options.Quiet,
        bannerMessage: "Running audit for data exfiltration detection...");

    var history = new AuditHistoryService();
    var detector = new DataExfiltrationDetector(history);
    var exfilReport = detector.Detect(report, options.ExfilDays);

    if (options.Json)
    {
        var jsonOpts = new JsonSerializerOptions { WriteIndented = true, Converters = { new JsonStringEnumConverter() } };
        OutputHelper.WriteOutput(JsonSerializer.Serialize(exfilReport, jsonOpts), options.OutputFile);
        return 0;
    }

    ConsoleFormatter.PrintExfiltration(exfilReport, options);

    return exfilReport.ThreatScore switch
    {
        >= 70 => 2,
        >= 40 => 1,
        _ => 0
    };
}

static async Task<int> HandleCredAccess(CliOptions options)
{
    var (report, engine, elapsed) = await RunAuditAsync(options, suppressOutput: options.Quiet,
        bannerMessage: "Running audit for credential access detection...");

    var history = new AuditHistoryService();
    var detector = new CredentialAccessDetector(history);
    var caReport = detector.Detect(report, options.CredAccessDays);

    if (options.Json)
    {
        var jsonOpts = new JsonSerializerOptions { WriteIndented = true, Converters = { new JsonStringEnumConverter() } };
        OutputHelper.WriteOutput(JsonSerializer.Serialize(caReport, jsonOpts), options.OutputFile);
        return 0;
    }

    ConsoleFormatter.PrintCredentialAccessReport(caReport, options.CredAccessFormat);

    return caReport.ThreatScore switch
    {
        >= 70 => 2,
        >= 40 => 1,
        _ => 0
    };
}

static async Task<int> HandleInitialAccess(CliOptions options)
{
    var (report, engine, elapsed) = await RunAuditAsync(options, suppressOutput: options.Quiet,
        bannerMessage: "Running audit for initial access detection...");

    var history = new AuditHistoryService();
    var detector = new InitialAccessDetector(history);
    var iaReport = detector.Detect(report, options.InitialAccessDays);

    if (options.Json)
    {
        var jsonOpts = new JsonSerializerOptions { WriteIndented = true, Converters = { new JsonStringEnumConverter() } };
        OutputHelper.WriteOutput(JsonSerializer.Serialize(iaReport, jsonOpts), options.OutputFile);
        return 0;
    }

    ConsoleFormatter.PrintInitialAccessReport(iaReport, options.InitialAccessFormat);

    return iaReport.ThreatScore switch
    {
        >= 70 => 2,
        >= 40 => 1,
        _ => 0
    };
}

static async Task<int> HandleDiscovery(CliOptions options)
{
    var (report, engine, elapsed) = await RunAuditAsync(options, suppressOutput: options.Quiet,
        bannerMessage: "Running audit for discovery detection...");

    var history = new AuditHistoryService();
    var detector = new DiscoveryDetector(history);
    var discReport = detector.Detect(report, options.DiscoveryDays);

    if (options.Json)
    {
        var jsonOpts = new JsonSerializerOptions { WriteIndented = true, Converters = { new JsonStringEnumConverter() } };
        OutputHelper.WriteOutput(JsonSerializer.Serialize(discReport, jsonOpts), options.OutputFile);
        return 0;
    }

    ConsoleFormatter.PrintDiscoveryReport(discReport, options.DiscoveryFormat);

    return discReport.ThreatScore switch
    {
        >= 70 => 2,
        >= 40 => 1,
        _ => 0
    };
}

static async Task<int> HandleExecution(CliOptions options)
{
    var (report, engine, elapsed) = await RunAuditAsync(options, suppressOutput: options.Quiet,
        bannerMessage: "Running audit for execution detection...");

    var history = new AuditHistoryService();
    var detector = new ExecutionDetector(history);
    var execReport = detector.Detect(report, options.ExecutionDays);

    if (options.Json)
    {
        var jsonOpts = new JsonSerializerOptions { WriteIndented = true, Converters = { new JsonStringEnumConverter() } };
        OutputHelper.WriteOutput(JsonSerializer.Serialize(execReport, jsonOpts), options.OutputFile);
        return 0;
    }

    ConsoleFormatter.PrintExecutionReport(execReport, options.ExecutionFormat);

    return execReport.ThreatScore switch
    {
        >= 70 => 2,
        >= 40 => 1,
        _ => 0
    };
}

static async Task<int> HandleC2(CliOptions options)
{
    var (report, engine, elapsed) = await RunAuditAsync(options, suppressOutput: options.Quiet,
        bannerMessage: "Running audit for C2 detection...");

    var history = new AuditHistoryService();
    var detector = new CommandControlDetector(history);
    var c2Report = detector.Detect(report, options.C2Days);

    if (options.Json)
    {
        var jsonOpts = new JsonSerializerOptions { WriteIndented = true, Converters = { new JsonStringEnumConverter() } };
        OutputHelper.WriteOutput(JsonSerializer.Serialize(c2Report, jsonOpts), options.OutputFile);
        return 0;
    }

    ConsoleFormatter.PrintC2Report(c2Report, options.C2Format);

    return c2Report.ThreatScore switch
    {
        >= 70 => 2,
        >= 40 => 1,
        _ => 0
    };
}

// ===== Impact Detection =====

static async Task<int> HandleImpact(CliOptions options)
{
    var (report, engine, elapsed) = await RunAuditAsync(options, suppressOutput: options.Quiet,
        bannerMessage: "Running audit for impact detection...");

    var history = new AuditHistoryService();
    var detector = new ImpactDetector(history);
    var impactReport = detector.Detect(report, options.ImpactDays);

    if (options.Json)
    {
        var jsonOpts = new JsonSerializerOptions { WriteIndented = true, Converters = { new JsonStringEnumConverter() } };
        OutputHelper.WriteOutput(JsonSerializer.Serialize(impactReport, jsonOpts), options.OutputFile);
        return 0;
    }

    ConsoleFormatter.PrintImpactReport(impactReport, options.ImpactFormat);

    return impactReport.ThreatScore switch
    {
        >= 70 => 2,
        >= 40 => 1,
        _ => 0
    };
}

static async Task<int> HandleCollection(CliOptions options)
{
    var (report, engine, elapsed) = await RunAuditAsync(options, suppressOutput: options.Quiet,
        bannerMessage: "Running audit for collection activity detection...");

    var history = new AuditHistoryService();
    var detector = new CollectionDetector(history);
    var collectionReport = detector.Detect(report, options.CollectionDays);

    if (options.Json)
    {
        var jsonOpts = new JsonSerializerOptions { WriteIndented = true, Converters = { new JsonStringEnumConverter() } };
        OutputHelper.WriteOutput(JsonSerializer.Serialize(collectionReport, jsonOpts), options.OutputFile);
        return 0;
    }

    ConsoleFormatter.PrintCollection(collectionReport, options);

    return collectionReport.ThreatScore switch
    {
        >= 70 => 2,
        >= 40 => 1,
        _ => 0
    };
}

static int HandleTelemetry(CliOptions options)
{
    var svc = new WinSentinel.Core.Services.TelemetryService();
    switch (options.TelemetryAction)
    {
        case TelemetryAction.Enable:
            svc.Enable();
            Console.ForegroundColor = ConsoleColor.Green;
            Console.WriteLine("  \u2713 Telemetry enabled (anonymous crash reports only)");
            Console.ResetColor();
            Console.WriteLine($"    Install ID: {svc.InstallId}");
            Console.WriteLine("    No PII is collected. Disable anytime: winsentinel telemetry disable");
            return 0;

        case TelemetryAction.Disable:
            svc.Disable();
            Console.ForegroundColor = ConsoleColor.Yellow;
            Console.WriteLine("  \u2713 Telemetry disabled");
            Console.ResetColor();
            return 0;

        case TelemetryAction.Status:
            var status = svc.GetStatus();
            Console.ForegroundColor = ConsoleColor.Cyan;
            Console.WriteLine("  \U0001f6e1\ufe0f  WinSentinel Telemetry");
            Console.ResetColor();
            Console.WriteLine();
            Console.Write("    Status:   ");
            if (status.Enabled)
            {
                Console.ForegroundColor = ConsoleColor.Green;
                Console.WriteLine("ENABLED");
            }
            else
            {
                Console.ForegroundColor = ConsoleColor.DarkGray;
                Console.WriteLine("DISABLED");
            }
            Console.ResetColor();
            Console.WriteLine($"    ID:       {status.InstallId}");
            Console.WriteLine($"    Endpoint: {status.Endpoint}");
            Console.WriteLine($"    Config:   {status.ConfigPath}");
            Console.WriteLine();
            Console.ForegroundColor = ConsoleColor.DarkGray;
            Console.WriteLine("    Data sent: CLI version, OS build, command name, exception type.");
            Console.WriteLine("    NOT sent:  usernames, paths, findings, license keys, IPs.");
            Console.ResetColor();
            return 0;

        default:
            Console.WriteLine("  Usage: winsentinel telemetry <enable|disable|status>");
            Console.WriteLine();
            Console.WriteLine("  Commands:");
            Console.WriteLine("    enable   Opt in to anonymous crash/error reporting");
            Console.WriteLine("    disable  Opt out (default)");
            Console.WriteLine("    status   Show current telemetry configuration");
            return 0;
    }
}

// ── Badge Generator ──────────────────────────────────────────────────────────

static async Task<int> HandleBadge(CliOptions options)
{
    var (report, engine, elapsed) = await RunAuditAsync(options, suppressOutput: true,
        bannerMessage: "Running audit to generate badge...");

    var generator = new BadgeGenerator();
    var style = (options.BadgeStyle ?? "flat") switch
    {
        "flat-square" => BadgeGenerator.BadgeStyle.FlatSquare,
        "for-the-badge" => BadgeGenerator.BadgeStyle.ForTheBadge,
        _ => BadgeGenerator.BadgeStyle.Flat
    };

    string svg;
    string defaultFilename;

    switch (options.BadgeAction)
    {
        case BadgeAction.Grade:
            svg = generator.GenerateGradeBadge(report, style);
            defaultFilename = "winsentinel-grade.svg";
            break;

        case BadgeAction.Findings:
            svg = generator.GenerateFindingsBadge(report, style);
            defaultFilename = "winsentinel-findings.svg";
            break;

        case BadgeAction.Module:
            {
                var moduleName = options.ModulesFilter;
                if (string.IsNullOrWhiteSpace(moduleName))
                {
                    Console.ForegroundColor = ConsoleColor.Red;
                    Console.WriteLine("  Error: --badge module requires --modules <name> to specify which module.");
                    Console.ResetColor();
                    Console.WriteLine("  Example: winsentinel --badge module --modules firewall");
                    return 1;
                }
                var moduleResult = report.Results.FirstOrDefault(
                    r => r.ModuleName.Equals(moduleName, StringComparison.OrdinalIgnoreCase)
                      || r.Category.Equals(moduleName, StringComparison.OrdinalIgnoreCase));
                if (moduleResult == null)
                {
                    Console.ForegroundColor = ConsoleColor.Red;
                    Console.WriteLine($"  Error: Module '{moduleName}' not found in audit results.");
                    Console.ResetColor();
                    Console.WriteLine("  Available modules:");
                    foreach (var r in report.Results.OrderBy(r => r.Category))
                        Console.WriteLine($"    - {r.Category} ({r.ModuleName})");
                    return 1;
                }
                svg = generator.GenerateModuleBadge(moduleResult, style);
                defaultFilename = $"winsentinel-{moduleName.ToLowerInvariant()}.svg";
                break;
            }

        case BadgeAction.All:
            svg = generator.GenerateAllModuleBadges(report, style);
            defaultFilename = "winsentinel-modules.svg";
            break;

        case BadgeAction.Score:
        default:
            svg = generator.GenerateScoreBadge(report, style);
            defaultFilename = "winsentinel-score.svg";
            break;
    }

    // Output to file or stdout
    var outputFile = options.OutputFile ?? defaultFilename;

    if (options.Quiet)
    {
        // Just write SVG to stdout for piping
        Console.Write(svg);
        return 0;
    }

    generator.SaveBadge(outputFile, svg);
    var fullPath = Path.GetFullPath(outputFile);

    Console.WriteLine();
    Console.ForegroundColor = ConsoleColor.Cyan;
    Console.WriteLine("  \U0001f3c5 Badge Generated");
    Console.ResetColor();
    Console.WriteLine();
    Console.Write("    Type:   ");
    Console.ForegroundColor = ConsoleColor.White;
    Console.WriteLine(options.BadgeAction.ToString().ToLowerInvariant());
    Console.ResetColor();
    Console.Write("    Style:  ");
    Console.ForegroundColor = ConsoleColor.White;
    Console.WriteLine(options.BadgeStyle ?? "flat");
    Console.ResetColor();
    Console.Write("    Score:  ");
    var scoreColor = report.SecurityScore >= 80 ? ConsoleColor.Green
                   : report.SecurityScore >= 60 ? ConsoleColor.Yellow
                   : ConsoleColor.Red;
    Console.ForegroundColor = scoreColor;
    Console.WriteLine($"{report.SecurityScore}/100 ({SecurityScorer.GetGrade(report.SecurityScore)})");
    Console.ResetColor();
    Console.Write("    Saved:  ");
    Console.ForegroundColor = ConsoleColor.Green;
    Console.WriteLine(fullPath);
    Console.ResetColor();
    Console.WriteLine();

    // Print markdown embed suggestion
    Console.ForegroundColor = ConsoleColor.DarkGray;
    Console.WriteLine("    Embed in README.md:");
    Console.ResetColor();
    Console.ForegroundColor = ConsoleColor.White;
    Console.WriteLine($"    ![WinSentinel Security Score](./{Path.GetFileName(outputFile)})");
    Console.ResetColor();
    Console.WriteLine();

    return 0;
}

record CorrelationRule(
    string Name,
    string[] ModulePatterns,
    string[] FindingKeywords,
    string CompoundRisk,
    string Narrative,
    string Action);

