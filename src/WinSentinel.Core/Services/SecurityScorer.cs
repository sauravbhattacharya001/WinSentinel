using WinSentinel.Core.Models;

namespace WinSentinel.Core.Services;

/// <summary>
/// Calculates security score from audit results.
/// </summary>
public static class SecurityScorer
{
    private const int MaxScore = 100;
    private const int CriticalPenalty = 20;
    private const int WarningPenalty = 5;
    // Info and Pass findings do NOT deduct points

    /// <summary>
    /// Calculate overall security score (0-100) as weighted average of module scores.
    /// Fail-closed: a report with no results checked nothing, so it
    /// scores 0 — never a perfect 100. Unknown is not all-clear.
    /// </summary>
    public static int CalculateScore(SecurityReport report)
    {
        if (report.Results.Count == 0) return 0;

        // Average all module scores for overall score
        double avg = report.Results.Average(r => (double)CalculateCategoryScore(r));
        return (int)Math.Round(avg);
    }

    /// <summary>
    /// Calculate score for a single category.
    /// Only Critical and Warning findings deduct points. Info/Pass are informational only.
    /// A module that failed to run (<see cref="AuditResult.Success"/>
    /// is false) scores 0: it produced no findings because it never
    /// checked, and a check that never happened must not read as a
    /// perfect pass. Before this, every module throwing — broken
    /// WMI, locked-down host — averaged to 100, Grade A, and was
    /// saved to history as a perfect scan.
    /// </summary>
    public static int CalculateCategoryScore(AuditResult result)
    {
        if (!result.Success) return 0;

        int deductions = 0;

        foreach (var finding in result.Findings)
        {
            deductions += finding.Severity switch
            {
                Severity.Critical => CriticalPenalty,
                Severity.Warning => WarningPenalty,
                _ => 0  // Info and Pass don't penalize
            };
        }

        return Math.Max(0, MaxScore - deductions);
    }

    /// <summary>
    /// Get a grade letter from a score.
    /// </summary>
    public static string GetGrade(int score) => score switch
    {
        >= 90 => "A",
        >= 80 => "B",
        >= 70 => "C",
        >= 60 => "D",
        _ => "F"
    };

    /// <summary>
    /// Get a color string for the score.
    /// </summary>
    public static string GetScoreColor(int score) => score switch
    {
        >= 80 => "#4CAF50", // Green
        >= 60 => "#FFC107", // Yellow
        >= 40 => "#FF9800", // Orange
        _ => "#F44336"      // Red
    };
}
