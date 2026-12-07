using WinSentinel.Core.Models;
using WinSentinel.Core.Services;

namespace WinSentinel.Tests.Services;

public class StartupManagerTests
{
    [Fact]
    public void IsRegistered_ReturnsBoolean()
    {
        // Just verify it doesn't throw
        var result = StartupManager.IsRegistered();
        Assert.IsType<bool>(result);
    }

    [Fact]
    public void Register_And_Unregister_WorksRoundTrip()
    {
        // Use a fake path to avoid registering the actual app
        var testExePath = @"C:\NonExistent\WinSentinel.exe";

        try
        {
            // Register
            var registered = StartupManager.Register(testExePath);
            Assert.True(registered);
            Assert.True(StartupManager.IsRegistered());

            // Unregister
            var unregistered = StartupManager.Unregister();
            Assert.True(unregistered);
            Assert.False(StartupManager.IsRegistered());
        }
        finally
        {
            // Cleanup: ensure we remove the test entry
            StartupManager.Unregister();
        }
    }

    [Fact]
    public void SetStartup_EnableAndDisable()
    {
        var testExePath = @"C:\NonExistent\WinSentinel.exe";

        try
        {
            // Enable
            var result = StartupManager.SetStartup(true, testExePath);
            Assert.True(result);
            Assert.True(StartupManager.IsRegistered());

            // Disable
            result = StartupManager.SetStartup(false);
            Assert.True(result);
            Assert.False(StartupManager.IsRegistered());
        }
        finally
        {
            StartupManager.Unregister();
        }
    }

    [Fact]
    public void Unregister_WhenNotRegistered_Succeeds()
    {
        // Ensure not registered
        StartupManager.Unregister();

        // Unregister again — should succeed silently
        var result = StartupManager.Unregister();
        Assert.True(result);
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
        // An empty exe path makes Register fail without touching the registry,
        // so the authoritative state must be whatever the registry already holds.
        var before = StartupManager.IsRegistered();

        var applied = StartupManager.SetStartup(true, string.Empty);
        Assert.False(applied);

        var outcome = StartupManager.ResolveStartupToggle(true, applied, StartupManager.IsRegistered());
        Assert.False(outcome.Succeeded);
        Assert.Equal(before, outcome.IsRegistered);
    }
}
