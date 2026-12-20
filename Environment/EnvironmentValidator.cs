using System.Security.Principal;
using CapabilityEvaluator.Models;

namespace CapabilityEvaluator.Environment;

public sealed class EnvironmentValidator
{
    private readonly WindowsEnvironmentChecker windowsChecker = new();
    private readonly ChromeEnvironmentChecker chromeChecker = new();

    public EnvironmentReport Validate()
    {
        var checks = new List<EnvironmentCheck>();

        var windowsChecks = windowsChecker.Check();
        checks.AddRange(windowsChecks);

        var chromeResult = chromeChecker.Check();
        checks.AddRange(chromeResult.Checks);

        string identityName = "Unknown";
        string userSid = "Unknown";
        bool isAdministrator = false;

        if (OperatingSystem.IsWindows())
        {
            using var identity = WindowsIdentity.GetCurrent();

            identityName = identity.Name;
            userSid = identity.User?.Value ?? "Unknown";

            var principal = new WindowsPrincipal(identity);

            isAdministrator = principal.IsInRole(
                WindowsBuiltInRole.Administrator
            );
        }

        return new EnvironmentReport(
            Timestamp: DateTimeOffset.Now,
            OperatingSystem: System.Environment.OSVersion.ToString(),
            WindowsIdentity: identityName,
            UserSid: userSid,
            IsAdministrator: isAdministrator,
            CurrentProcessId: System.Environment.ProcessId,
            ProcessArchitecture: System.Environment.Is64BitProcess
                ? "64-bit"
                : "32-bit",
            ExpectedChromeUserDataDirectory:
                Path.Combine(
                    System.Environment.GetFolderPath(
                        System.Environment.SpecialFolder.LocalApplicationData),
                    "Google",
                    "Chrome",
                    "User Data"
                ),
            ChromeProcesses: chromeResult.Processes,
            Checks: checks
        );
    }
}