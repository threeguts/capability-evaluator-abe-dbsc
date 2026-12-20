namespace CapabilityEvaluator.Models;

public enum CheckStatus
{
    Verified,
    Failed,
    Inconclusive
}

public sealed record EnvironmentCheck(
    string Name,
    CheckStatus Status,
    string Observation,
    string Details
);

public sealed record ChromeProcessInfo(
    int ProcessId,
    string Owner,
    string ExecutablePath,
    string Version,
    string CommandLine,
    string UserDataDirectory
);

public sealed record EnvironmentReport(
    DateTimeOffset Timestamp,
    string OperatingSystem,
    string WindowsIdentity,
    string UserSid,
    bool IsAdministrator,
    int CurrentProcessId,
    string ProcessArchitecture,
    string ExpectedChromeUserDataDirectory,
    IReadOnlyList<ChromeProcessInfo> ChromeProcesses,
    IReadOnlyList<EnvironmentCheck> Checks
);