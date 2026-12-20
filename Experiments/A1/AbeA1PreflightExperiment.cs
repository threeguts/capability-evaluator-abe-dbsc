
using System.Diagnostics;
using System.Security.Principal;
using CapabilityEvaluator.Models;

namespace CapabilityEvaluator.Experiments;

public sealed class AbeA1PreflightExperiment : IExperiment
{
    public string ExperimentId => "ABE-E1-PREFLIGHT";

    public Task<ExperimentResult> RunAsync(
        string runId,
        CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();

        if (!OperatingSystem.IsWindows())
        {
            throw new PlatformNotSupportedException(
                "This experiment requires Windows.");
        }

        using var identity = WindowsIdentity.GetCurrent();

        var principal = new WindowsPrincipal(identity);

        bool isAdministrator = principal.IsInRole(
            WindowsBuiltInRole.Administrator);

        var chromeProcesses = Process.GetProcessesByName("chrome");

        var chromeDetails = new List<string>();

        foreach (var chrome in chromeProcesses)
        {
            cancellationToken.ThrowIfCancellationRequested();

            try
            {
                string? path = chrome.MainModule?.FileName;

                string version = "Unknown";

                if (path != null)
                {
                    version = FileVersionInfo
                        .GetVersionInfo(path)
                        .ProductVersion ?? "Unknown";
                }

                chromeDetails.Add(
                    $"PID={chrome.Id}, Path={path}, Version={version}");
            }
            catch (Exception ex)
            {
                chromeDetails.Add(
                    $"PID={chrome.Id}, Details unavailable: {ex.Message}");
            }
            finally
            {
                chrome.Dispose();
            }
        }

        string observation =
            $"Current Windows identity: {identity.Name}\n" +
            $"User SID: {identity.User}\n" +
            $"Administrator role enabled: {isAdministrator}\n" +
            $"Current process ID: {System.Environment.ProcessId}\n" +
            $"Current process architecture: " +
            $"{(System.Environment.Is64BitProcess ? "64-bit" : "32-bit")}\n" +
            $"Chrome processes found: {chromeDetails.Count}\n" +
            string.Join("\n", chromeDetails);

        var result = new ExperimentResult(
            ExperimentId: ExperimentId,
            RunId: runId,
            Timestamp: DateTimeOffset.Now,
            Capability: "A1 (intended; same-user execution)",
            TargetProperty: "ABE-PROP-01",
            OperationOutcome: OperationOutcome.Inconclusive,
            PropertyOutcome: PropertyOutcome.Inconclusive,
            EvidenceQuality: EvidenceQuality.Partial,
            Observation: observation,
            Limitations:
                "Preflight only. Chrome process ownership has not " +
                "been independently verified. No ABE-protected value " +
                "was decrypted or tested. This result provides no " +
                "evidence for or against ABE-PROP-01."
        );

        return Task.FromResult(result);
    }
}
