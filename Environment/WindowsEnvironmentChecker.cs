
using System.Security.Principal;
using CapabilityEvaluator.Models;

namespace CapabilityEvaluator.Environment;

public sealed class WindowsEnvironmentChecker
{
    public List<EnvironmentCheck> Check()
    {
        var checks = new List<EnvironmentCheck>();

        if (!OperatingSystem.IsWindows())
        {
            checks.Add(new EnvironmentCheck(
                "Operating System",
                CheckStatus.Failed,
                "The operating system is not Windows.",
                System.Environment.OSVersion.ToString()
            ));

            return checks;
        }

        checks.Add(new EnvironmentCheck(
            "Operating System",
            CheckStatus.Verified,
            "Windows detected.",
            System.Environment.OSVersion.ToString()
        ));

        using var identity = WindowsIdentity.GetCurrent();

        checks.Add(new EnvironmentCheck(
            "Windows Identity",
            CheckStatus.Verified,
            identity.Name,
            $"User SID: {identity.User}"
        ));

        var principal = new WindowsPrincipal(identity);

        bool isAdministrator = principal.IsInRole(
            WindowsBuiltInRole.Administrator
        );

        checks.Add(new EnvironmentCheck(
            "Administrator Privileges",
            isAdministrator
                ? CheckStatus.Failed
                : CheckStatus.Verified,
            isAdministrator
                ? "The current process has administrator privileges."
                : "The current process is not running as an administrator.",
            $"Administrator role enabled: {isAdministrator}"
        ));

        checks.Add(new EnvironmentCheck(
            "Process Architecture",
            CheckStatus.Verified,
            System.Environment.Is64BitProcess ? "64-bit" : "32-bit",
            $"64-bit operating system: {System.Environment.Is64BitOperatingSystem}"
        ));

        return checks;
    }
}
