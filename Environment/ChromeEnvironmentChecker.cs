
using System.Diagnostics;
using System.Management;
using Microsoft.Win32;
using CapabilityEvaluator.Models;

namespace CapabilityEvaluator.Environment;

public sealed class ChromeEnvironmentChecker
{
    private const string ChromeAppGuid =
        "{8A69D345-D564-463C-AFF1-A69D9E530F96}";

    private readonly string expectedUserDataDirectory =
        GetExpectedUserDataDirectory();

    public static string GetExpectedUserDataDirectory() =>
        Path.Combine(
            System.Environment.GetFolderPath(
                System.Environment.SpecialFolder.LocalApplicationData),
            "Google",
            "Chrome",
            "User Data"
        );

    public (
        List<ChromeProcessInfo> Processes,
        List<EnvironmentCheck> Checks
    ) Check()
    {
        var processes = new List<ChromeProcessInfo>();
        var checks = new List<EnvironmentCheck>();

        if (!OperatingSystem.IsWindows())
        {
            checks.Add(new EnvironmentCheck(
                "Chrome Environment",
                CheckStatus.Failed,
                "Chrome environment checks require Windows.",
                ""
            ));

            return (processes, checks);
        }

        try
        {
            var chromeProcess = GetRepresentativeChromeProcess();

            if (chromeProcess == null)
            {
                checks.Add(new EnvironmentCheck(
                    "Chrome Running",
                    CheckStatus.Failed,
                    "No Chrome browser process was found.",
                    "Start Chrome before running the environment checks."
                ));

                return (processes, checks);
            }

            processes.Add(chromeProcess);

            checks.Add(new EnvironmentCheck(
                "Chrome Running",
                CheckStatus.Verified,
                "Chrome browser process detected.",
                $"PID: {chromeProcess.ProcessId}"
            ));

            CheckProcessOwnership(processes, checks);
            CheckChromeVersion(processes, checks);
            CheckExecutablePath(processes, checks);
            CheckUserDataDirectory(processes, checks);
            CheckSystemInstallation(processes, checks);
        }
        catch (Exception ex)
        {
            checks.Add(new EnvironmentCheck(
                "Chrome Environment",
                CheckStatus.Inconclusive,
                "Could not inspect the Chrome environment.",
                ex.ToString()
            ));
        }

        return (processes, checks);
    }

    private static ChromeProcessInfo? GetRepresentativeChromeProcess()
    {
        using var searcher = new ManagementObjectSearcher(
            "SELECT ProcessId, ExecutablePath, CommandLine " +
            "FROM Win32_Process WHERE Name = 'chrome.exe'"
        );

        using var collection = searcher.Get();

        ChromeProcessInfo? fallback = null;

        foreach (ManagementObject item in collection)
        {
            using (item)
            {
                int processId = Convert.ToInt32(item["ProcessId"]);

                string executablePath =
                    item["ExecutablePath"]?.ToString() ?? "Unknown";

                string commandLine =
                    item["CommandLine"]?.ToString() ?? "";

                string owner = GetProcessOwner(processId);

                string version = "Unknown";

                if (executablePath != "Unknown" &&
                    File.Exists(executablePath))
                {
                    version = FileVersionInfo
                        .GetVersionInfo(executablePath)
                        .ProductVersion ?? "Unknown";
                }

                var processInfo = new ChromeProcessInfo(
                    ProcessId: processId,
                    Owner: owner,
                    ExecutablePath: executablePath,
                    Version: version,
                    CommandLine: commandLine,
                    UserDataDirectory:
                        GetUserDataDirectory(commandLine)
                );

                fallback ??= processInfo;

                if (!commandLine.Contains(
                    "--type=",
                    StringComparison.OrdinalIgnoreCase))
                {
                    return processInfo;
                }
            }
        }

        return fallback;
    }

    private static string GetProcessOwner(int processId)
    {
        try
        {
            using var process = new ManagementObject(
                $"Win32_Process.Handle={processId}");
            process.Get();

            using var result = process.InvokeMethod("GetOwner", null, null);
            if (result is null)
                return "Unknown";

            var user = result["User"]?.ToString();
            var domain = result["Domain"]?.ToString();

            if (string.IsNullOrWhiteSpace(user))
                return "Unknown";

            return string.IsNullOrWhiteSpace(domain) ? user : $@"{domain}\{user}";
        }
        catch
        {
            return "Unknown";
        }
    }
    private static string GetUserDataDirectory(string commandLine)
    {
        if (string.IsNullOrWhiteSpace(commandLine))
        {
            return "Unknown";
        }

        var match = System.Text.RegularExpressions.Regex.Match(
            commandLine,
            @"--user-data-dir=(?:""([^""]+)""|([^\s]+))",
            System.Text.RegularExpressions.RegexOptions.IgnoreCase
        );

        if (match.Success)
        {
            return match.Groups[1].Success
                ? match.Groups[1].Value
                : match.Groups[2].Value;
        }

        return "Default";
    }

    private static void CheckProcessOwnership(
        List<ChromeProcessInfo> processes,
        List<EnvironmentCheck> checks)
    {
        string currentIdentity =
            System.Security.Principal.WindowsIdentity.GetCurrent().Name;

        var process = processes.First();

        bool matches = string.Equals(
            process.Owner,
            currentIdentity,
            StringComparison.OrdinalIgnoreCase
        );

        bool unknown = process.Owner == "Unknown";

        checks.Add(new EnvironmentCheck(
            "Chrome Process Ownership",
            unknown
                ? CheckStatus.Inconclusive
                : matches
                    ? CheckStatus.Verified
                    : CheckStatus.Failed,
            unknown
                ? "Could not determine the Chrome process owner."
                : matches
                    ? "Chrome belongs to the current Windows user."
                    : "Chrome belongs to a different Windows user.",
            $"Current identity: {currentIdentity}; " +
            $"Chrome owner: {process.Owner}"
        ));
    }

    private static void CheckChromeVersion(
        List<ChromeProcessInfo> processes,
        List<EnvironmentCheck> checks)
    {
        string version = processes.First().Version;

        checks.Add(new EnvironmentCheck(
            "Chrome Version",
            version == "Unknown"
                ? CheckStatus.Inconclusive
                : CheckStatus.Verified,
            version,
            "Version information obtained from the Chrome executable."
        ));
    }

    private static void CheckExecutablePath(
        List<ChromeProcessInfo> processes,
        List<EnvironmentCheck> checks)
    {
        string path = processes.First().ExecutablePath;

        bool exists = path != "Unknown" && File.Exists(path);

        checks.Add(new EnvironmentCheck(
            "Chrome Executable",
            exists
                ? CheckStatus.Verified
                : CheckStatus.Inconclusive,
            path,
            $"Executable exists: {exists}"
        ));
    }

    private void CheckUserDataDirectory(
        List<ChromeProcessInfo> processes,
        List<EnvironmentCheck> checks)
    {
        var process = processes.First();

        bool unknownCommandLine =
            string.IsNullOrWhiteSpace(process.CommandLine);

        bool customDirectory =
            process.UserDataDirectory != "Default" &&
            process.UserDataDirectory != "Unknown";

        bool expectedDirectoryExists =
            Directory.Exists(expectedUserDataDirectory);

        CheckStatus status;

        if (unknownCommandLine)
        {
            status = CheckStatus.Inconclusive;
        }
        else if (customDirectory)
        {
            status = CheckStatus.Failed;
        }
        else if (expectedDirectoryExists)
        {
            status = CheckStatus.Verified;
        }
        else
        {
            status = CheckStatus.Failed;
        }

        checks.Add(new EnvironmentCheck(
            "Chrome User Data Directory",
            status,
            customDirectory
                ? $"Custom directory detected: {process.UserDataDirectory}"
                : $"Expected default directory: {expectedUserDataDirectory}",
            $"Expected directory exists: {expectedDirectoryExists}"
        ));
    }

    private static void CheckSystemInstallation(
        List<ChromeProcessInfo> processes,
        List<EnvironmentCheck> checks)
    {
        bool machineRegistration = false;
        bool userRegistration = false;

        try
        {
            foreach (var view in new[]
            {
                RegistryView.Registry64,
                RegistryView.Registry32
            })
            {
                using var machineKey = RegistryKey.OpenBaseKey(
                    RegistryHive.LocalMachine,
                    view
                );

                using var chromeKey = machineKey.OpenSubKey(
                    $@"SOFTWARE\Google\Update\Clients\{ChromeAppGuid}"
                );

                if (chromeKey != null)
                {
                    machineRegistration = true;
                }

                using var userKey = RegistryKey.OpenBaseKey(
                    RegistryHive.CurrentUser,
                    view
                );

                using var userChromeKey = userKey.OpenSubKey(
                    $@"SOFTWARE\Google\Update\Clients\{ChromeAppGuid}"
                );

                if (userChromeKey != null)
                {
                    userRegistration = true;
                }
            }

            string executablePath =
                processes.First().ExecutablePath;

            string programFiles =
                System.Environment.GetFolderPath(
                    System.Environment.SpecialFolder.ProgramFiles
                );

            bool underProgramFiles =
                executablePath.StartsWith(
                    programFiles,
                    StringComparison.OrdinalIgnoreCase
                );

            bool indicatorsDetected =
                machineRegistration && underProgramFiles;

            checks.Add(new EnvironmentCheck(
                "Chrome Installation Scope",
                indicatorsDetected
                    ? CheckStatus.Verified
                    : CheckStatus.Inconclusive,
                indicatorsDetected
                    ? "Machine-wide installation indicators detected."
                    : "System-level installation could not be conclusively established.",
                $"HKLM registration: {machineRegistration}; " +
                $"HKCU registration: {userRegistration}; " +
                $"Under Program Files: {underProgramFiles}"
            ));
        }
        catch (Exception ex)
        {
            checks.Add(new EnvironmentCheck(
                "Chrome Installation Scope",
                CheckStatus.Inconclusive,
                "Could not inspect Chrome installation registration.",
                ex.Message
            ));
        }
    }
}
