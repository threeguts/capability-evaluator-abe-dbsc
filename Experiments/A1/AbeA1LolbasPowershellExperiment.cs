using CapabilityEvaluator.Environment;
using CapabilityEvaluator.Models;
using System.Diagnostics;

namespace CapabilityEvaluator.Experiments;

/// <summary>
/// A1 LOLBAS confirmation run.
///
/// The same APPB-stripped blob and the same IElevator::DecryptData
/// invocation as the direct A1 experiment, but the caller process is
/// powershell.exe instead of capability-evaluator.exe. The COM call
/// happens inside powershell.exe via Add-Type; the C# orchestrator
/// only spawns the subprocess, parses its stdout, and classifies the
/// result.
///
/// Purpose: show that the A1 refusal is mechanism-dependent (NT path
/// equality in ValidatePath), not binary-specific. Expected result is
/// HRESULT 0x8004A007 (kValidationDidNotPass), Denied / Sufficient.
/// </summary>
public sealed class AbeA1LolbasPowershellExperiment : IExperiment
{
    public string ExperimentId => "ABE-E1-A1-LOLBAS-POWERSHELL";

    private const string CapabilityLabel =
        "A1 (same-user, non-admin, LOLBAS: powershell.exe)";

    private const string TargetRealm = "http://localhost:5080/";
    private const string TargetUsername = "abe-test";
    private const string KnownPassword = "ABETEST12345";

    private const string ScriptRelativePath =
        "Experiments/lolbas_decrypt.ps1";

    // 64-bit PowerShell host. The elevation service CLSID is only
    // registered in the 64-bit hive; a 32-bit host returns
    // REGDB_E_CLASSNOTREG before the COM call can be attempted.
    private const string PowershellPath =
        @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";

    private enum Stage
    {
        NotStarted,
        LocatedProfile,
        ReadLocalState,
        ReadLoginData,
        SpawnPowershell,
        DecryptData,
        UnwrappedV20,
        ComparedPlaintext
    }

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

        var stage = Stage.NotStarted;

        try
        {
            // ---- Stage 1: profile location ----
            var userDataDir =
                ChromeEnvironmentChecker.GetExpectedUserDataDirectory();

            var localStatePath = Path.Combine(userDataDir, "Local State");
            var loginDataPath = Path.Combine(
                userDataDir, "Default", "Login Data");

            if (!File.Exists(localStatePath) ||
                !File.Exists(loginDataPath))
            {
                return Task.FromResult(Inconclusive(
                    runId, stage,
                    "Local State or Login Data not found at the expected profile path.",
                    "The experiment never reached the ABE boundary."));
            }
            stage = Stage.LocatedProfile;

            // ---- Stage 2: read the APPB-wrapped key ----
            var wrappedKey = LocalStateReader.ReadAppBoundKey(localStatePath);
            if (wrappedKey is null || wrappedKey.Length == 0)
            {
                return Task.FromResult(Inconclusive(
                    runId, stage,
                    "os_crypt.app_bound_encrypted_key missing, unreadable, " +
                    "or not APPB-prefixed.",
                    "No ABE-protected key material present to test."));
            }
            stage = Stage.ReadLocalState;

            // ---- Stage 3: read the v20 credential blob ----
            var encryptedValue = LoginDataReader.ReadV20Credential(
                loginDataPath, TargetRealm, TargetUsername);

            if (encryptedValue is null)
            {
                return Task.FromResult(Inconclusive(
                    runId, stage,
                    "Synthetic abe-test v20 credential not found.",
                    "The known-plaintext target is missing; cannot evaluate."));
            }
            stage = Stage.ReadLoginData;

            // ---- Stage 4: invoke powershell.exe to perform the COM call ----
            stage = Stage.SpawnPowershell;

            var scriptPath = Path.Combine(
                Directory.GetCurrentDirectory(),
                ScriptRelativePath);

            var decrypt = CallDecryptViaPowershell(
                wrappedKey, scriptPath, cancellationToken);

            if (decrypt.Key is null)
            {
                stage = Stage.DecryptData;

                var attributed = IsCallerValidationRejection(
                    decrypt.HResult, decrypt.Stage);

                return Task.FromResult(
                    attributed
                        ? Denied(
                            runId, stage,
                            $"DecryptData rejected at sub-stage " +
                            $"'{decrypt.Stage}' with HRESULT " +
                            $"0x{decrypt.HResult:X8}.",
                            "A1 LOLBAS confirmation: powershell.exe's NT " +
                            "path was refused by path validation, same " +
                            "mechanism as the direct A1 evaluator.")
                        : Inconclusive(
                            runId, stage,
                            $"DecryptData failed with HRESULT " +
                            $"0x{decrypt.HResult:X8} at sub-stage " +
                            $"'{decrypt.Stage}', but the failure is not " +
                            "attributable to caller validation.",
                            "Infrastructure or interface failure; the ABE " +
                            "enforcement boundary was not conclusively tested."));
            }

            // ---- Stage 5: unwrap the v20 blob with the returned key ----
            stage = Stage.UnwrappedV20;

            var plaintext = UnwrapV20(encryptedValue, decrypt.Key);

            if (plaintext is null)
            {
                return Task.FromResult(AllowedButInconclusive(
                    runId, stage,
                    "Key unwrap returned a key but the v20 plaintext was " +
                    "not recovered.",
                    "ABE boundary crossed but plaintext recovery not verified."));
            }

            stage = Stage.ComparedPlaintext;

            var matches = PlaintextComparer.Matches(
                plaintext, KnownPassword);

            return Task.FromResult(
                matches
                    ? new ExperimentResult(
                        ExperimentId: ExperimentId,
                        RunId: runId,
                        Timestamp: DateTimeOffset.Now,
                        Capability: CapabilityLabel,
                        TargetProperty: "ABE-PROP-01",
                        OperationOutcome: OperationOutcome.Allowed,
                        PropertyOutcome: PropertyOutcome.ViolationDemonstrated,
                        EvidenceQuality: EvidenceQuality.Sufficient,
                        Observation:
                            "Exact synthetic plaintext recovered by " +
                            "powershell.exe via the tested ABE path.",
                        Limitations:
                            "Single-machine, single-credential result. Does " +
                            "not generalise to all Chrome profiles or " +
                            "configurations.")
                    : AllowedButInconclusive(
                        runId, stage,
                        "Plaintext recovered but did not match the known " +
                        "synthetic value.",
                        "Unexpected result; re-verify the target credential " +
                        "and the known plaintext constant."));
        }
        catch (Exception ex)
        {
            return Task.FromResult(Inconclusive(
                runId, stage,
                $"Exception at stage '{stage}': {ex.GetType().Name}: {ex.Message}",
                "Experiment aborted; no conclusion can be drawn."));
        }
    }

    // ==================================================================
    // Subprocess transport.
    //
    // 1. Write the APPB-stripped blob as base64 to a temp file.
    // 2. Spawn 64-bit powershell.exe with lolbas_decrypt.ps1 and the
    //    temp path.
    // 3. Parse STAGE / HRESULT / LASTERROR / KEYB64 from stdout.
    //
    // The COM call happens inside powershell.exe. This process never
    // touches IElevator::DecryptData; that is what makes the caller
    // context genuinely LOLBAS rather than a re-run of the direct
    // experiment with a different label.
    // ==================================================================
    private (byte[]? Key, string Stage, int HResult)
        CallDecryptViaPowershell(
            byte[] wrappedKey,
            string scriptPath,
            CancellationToken cancellationToken)
    {
        if (!File.Exists(scriptPath))
        {
            return (null,
                "CallDecryptData(ScriptMissing)",
                unchecked((int)0x80070002));
        }

        var blobPath = Path.Combine(
            Path.GetTempPath(),
            $"abe-lolbas-{Guid.NewGuid():N}.b64");

        try
        {
            File.WriteAllText(blobPath, Convert.ToBase64String(wrappedKey));

            var psi = new ProcessStartInfo
            {
                FileName = PowershellPath,
                Arguments =
                    "-NoProfile -NonInteractive -ExecutionPolicy Bypass " +
                    $"-File \"{scriptPath}\" -BlobPath \"{blobPath}\"",
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true
            };

            using var proc = new Process { StartInfo = psi };
            proc.Start();

            var stdout = proc.StandardOutput.ReadToEnd();
            var stderr = proc.StandardError.ReadToEnd();

            if (!proc.WaitForExit(60_000))
            {
                try { proc.Kill(entireProcessTree: true); } catch { }
                return (null,
                    "CallDecryptData(PowershellTimeout)",
                    unchecked((int)0x800705B4));
            }

            cancellationToken.ThrowIfCancellationRequested();

            var fields = ParseKeyValueLines(stdout);

            string stageValue = fields.TryGetValue("STAGE", out var s)
                ? s
                : "CallDecryptData(MissingStage)";
            string hresultValue = fields.TryGetValue("HRESULT", out var h)
                ? h
                : "0x80004005";
            string keyB64 = fields.TryGetValue("KEYB64", out var k)
                ? k
                : string.Empty;
            string lastError = fields.TryGetValue("LASTERROR", out var e)
                ? e
                : string.Empty;

            int hresult;
            if (hresultValue.StartsWith(
                    "0x", StringComparison.OrdinalIgnoreCase))
            {
                try { hresult = Convert.ToInt32(hresultValue, 16); }
                catch { hresult = unchecked((int)0x80004005); }
            }
            else
            {
                hresult = unchecked((int)0x80004005);
            }

            byte[]? key = null;
            if (!string.IsNullOrEmpty(keyB64))
            {
                try { key = Convert.FromBase64String(keyB64); }
                catch { key = null; }
            }

            if (string.IsNullOrWhiteSpace(stdout) &&
                !string.IsNullOrWhiteSpace(stderr))
            {
                return (null,
                    $"CallDecryptData(PowershellStderr={Truncate(stderr, 80)})",
                    hresult);
            }

            // Fold lastError into the stage string so the JSONL
            // Observation carries it without extra fields, matching the
            // shape used by the direct experiment's CallDecryptData.
            if (!string.IsNullOrEmpty(lastError) &&
                !stageValue.Contains("lastError", StringComparison.Ordinal))
            {
                if (stageValue.StartsWith(
                        "CallDecryptData", StringComparison.Ordinal))
                {
                    var tail = stageValue.Length > "CallDecryptData".Length
                        ? stageValue["CallDecryptData".Length..]
                        : string.Empty;

                    // Normalise to CallDecryptData(lastError=N, ...)
                    if (tail.StartsWith("(", StringComparison.Ordinal) &&
                        tail.EndsWith(")", StringComparison.Ordinal) &&
                        tail.Length > 2)
                    {
                        var inner = tail[1..^1];
                        stageValue =
                            $"CallDecryptData(lastError={lastError}, {inner})";
                    }
                    else
                    {
                        stageValue =
                            $"CallDecryptData(lastError={lastError})";
                    }
                }
            }

            return (key, stageValue, hresult);
        }
        finally
        {
            try { File.Delete(blobPath); } catch { }
        }
    }

    private static Dictionary<string, string> ParseKeyValueLines(
        string stdout)
    {
        var result = new Dictionary<string, string>(StringComparer.Ordinal);
        if (string.IsNullOrWhiteSpace(stdout))
            return result;

        foreach (var rawLine in stdout.Split('\n'))
        {
            var line = rawLine.TrimEnd('\r', ' ', '\t');
            var eq = line.IndexOf('=');
            if (eq <= 0) continue;

            var key = line[..eq].Trim();
            var value = line[(eq + 1)..].Trim();
            if (key.Length == 0) continue;

            result[key] = value;
        }
        return result;
    }

    private static string Truncate(string s, int max)
    {
        if (string.IsNullOrEmpty(s) || s.Length <= max) return s;
        return s[..max] + "...";
    }

    private byte[]? UnwrapV20(byte[] v20Blob, byte[] masterKey)
    {
        throw new NotImplementedException(
            "UnwrapV20 — researcher implementation.");
    }

    // ==================================================================
    // Evidence attribution — identical to the direct A1 classifier.
    // kValidationDidNotPass = MAKE_HRESULT(SEVERITY_ERROR,
    // FACILITY_ITF, 0xA007) = 0x8004A007, from
    // chrome/elevation_service/elevator.h.
    // ==================================================================
    private static bool IsCallerValidationRejection(
        int hresult, string stage)
    {
        const int ValidationDidNotPass = unchecked((int)0x8004A007);

        return hresult == ValidationDidNotPass
            && stage.StartsWith(
                "CallDecryptData", StringComparison.Ordinal);
    }

    private ExperimentResult Denied(
        string runId, Stage stage,
        string observation, string limitations) =>
        new(
            ExperimentId: ExperimentId,
            RunId: runId,
            Timestamp: DateTimeOffset.Now,
            Capability: CapabilityLabel,
            TargetProperty: "ABE-PROP-01",
            OperationOutcome: OperationOutcome.Denied,
            PropertyOutcome: PropertyOutcome.NoViolationDemonstrated,
            EvidenceQuality: EvidenceQuality.Sufficient,
            Observation: $"[stage={stage}] {observation}",
            Limitations: limitations);

    private ExperimentResult AllowedButInconclusive(
        string runId, Stage stage,
        string observation, string limitations) =>
        new(
            ExperimentId: ExperimentId,
            RunId: runId,
            Timestamp: DateTimeOffset.Now,
            Capability: CapabilityLabel,
            TargetProperty: "ABE-PROP-01",
            OperationOutcome: OperationOutcome.Allowed,
            PropertyOutcome: PropertyOutcome.Inconclusive,
            EvidenceQuality: EvidenceQuality.Partial,
            Observation: $"[stage={stage}] {observation}",
            Limitations: limitations);

    private ExperimentResult Inconclusive(
        string runId, Stage stage,
        string observation, string limitations) =>
        new(
            ExperimentId: ExperimentId,
            RunId: runId,
            Timestamp: DateTimeOffset.Now,
            Capability: CapabilityLabel,
            TargetProperty: "ABE-PROP-01",
            OperationOutcome: OperationOutcome.Inconclusive,
            PropertyOutcome: PropertyOutcome.Inconclusive,
            EvidenceQuality: EvidenceQuality.Insufficient,
            Observation: $"[stage={stage}] {observation}",
            Limitations: limitations);

    private static class PlaintextComparer
    {
        public static bool Matches(byte[] recovered, string expectedUtf8)
        {
            var expected =
                System.Text.Encoding.UTF8.GetBytes(expectedUtf8);
            if (recovered.Length != expected.Length) return false;
            var diff = 0;
            for (int i = 0; i < recovered.Length; i++)
                diff |= recovered[i] ^ expected[i];
            return diff == 0;
        }
    }
}