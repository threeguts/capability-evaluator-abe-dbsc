using System.Text.Json;
using System.Text.Json.Serialization;
using CapabilityEvaluator.Environment;
using CapabilityEvaluator.Experiments;

var runId = Guid.NewGuid().ToString("N");

var validator = new EnvironmentValidator();

var environmentReport = validator.Validate();

Console.WriteLine("=== ENVIRONMENT VALIDATION ===");

Console.WriteLine(
    $"Windows identity: {environmentReport.WindowsIdentity}");

Console.WriteLine(
    $"Administrator: {environmentReport.IsAdministrator}");

Console.WriteLine(
    $"Chrome processes: {environmentReport.ChromeProcesses.Count}");

foreach (var check in environmentReport.Checks)
{
    Console.WriteLine(
        $"[{check.Status}] {check.Name}: {check.Observation}");

    if (!string.IsNullOrWhiteSpace(check.Details))
    {
        Console.WriteLine($"    Details: {check.Details}");
    }
}

// var experiment = new AbeA1DirectDecryptExperiment();
// var experiment = new AbeA2InjectionExperiment();
var experiment = new DbscA1ReplayExperiment();
// var experiment = new DbscA2CdpExperiment();

using var cancellationTokenSource = new CancellationTokenSource();

var result = await experiment.RunAsync(
    runId,
    cancellationTokenSource.Token
);

result = result with
{
    EnvironmentReport = environmentReport
};

Console.WriteLine();
Console.WriteLine("=== EXPERIMENT RESULT ===");

Console.WriteLine($"Experiment: {result.ExperimentId}");
Console.WriteLine($"Run ID: {result.RunId}");
Console.WriteLine($"Capability: {result.Capability}");
Console.WriteLine($"Operation outcome: {result.OperationOutcome}");
Console.WriteLine($"Property outcome: {result.PropertyOutcome}");
Console.WriteLine($"Evidence quality: {result.EvidenceQuality}");

var resultsDirectory = Path.Combine(
    Directory.GetCurrentDirectory(),
    "results"
);

Directory.CreateDirectory(resultsDirectory);

var resultsFile = Path.Combine(
    resultsDirectory,
    "experiment-results.jsonl"
);

var jsonOptions = new JsonSerializerOptions
{
    WriteIndented = false
};

jsonOptions.Converters.Add(new JsonStringEnumConverter());

var json = JsonSerializer.Serialize(result, jsonOptions);

await File.AppendAllTextAsync(
    resultsFile,
    json + System.Environment.NewLine
);

Console.WriteLine();
Console.WriteLine($"Result saved to: {resultsFile}");