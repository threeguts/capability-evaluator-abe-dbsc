namespace CapabilityEvaluator.Models;

public enum OperationOutcome
{
    Allowed,
    Denied,
    Inconclusive
}

public enum PropertyOutcome
{
    ViolationDemonstrated,
    NoViolationDemonstrated,
    Inconclusive
}

public enum EvidenceQuality
{
    Sufficient,
    Partial,
    Insufficient
}

public sealed record ExperimentResult(
    string ExperimentId,
    string RunId,
    DateTimeOffset Timestamp,
    string Capability,
    string TargetProperty,
    OperationOutcome OperationOutcome,
    PropertyOutcome PropertyOutcome,
    EvidenceQuality EvidenceQuality,
    string Observation,
    string Limitations
)
{
    public EnvironmentReport? EnvironmentReport { get; init; }
}