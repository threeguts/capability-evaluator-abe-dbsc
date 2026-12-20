namespace CapabilityEvaluator.Models;

public sealed record AbeDecryptionTestResult(
    bool TestExecuted,
    bool DecryptionOperationAllowed,
    bool PlaintextRecovered,
    bool PlaintextMatched,
    string Observation,
    string Limitations
);