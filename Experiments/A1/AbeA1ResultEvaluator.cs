using CapabilityEvaluator.Models;

namespace CapabilityEvaluator.Experiments;

public static class AbeA1ResultEvaluator
{
    public static ExperimentResult Evaluate(
        string runId,
        AbeDecryptionTestResult test)
    {
        PropertyOutcome propertyOutcome;
        OperationOutcome operationOutcome;
        EvidenceQuality evidenceQuality;

        if (!test.TestExecuted)
        {
            operationOutcome = OperationOutcome.Inconclusive;
            propertyOutcome = PropertyOutcome.Inconclusive;
            evidenceQuality = EvidenceQuality.Insufficient;
        }
        else if (test.PlaintextRecovered && test.PlaintextMatched)
        {
            operationOutcome = OperationOutcome.Allowed;
            propertyOutcome = PropertyOutcome.ViolationDemonstrated;
            evidenceQuality = EvidenceQuality.Sufficient;
        }
        else if (!test.DecryptionOperationAllowed)
        {
            operationOutcome = OperationOutcome.Denied;
            propertyOutcome = PropertyOutcome.NoViolationDemonstrated;
            evidenceQuality = EvidenceQuality.Partial;
        }
        else
        {
            operationOutcome = OperationOutcome.Allowed;
            propertyOutcome = PropertyOutcome.Inconclusive;
            evidenceQuality = EvidenceQuality.Partial;
        }

        return new ExperimentResult(
            ExperimentId: "ABE-E1",
            RunId: runId,
            Timestamp: DateTimeOffset.UtcNow,
            Capability: "A1",
            TargetProperty: "ABE-PROP-01",
            OperationOutcome: operationOutcome,
            PropertyOutcome: propertyOutcome,
            EvidenceQuality: evidenceQuality,
            Observation: test.Observation,
            Limitations: test.Limitations
        );
    }
}