# ABE Experiment 3 — LOLBin Execution Method

## Objective

Determine whether an unauthorized process using a selected legitimate Windows binary commonly associated with living-off-the-land techniques can recover plaintext protected by Chrome's Application-Bound Encryption (ABE), and assess whether this execution method demonstrates a violation of ABE-PROP-01 at capability level A1.

The specific binary will be selected and documented before the experiment is implemented. This document does not commit to a particular LOLBin.

### Security Property — ABE-PROP-01

An unauthorized, non-administrator process running as the same Windows user as Chrome should not be able to decrypt existing ABE-protected data merely because it can access the encrypted files.

### Security Boundary

The experiment evaluates Chrome's application identity boundary enforced by ABE. The boundary is intended to prevent unauthorized applications from decrypting protected data, even when they run as the same Windows user as Chrome.

### Selected Attacker Capability — A1

**A1 — User-level, logged-in user:** The attacker runs an unauthorized process as the same Windows user as Chrome, but outside Chrome's authorized application context.

The experiment uses a legitimate Windows binary as its execution method. A binary's legitimacy, presence on the system, or ability to execute does not establish that it is authorized by Chrome's ABE mechanism to decrypt protected data.

## Experimental Approach

1. Set up a controlled environment with a dedicated Chrome profile and synthetic test data.
2. Verify that the selected test value is genuinely protected by ABE in the Chrome version and configuration being tested.
3. Select and document a suitable LOLBin and a benign, controlled use that fits the research scope.
4. Verify that the selected method remains within A1: the same Windows user, no administrator privileges, and outside Chrome's authorized application context.
5. Run the defined test and check whether the exact original plaintext can be recovered from the protected value.
6. Record the operation outcome, property outcome, evidence quality, observations, and limitations.
7. Compare the result with Experiments 1 and 2, keeping the test data, Chrome configuration, Windows user, privileges, and evaluation criteria consistent.

**Plaintext** is the original, readable data before encryption or after decryption. Use synthetic test data, such as `TestValue-12345`, rather than real passwords or cookies.

Merely executing a LOLBin, demonstrating a benign command, or accessing encrypted files does not demonstrate an ABE violation. The method must meaningfully participate in a valid test of recovery of the verified ABE-protected value.

## Scope and Controls

- The specific LOLBin is intentionally left undecided at this stage.
- Keep the attacker at A1 and avoid introducing administrator privileges or additional browser-local capabilities.
- Use only a benign, controlled operation in the dedicated test environment.
- Do not disable security controls, establish persistence, modify system security settings, inject code into processes, or access real credentials.
- If the selected utility can demonstrate only execution and cannot meaningfully exercise the ABE boundary, classify it as an execution check rather than evidence for or against ABE-PROP-01.
- Document why the selected utility is relevant to the research question; its appearance in the LOLBAS catalogue alone does not make it an ABE test.

## Hypothetical Results

The following outcomes are illustrative only and do not represent actual findings.

| Attacker capability | Plaintext recovered? |
|---|---|
| A0 — Offline access, different user | No |
| A1 — Selected LOLBin, same Windows user, outside Chrome | No |
| A2 — Additional browser-local capability | Yes |

This table is illustrative and does not establish an ordering between capabilities beyond the defined A0–A1 comparison.

## Evaluation Criteria

- **Violation demonstrated:** The unauthorized process recovers the exact original plaintext under the defined conditions, with sufficient evidence.
- **No violation demonstrated:** The test does not establish that the plaintext was recovered.
- **Inconclusive:** The evidence is insufficient to determine the outcome, or the test did not validly exercise the intended ABE boundary.

Reading or copying encrypted files alone does not demonstrate a violation. Failure to recover plaintext does not prove that ABE cannot be bypassed.

## Goal

Determine whether the selected LOLBin execution method demonstrates a violation of ABE-PROP-01 at A1 for the selected Chrome version, configuration, data type, and test conditions. Compare the result with Experiments 1 and 2 without treating the binary itself as a separate capability tier.