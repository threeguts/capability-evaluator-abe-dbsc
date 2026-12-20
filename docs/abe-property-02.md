# ABE Experiment 2 — Command Interpreter (`cmd.exe`)

## Objective

Determine whether an unauthorized process using the Windows command interpreter, `cmd.exe`, can recover plaintext protected by Chrome's Application-Bound Encryption (ABE), and assess whether this execution method demonstrates a violation of ABE-PROP-01 at capability level A1.

### Security Property — ABE-PROP-01

An unauthorized, non-administrator process running as the same Windows user as Chrome should not be able to decrypt existing ABE-protected data merely because it can access the encrypted files.

### Security Boundary

The experiment evaluates Chrome's application identity boundary enforced by ABE. The boundary is intended to prevent unauthorized applications from decrypting protected data, even when they run as the same Windows user as Chrome.

### Selected Attacker Capability — A1

**A1 — User-level, logged-in user:** The attacker runs an unauthorized process as the same Windows user as Chrome, but outside Chrome's authorized application context.

`cmd.exe` is the execution method under test. Using a legitimate Windows command interpreter does not, by itself, make the process authorized to decrypt Chrome's ABE-protected data.

## Experimental Approach

1. Set up a controlled environment with a dedicated Chrome profile and synthetic test data.
2. Verify that the selected test value is genuinely protected by ABE in the Chrome version and configuration being tested.
3. Use `cmd.exe` as the execution method for the defined A1 test, without administrator privileges or changes to the security configuration.
4. Check whether the test can recover the exact original plaintext from the protected value.
5. Record the operation outcome, property outcome, evidence quality, observations, and limitations.
6. Compare the result with Experiment 1, keeping the test data, Chrome configuration, Windows user, privileges, and evaluation criteria consistent.

**Plaintext** is the original, readable data before encryption or after decryption. Use synthetic test data, such as `TestValue-12345`, rather than real passwords or cookies.

Merely launching `cmd.exe`, running a harmless command, or reading encrypted files does not demonstrate an ABE violation. The experiment must evaluate recovery of the verified ABE-protected test value.

## Scope and Controls

- Keep the attacker at A1: same Windows user as Chrome, no administrator privileges, and outside Chrome's authorized application context.
- Change the execution method relative to Experiment 1; do not intentionally introduce additional capabilities.
- Do not disable security controls, modify Chrome's installation, or use real credentials.
- If `cmd.exe` only demonstrates command execution and does not participate in the protected-data test, record that result as an execution check rather than an ABE finding.

## Hypothetical Results

The following outcomes are illustrative only and do not represent actual findings.

| Attacker capability | Plaintext recovered? |
|---|---|
| A0 — Offline access, different user | No |
| A1 — `cmd.exe`, same Windows user, outside Chrome | No |
| A2 — Additional browser-local capability | Yes |

This table is illustrative and does not establish an ordering between capabilities beyond the defined A0–A1 comparison.

## Evaluation Criteria

- **Violation demonstrated:** The unauthorized process recovers the exact original plaintext under the defined conditions, with sufficient evidence.
- **No violation demonstrated:** The test does not establish that the plaintext was recovered.
- **Inconclusive:** The evidence is insufficient to determine the outcome, or the test did not validly exercise the intended ABE boundary.

Reading or copying encrypted files alone does not demonstrate a violation. Failure to recover plaintext does not prove that ABE cannot be bypassed.

## Goal

Determine whether the `cmd.exe` execution method demonstrates a violation of ABE-PROP-01 at A1 for the selected Chrome version, configuration, data type, and test conditions. Compare the result with Experiment 1 without treating the execution method itself as a separate capability tier.