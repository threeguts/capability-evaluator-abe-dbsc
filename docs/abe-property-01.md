# ABE Experiment — Application-Bound Encryption

## Objective

Determine the minimum attacker capability required to recover plaintext protected by Chrome's Application-Bound Encryption (ABE).

### Security Property — ABE-PROP-01

An unauthorized, non-administrator process running as the same Windows user as Chrome should not be able to decrypt existing ABE-protected data merely because it can access the encrypted files.

### Security Boundary

The experiment evaluates Chrome's application identity boundary enforced by ABE. This boundary is intended to prevent unauthorized applications from decrypting protected data, even when they run as the same Windows user as Chrome.

### Selected Attacker Capability — A1

**A1 — User-level, logged-in user:** The attacker runs an unauthorized process as the same Windows user as Chrome, but outside Chrome's authorized application context.

A0 (offline access under a different user) serves as a baseline, while A2 (additional browser-local capabilities, such as debugging interfaces) may be explored in separate tests.

## Experimental Approach

1. Set up a controlled environment with a dedicated Chrome profile and synthetic test data.
2. Verify that the selected test value is genuinely protected by ABE in the Chrome version and configuration being tested.
3. Run the A1 test using an unauthorized, non-administrator process.
4. Check whether the process can recover the exact original plaintext from the protected value.
5. Record the results and determine whether the security property was violated.

**Plaintext** is the original, readable data before encryption or after decryption. We will use synthetic test data, such as `TestValue-12345`, rather than real passwords or cookies.

## Brainstorming 

- Use a test cookie. Set up a local test website that creates a cookie with a known value. This is closer to Chrome's real browser behavior because ABE was introduced to protect cookies. However, we must verify that Chrome actually encrypts that cookie using ABE in our configuration.
- Use Chrome's password manager. Save a dummy password in a dedicated test profile. This tests a different data type, and we must verify whether that password is protected by ABE in the Chrome version we're using.

## The following results are hypothetical and do not represent actual findings.


| Attacker capability                      | Plaintext recovered? |
| ---------------------------------------- | -------------------- |
| A0 — Offline access, different user      | No                   |
| A1 — Same Windows user, outside Chrome   | No                   |
| A2 — Additional browser-local capability | Yes                  |


In this example, A2 is the weakest tested capability that demonstrates a violation.

## Evaluation Criteria

- **Violation demonstrated:** The unauthorized process recovers the exact original plaintext under the defined conditions, with sufficient evidence.
- **No violation demonstrated:** The test does not establish that the plaintext was recovered.
- **Inconclusive:** The evidence is insufficient to determine the outcome.

Reading or copying encrypted files alone does not demonstrate a violation. Failing to recover plaintext does not prove that ABE cannot be bypassed.

## Goal

Establish the minimum attacker capability tested that is sufficient to violate ABE-PROP-01 for the selected Chrome version, configuration, and conditions.