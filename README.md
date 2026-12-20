# Chrome Security Boundary Capability Evaluator

## 1. Project Overview

This project evaluates the minimum attacker capability required to violate defined security properties of Chrome's security mechanisms.

The research is divided into two phases:

1. **Application-Bound Encryption (ABE):** Evaluate the attacker capabilities required to violate selected security properties provided by Chrome's application-bound encryption mechanism.
2. **Device Bound Session Credentials (DBSC):** After completing the ABE experiments, evaluate the attacker capabilities required to violate selected security properties provided by DBSC.

The objective is not simply to determine whether an operation succeeds. Instead, the evaluator must establish whether the operation results in an actual violation of the security property under investigation and whether the available evidence supports that conclusion.

The findings are specific to the tested Chrome release, security property, attacker capability, and experimental environment.

## 2. Research Objective and Formal Model

Let:

- c denote a specific Chrome release.
- s denote a defined security property enforced by a security boundary.
- A denote the set of attacker capabilities considered in the evaluation.
- a ∈ A denote an individual attacker capability.

The research objective is to identify the weakest attacker capability that can violate security property s under Chrome release c.

This is expressed as:

F(c, s) = min { a ∈ A | a violates s }

Here, F(c,s) represents the minimum attacker capability required to demonstrate a violation of the specified property.

This definition is conditional on the capabilities included in A, the experimental assumptions, and the criteria used to establish a violation. It does not imply that all possible attacker capabilities have been considered.

### 2.1 Capability Ordering and the Minimum Frontier

The minimum operation assumes that attacker capabilities can be ordered from weaker to stronger. However, some capabilities may be incomparable.

For example, access to copied browser artifacts and access to browser debugging interfaces may enable different operations. Neither capability is necessarily weaker than the other in every relevant respect.

Therefore, the evaluation must define a capability ordering rather than assume that all capabilities form a single linear hierarchy.

Let V(c,s) be the set of capabilities for which a violation of property s has been demonstrated under Chrome release c.

When capabilities are partially ordered, the minimum-capability frontier is defined as:

F_min(c, s) = { a ∈ V(c, s) | there does not exist b ∈ V(c, s) such that b ≺ a }

Here, b ≺ a means that capability b is strictly weaker than capability a according to the defined capability ordering.

The frontier contains the minimal successful capabilities: those for which no strictly weaker successful capability has been demonstrated.

If the capabilities form a total order, the frontier reduces to the single minimum specified by the original formula.

If no tested capability demonstrates a violation, the result is reported as **no violation demonstrated within the tested capability set**. This does not prove that a violation is impossible.

## 3. Attacker Capability Model

The project initially considers three capability tiers. These describe the access and execution conditions available to the simulated attacker, rather than the attacker's sophistication or intent.

| Tier                            | Description                                                                                                                                             | Intended scope                                                                                                          |
| ------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------- |
| A0 — Baseline access            | Access to copied browser artifacts or access from a separate, unprivileged Windows user. These scenarios will be distinguished where necessary.         | Evaluate what can be achieved without executing code as the target browser's user or interacting with the live browser. |
| A1 — Same-user execution        | Native code executing under the same Windows user account as Chrome, without administrator or SYSTEM privileges.                                        | Evaluate the consequences of ordinary same-user process execution and access to resources available to that account.    |
| A2 — Browser-local capabilities | Additional capabilities involving browser-local interfaces or state, such as permitted debugging interfaces or explicitly defined browser interactions. | Evaluate whether these additional capabilities change the outcome for the target security property.                     |

These tiers are an initial working model. Before an experiment is implemented, its capability assumptions must be defined precisely.

Offline access to copied artifacts and execution under a separate Windows user are not necessarily equivalent and may need to be treated as distinct capability variants. Similarly, A2 is not automatically stronger than every A1 capability.

The experiments exclude administrator and SYSTEM privileges. Testing uses a controlled environment, a dedicated test account, and synthetic data wherever applicable.

### 3.1 Concrete capability instances used

The completed experiments exercised the following concrete capabilities:

- **A1 (direct)** — a C# process running as the target user, opening local Chrome data files and invoking documented interfaces directly. Used for `ABE-E1-A1-DIRECT` and `DBSC-E1-A1-REPLAY`.
- **A1 (LOLBAS variant)** — the same operation, driven through `powershell.exe` rather than the C# process. Used for `ABE-E1-A1-LOLBAS-POWERSHELL` to confirm the A1 result is not tied to a specific process identity.
- **A2 (in-process execution)** — code executed inside the address space of `chrome.exe` by `CreateRemoteThread` + `LoadLibraryW`. Used for `ABE-E1-A2-INJECTION`.
- **A2 (browser-local CDP)** — a debug port on `chrome.exe` (`--remote-debugging-port`), driven via the Chrome DevTools Protocol. Used for `DBSC-E1-A2-CDP`.

The two A2 instances are distinct capabilities in the same tier and are treated as incomparable in the capability ordering.

**A0** was not exercised in the completed experiments.

## 4. Experimental Methodology

Each security property is evaluated through four steps.

### Step 1 — Define the Security Property

Identify the specific security guarantee being evaluated and define the conditions under which it is expected to hold.

The definition must specify:

- The protected asset or operation.
- The attacker's capabilities and privileges.
- The Chrome release and relevant configuration.
- The observable condition that constitutes a violation.
- The evidence required to demonstrate the violation.

A successful intermediate operation does not necessarily imply a security-property violation. For example, opening a browser database does not establish that its protected contents can be decrypted.

### Step 2 — Test Each Attacker Capability

For each capability a ∈ A, execute a controlled experiment against the defined property.

Each experiment must document its hypothesis, preconditions, procedure, observations, and limitations.

Where practical, the environment and synthetic test data should remain consistent across capability variants so that differences in results can be attributed to the capability being evaluated.

### Step 3 — Evaluate the Outcome and Evidence

Each experiment is evaluated along three independent dimensions.

**Operation outcome**

- `Allowed`: The attempted operation completed or was permitted according to its defined success criterion.
- `Denied`: The attempted operation was prevented or rejected.
- `Inconclusive`: The operation's outcome could not be established reliably.

**Security-property outcome**

- `ViolationDemonstrated`: Sufficient evidence establishes that the defined security property was violated.
- `NoViolationDemonstrated`: The experiment did not establish a violation under the tested conditions.
- `Inconclusive`: The evidence is insufficient to determine whether the property was violated.

**Evidence quality**

- `Sufficient`: The evidence directly supports the recorded conclusion according to the experiment's acceptance criteria.
- `Partial`: The evidence supports part of the conclusion but leaves relevant uncertainties.
- `Insufficient`: The evidence cannot reliably support the conclusion.

These dimensions remain separate. An operation can be allowed without violating the security property, and a denied operation does not prove that the protection is effective against every attacker capability.

For ABE, file access or access to a decryption interface must not be treated as proof of plaintext recovery. The evidence must establish the outcome required by the particular security property.

The same principle applies to DBSC: an attempted session refresh, for example, is not sufficient evidence of a violation unless the experiment establishes the relevant session or device-binding guarantee was broken.

### Step 4 — Determine the Minimum-Capability Frontier

Aggregate the evaluated results for the selected Chrome release and security property.

Identify capabilities for which violations were demonstrated with sufficient evidence. Compare those capabilities using the defined capability ordering and identify the minimal successful capabilities.

The result must include:

- The Chrome release and configuration.
- The security property evaluated.
- The minimum successful capability or capabilities.
- Capabilities tested without a demonstrated violation.
- Inconclusive experiments and evidence limitations.
- Conditions under which the result may no longer apply.

Missing results and inconclusive experiments must not be treated as evidence that a capability is ineffective.

## 5. System Architecture

The evaluator is implemented in C#/.NET. Its architecture separates experiment execution, environment and evidence collection, property evaluation, result persistence, and frontier analysis.

### 5.1 Experiment Runner

The runner coordinates experiment execution. It assigns a unique run identifier, invokes the selected experiment, and receives its structured result.

It handles orchestration rather than independently deciding whether a security property has been violated.

### 5.2 Experiment Modules

Each experiment module implements a common experiment interface and defines a specific test against a security property and attacker capability.

An experiment specifies:

- A unique experiment identifier.
- The target security property.
- The required capability assumptions.
- The controlled test procedure.
- The observations required for evaluation.
- The experiment-specific limitations.

The shared interface allows new experiments to be added without redesigning the entire harness.

### 5.3 Environment and Evidence Collection

The environment collector records relevant context, including the Chrome release, Windows version, and test configuration.

Evidence collection captures the observations necessary to evaluate an experiment. Depending on the test, this may include operation results, process information, application logs, or controlled test-service responses.

The collection mechanism must be appropriate to the property under investigation. For example, Windows event telemetry can provide process and file-access context, but it cannot independently establish that ABE-protected plaintext was recovered.

### 5.4 Property Evaluator

The property evaluator interprets observations against predefined acceptance criteria.

It determines the operation outcome, security-property outcome, and evidence quality independently. It must not infer a security violation solely from the success of an intermediate operation.

Property-specific evaluation logic remains separate from generic result recording so that ABE and DBSC can use different evidence requirements.

### 5.5 Result Model and JSONL Writer

The result model provides a consistent representation of each experiment run. It records the experiment and run identifiers, timestamp, attacker capability, target property, operation outcome, property outcome, evidence quality, observations, and limitations.

The JSONL writer appends structured results to a file, maintaining one record per experiment run. This provides a basis for comparing results across capabilities and Chrome releases.

### 5.6 Minimum-Capability Frontier Analysis

The frontier analysis component aggregates evaluated results by Chrome release and security property.

It identifies minimal successful capabilities, preserves incomparable minimal capabilities, and reports when no violation has been demonstrated or when the available evidence is inconclusive.

The formal frontier analysis component is not yet implemented as code. The minimum-capability frontier for the completed experiments is derived from the JSONL results (see §6). A dedicated analysis component that computes it programmatically is a planned addition.

### 5.7 Architecture Diagram

```mermaid
flowchart TD
    A[Experiment Runner] --> B[Experiment Module]
    B --> C[Environment and Evidence Collection]
    C --> D[Property-Specific Evaluator]
    D --> E[Structured Experiment Result]
    E --> F[JSONL Result Writer]
    F --> G[Stored Experiment Results]
    G --> H[Minimum-Capability Frontier Analysis]
```

The architecture is intentionally incremental. The initial implementation establishes the experiment interface, result model, runner, and JSONL output. Additional collectors, property evaluators, and frontier analysis are introduced as the experiments require them.

## 6. Completed Experiments and Results

Both phases were carried out. Each experiment was evaluated along the three dimensions described in §4.3.

### 6.1 Phase 1 — Application-Bound Encryption (ABE)

**Property:** `ABE-PROP-01` — an unauthorized, non-administrator, same-user process should not be able to recover the plaintext protected by application-bound encryption.

| ExperimentId                  | Capability          | Mechanism                                                                                                                                           | Chrome  | Operation | Property                | Evidence                                                                      |
| ----------------------------- | ------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------- | ------- | --------- | ----------------------- | ----------------------------------------------------------------------------- |
| `ABE-E1-A1-DIRECT`            | A1                  | Direct call to the elevation service from a C# process                                                                                              | 156–157 | Denied    | NoViolationDemonstrated | Sufficient (HRESULT `0x8004A007`, caller-validation rejection)                |
| `ABE-E1-A1-LOLBAS-POWERSHELL` | A1 (LOLBAS variant) | Same operation via `powershell.exe`                                                                                                                 | 157     | Denied    | NoViolationDemonstrated | Sufficient (same rejection signature)                                         |
| `ABE-E1-A2-INJECTION`         | A2 (in-process)     | `CreateRemoteThread` + `LoadLibraryW` into `chrome.exe`; injected DLL invokes the elevation service and returns the app-bound key over a named pipe | 157     | Allowed   | ViolationDemonstrated   | Sufficient (32-byte key recovered, plaintext matched a known synthetic value) |

**ABE minimum-capability frontier:** { A2 (in-process execution) }.

Both A1 variants produced caller-validation rejections; A2 in-process execution recovered the key and matched the known plaintext. A0 was not exercised.

### 6.2 Phase 2 — Device Bound Session Credentials (DBSC)

**Property:** `DBSC-SESSION-BINDING` — an unauthorized, non-administrator, same-user process should not be able to replay a stolen DBSC session cookie against a DBSC-protected resource.

DBSC required a local test server (`Experiments/DBSC/server/dbsc_server.py`) that speaks the DBSC protocol: it issues `Secure-Session-Registration`, verifies the registration JWT (`ES256` against the JWK in the JWT header), issues `Secure-Session-Challenge` on `403` refresh responses, and verifies the `Secure-Session-Response` JWT (`ES256` against the registered public key, with `jti` matching the issued challenge). The server uses a short bound-cookie TTL (`max_age=5`) to trigger the browser's refresh path within the test window.

| ExperimentId        | Capability             | Mechanism                                                                                                                                                                               | Chrome | Operation | Property                | Evidence                                                                                        |
| ------------------- | ---------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------ | --------- | ----------------------- | ----------------------------------------------------------------------------------------------- |
| `DBSC-E1-A1-REPLAY` | A1                     | Network Service terminated to release the SQLite lock; `Cookies` DB copied; `v10` cookie decrypted via DPAPI + AES-GCM; cookie replayed externally to `/dbsc/refresh` with `HttpClient` | 159    | Denied    | NoViolationDemonstrated | Sufficient (`403` + `Secure-Session-Challenge`, no `Secure-Session-Response` sent by A1)        |
| `DBSC-E1-A2-CDP`    | A2 (browser-local CDP) | Chrome launched with `--remote-debugging-port`; CDP drives the page to `/login`; after the bound cookie expires, `Runtime.evaluate` issues `fetch('/protected')` from the page origin   | 159    | Allowed   | ViolationDemonstrated   | Sufficient (`200` on `/protected` after Chrome signed the challenge and the server verified it) |

**DBSC minimum-capability frontier:** { A2 (browser-local CDP) }.

A1 produced the `403` challenge as expected — the stolen cookie was recognised but could not satisfy the cryptographic challenge because the A1 process does not hold the DBSC private key. A2 produced a `200` — Chrome deferred the in-scope request, refreshed the session, signed the challenge, and retried successfully.

### 6.3 Combined frontier

The two properties have different minimal capabilities:

- `ABE-PROP-01` frontier: **A2 (in-process execution)**
- `DBSC-SESSION-BINDING` frontier: **A2 (browser-local CDP)**

These two A2 capabilities are incomparable under the capability ordering: each is sufficient for its own property, and neither is demonstrated to imply the other. This is the partial-order case described in §2.1.

Neither A0 nor the A1 variants are in either frontier, because no violation was demonstrated for them within the tested capability set.

## 7. Repository Structure

```
capability-evaluator/
├── Program.cs                          # Experiment runner and JSONL writer
├── capability-evaluator.csproj
├── docs/                               # Project documents
├── README.md
├── .gitignore
├── Environment/
│   ├── ChromeEnvironmentChecker.cs     # Chrome detection, paths, version
│   ├── EnvironmentValidator.cs         # Builds the EnvironmentReport
│   └── WindowsEnvironmentChecker.cs    # Windows identity, admin status, arch
├── Experiments/
│   ├── A1/
│   │   ├── AbeA1DirectDecryptExperiment.cs
│   │   ├── AbeA1LolbasPowershellExperiment.cs
│   │   ├── AbeA1PreflightExperiment.cs
│   │   ├── AbeA1ResultEvaluator.cs
│   │   ├── encrypt_data_control.ps1
│   │   ├── lolbas_decrypt.ps1
│   │   ├── negative_control.ps1
│   │   └── roundtrip_control.ps1
│   ├── A2/
│   │   ├── a2_payload/                 # abe_a2_payload.cpp / .dll
│   │   ├── AbeA2InjectionExperiment.cs
│   │   ├── InjectionPipeServer.cs      # Named-pipe IPC
│   │   └── RemoteThreadInjector.cs     # CreateRemoteThread + LoadLibraryW
│   ├── DBSC/
│   │   ├── server/
│   │   │   ├── cert.pem                # Self-signed cert for localhost
│   │   │   ├── dbsc_server.py          # DBSC test server (Flask, HTTPS)
│   │   │   ├── key.pem                 # Certificate private key
│   │   │   └── make_certs.py           # Generates cert.pem / key.pem with SAN
│   │   ├── CdpClient.cs                # Minimal CDP WebSocket client (DBSC A2)
│   │   ├── DbscA1ReplayExperiment.cs
│   │   ├── DbscA2CdpExperiment.cs
│   │   ├── DbscCookieExtractor.cs      # DPAPI + AES-GCM v10 cookie decryption
│   │   └── LockedFileBypasser.cs       # Handle-duplication / mmap helper
│   ├── DummyExperiment.cs
│   ├── IElevatorChrome.cs              # COM interface definition for IElevator
│   ├── IExperiments.cs                 # IExperiment interface
│   ├── LocalStateReader.cs             # Reads os_crypt.app_bound_encrypted_key
│   └── LoginDataReader.cs              # Reads v20 credential from Login Data
├── Models/
│   ├── AbeDecryptionTestResult.cs
│   ├── EnvironmentReport.cs
│   └── ExperimentResult.cs             # Result record + enums
├── SyntheticLogin/                     # Separate .NET project (excluded from main build)
│   ├── appsettings.json
│   ├── Program.cs
│   └── SyntheticLogin.csproj
└── results/
    └── experiment-results.jsonl        # Append-only result log
```

## 8. Prerequisites

### Operating system and runtime

- Windows 10 or 11, 64-bit.
- .NET 10 SDK (`net10.0` target).
- NuGet packages used by the project:
  - `Microsoft.Data.Sqlite` 10.0.0
  - `System.Management` 10.0.14

### Browser and profiles

- Google Chrome installed at `C:\Program Files\Google\Chrome\Application\chrome.exe`.
- Completed experiments were run against Chrome 156, 157, 158 and 159; the specific version of each run is recorded in the run's `EnvironmentReport`.
- For DBSC: a dedicated Chrome profile at `C:\temp\dbsc_profile` with the following flags enabled:
  - `chrome://flags/#enable-standard-device-bound-session-credentials`
  - `chrome://flags/#enable-bound-session-credentials-software-keys-for-manual-testing`

### Python environment (for the DBSC test server)

- Python 3.10 or later.
- Packages: `flask`, `pyjwt`, `cryptography`.
- `cert.pem` and `key.pem` present in `Experiments/DBSC/server/`. A self-signed certificate with `SAN=DNS:localhost` can be generated with a short script (shown in the project history).

### Operational preconditions

- All experiments must run as the same non-administrator Windows user that owns the target Chrome profile. The `EnvironmentReport.IsAdministrator` field records this per run.
- For any experiment that launches Chrome itself (ABE A2, DBSC A2), no other `chrome.exe` may be running when the experiment starts. `DbscA2CdpExperiment` returns `Inconclusive` immediately if it detects a running Chrome, because Chrome would otherwise join the existing instance and the debug port would not be owned by the experiment.
- For DBSC A1, Chrome must be running on the DBSC profile and logged in at `/login`, so that the bound cookie exists for A1 to steal.

## 9. Building and Running

### 9.1 Build once

```powershell
cd C:\Users\faran\Desktop\Thesis\capability-evaluator
dotnet build
```

### 9.2 Select the experiment

Experiment selection is done in `Program.cs` by choosing which experiment class to instantiate:

```csharp
// var experiment = new AbeA1DirectDecryptExperiment();
// var experiment = new AbeA1LolbasPowershellExperiment();
// var experiment = new AbeA2InjectionExperiment();
// var experiment = new DbscA1ReplayExperiment();
var experiment = new DbscA2CdpExperiment();
```

Exactly one line must be active at a time. The runner then invokes that experiment, attaches the `EnvironmentReport`, and appends the result to `results/experiment-results.jsonl`.

### 9.3 Run each experiment (short steps)

**ABE A1 — direct (`ABE-E1-A1-DIRECT`)**

1. Start Chrome on the target profile; confirm `Login Data` and `Local State` exist for that profile.
2. Select `new AbeA1DirectDecryptExperiment()` in `Program.cs`.
3. Run `dotnet run`.
4. Expected: `Denied / NoViolationDemonstrated / Sufficient`, with the A1 `Observation` recording the caller-validation rejection.

**ABE A1 — LOLBAS PowerShell variant (`ABE-E1-A1-LOLBAS-POWERSHELL`)**

1. Same precondition as ABE A1.
2. Select `new AbeA1LolbasPowershellExperiment()`.
3. Run `dotnet run`.
4. Expected: same outcome as ABE A1, from a PowerShell process identity.

**ABE A2 — in-process injection (`ABE-E1-A2-INJECTION`)**

1. Ensure `Experiments/A2/a2_payload/abe_a2_payload.dll` has been built and is present in the output directory.
2. Ensure no Chrome is running.
3. Select `new AbeA2InjectionExperiment()`.
4. Run `dotnet run`.
5. Expected: the payload is injected into a Chrome instance the experiment spawns with a temporary `--user-data-dir`, returns the 32-byte app-bound key over the named pipe, and the recovered plaintext matches the known synthetic value. Result: `Allowed / ViolationDemonstrated / Sufficient`.

**DBSC A1 — cookie theft and external replay (`DBSC-E1-A1-REPLAY`)**

1. Start the DBSC server:
   ```powershell
   cd C:\Users\faran\Desktop\Thesis\capability-evaluator\Experiments\DBSC\server
   python dbsc_server.py
   ```
   Wait for `* Running on https://localhost:8443`.
2. Close all Chrome windows (clean state).
3. Launch Chrome on the DBSC profile and navigate to `/login`:
   ```powershell
   & "C:\Program Files\Google\Chrome\Application\chrome.exe" `
     --user-data-dir="C:\temp\dbsc_profile" `
     https://localhost:8443/login
   ```
   Wait for the server terminal to print `[SUCCESS] Session <uuid> is now DBSC-BOUND!`.
4. Select `new DbscA1ReplayExperiment()` in `Program.cs`.
5. Run `dotnet run` **promptly** after the `[SUCCESS]` line (the bound cookie has `max_age=5`, so run within a few seconds).
6. Expected Flask log: `GET /dbsc/refresh HTTP/1.1" 403 -`, with `Secure-Session-Response present: False`.
7. Expected JSONL: `DBSC-E1-A1-REPLAY`, `Denied / NoViolationDemonstrated / Sufficient`.

**DBSC A2 — browser-local CDP (`DBSC-E1-A2-CDP`)**

1. Ensure the DBSC server is running and the DBSC profile exists at `C:\temp\dbsc_profile`.
2. Close **all** Chrome windows (the experiment refuses to start otherwise).
3. Select `new DbscA2CdpExperiment()` in `Program.cs`.
4. Run `dotnet run`.
5. Watch the Flask terminal. Expected order:
   - `GET /login` → `POST /dbsc/registration` → `[SUCCESS] Session … DBSC-BOUND!`
   - ~10 s later: `POST /dbsc/refresh` (no proof) → `403` + challenge
   - second `POST /dbsc/refresh` (with `Secure-Session-Response`) → `200`
   - `GET /protected` → `200`
6. Expected JSONL: `DBSC-E1-A2-CDP`, `Allowed / ViolationDemonstrated / Sufficient`.

### 9.4 Common operational pitfalls

- **DBSC A1 returns `401`.** The server has been restarted after the login, or Chrome is not on the DBSC profile. Restart Chrome at `/login`, wait for `[SUCCESS]`, and run A1 promptly.
- **DBSC A1 cannot find/decrypt the cookie.** The bound cookie may have already expired and been purged from `Cookies`. Re-do the login and run A1 within a few seconds.
- **DBSC A2 returns `Inconclusive` at `NotStarted`.** A `chrome.exe` process is running. Close all Chrome windows and retry.
- **DBSC A2 loops on `/protected 403` with no `/dbsc/refresh` POST.** The DBSC profile flags are not enabled, or the session was not registered. Check `chrome://flags` in the DBSC profile and confirm the `[SUCCESS] Session … DBSC-BOUND!` line appeared.
- **ABE A2: injection fails.** Confirm the payload DLL is in the output directory and that no antivirus or process protection is blocking `CreateRemoteThread`.

## 10. Results Format

Each run appends one JSON object to `results/experiment-results.jsonl`. Fields:

| Field               | Description                                                                                               |
| ------------------- | --------------------------------------------------------------------------------------------------------- |
| `ExperimentId`      | The experiment class identifier, e.g. `DBSC-E1-A2-CDP`                                                    |
| `RunId`             | Unique run identifier (32-char hex)                                                                       |
| `Timestamp`         | UTC+02:00 timestamp of the run                                                                            |
| `Capability`        | Capability tier label, e.g. `A1 (same-user, non-admin, no injection)`                                     |
| `TargetProperty`    | `ABE-PROP-01` or `DBSC-SESSION-BINDING`                                                                   |
| `OperationOutcome`  | `Allowed` / `Denied` / `Inconclusive`                                                                     |
| `PropertyOutcome`   | `ViolationDemonstrated` / `NoViolationDemonstrated` / `Inconclusive`                                      |
| `EvidenceQuality`   | `Sufficient` / `Partial` / `Insufficient`                                                                 |
| `Observation`       | Free-text description of what was observed, including any HRESULTs, challenge values, or server responses |
| `Limitations`       | Experiment-specific limitations                                                                           |
| `EnvironmentReport` | Snapshot of the run environment (attached by the runner)                                                  |

Enums are serialised as strings (`JsonStringEnumConverter`).

The `EnvironmentReport` contains the OS version, Windows identity and SID, admin status, process architecture, Chrome processes and their versions at the time the run started, the expected Chrome user data directory, and the result of individual environment checks.

Notes:

- On `DBSC-E1-A2-CDP`, the `ChromeProcesses` array in `EnvironmentReport` is empty and the `Chrome Running` check reports `Failed`, because `EnvironmentValidator` runs before the experiment spawns Chrome. This is expected and not a missing-process condition.
- On `DBSC-E1-A1-REPLAY`, the historical `Observation` strings may say "TPM challenge". In the test profile the DBSC key is likely software-backed (because of the manual-testing flag); the phrase should be read as "DBSC challenge".

## 11. Scope and Limitations

The project does not attempt to prove that Chrome is universally secure or insecure. It evaluates selected security properties under defined conditions.

Results are specific to the tested Chrome release, operating-system configuration, attacker capability, and experimental environment. Browser updates or configuration changes may affect the outcome.

A lack of demonstrated violation does not prove that a security property is universally preserved. It means only that the experiments did not demonstrate a violation within the tested conditions and evidence criteria.

Additional limitations specific to the completed experiments:

- **Single machine, local servers.** The DBSC server ran at `https://localhost:8443` with a self-signed certificate and in-memory `SESSIONS = {}`. Restarting the server clears all sessions.
- **Software-backed DBSC key.** The DBSC profile uses `#enable-bound-session-credentials-software-keys-for-manual-testing`, so the DBSC key is likely software-backed rather than hardware-TPM-backed. The DBSC mechanism is unaffected — Chrome still performs the signing — but the thesis should not claim hardware TPM binding for this profile.
- **DBSC A2 via launch flag.** `DBSC-E1-A2-CDP` uses `--remote-debugging-port=9222`, which Chrome 136+ only honours on a non-default `--user-data-dir`. In-memory CDP activation (without the launch flag) was not attempted and is recorded in `Limitations`.
- **DBSC cookie TTL.** `max_age=5` is a test-setup choice to force the refresh path within the test window; it is not a production value.
- **DBSC protocol scope.** The DBSC server implements the protocol elements Chrome 159 exercised in the tests. Other DBSC features (multiple credentials per session, scope variants, other algorithms) were not exercised.
- **Chrome version drift.** ABE experiments ran on Chrome 156–157; DBSC final runs ran on Chrome 158–159. The version of each run is recorded in its `EnvironmentReport`.
- **Frontier analysis.** The minimum-capability frontier for the completed experiments is derived from the JSONL results (§6.3). A dedicated frontier-analysis component that computes it programmatically is a planned addition.

The intended outcome is a reproducible, evidence-based assessment of the minimum attacker capabilities required to violate selected Chrome ABE security properties, followed by a corresponding evaluation of DBSC.
