```markdown
# DBSC Experiment 1 (A2) — Technical Reference

**Purpose.** Bookkeeping for the A2 tier of the Device Bound Session Credentials (DBSC) evaluation: environment, the browser-local CDP capability, the C# orchestrator implementation, evidence, and run instructions.

**Status.** Concluded. Chrome was launched with a remote debugging port, connected over CDP, and driven to fetch the in-scope `/protected` endpoint after the bound cookie expired. Chrome deferred the request, refreshed the DBSC session, signed the server's challenge, and `/protected` returned `200`.

> **Terminology note.** The test profile uses `#enable-bound-session-credentials-software-keys-for-manual-testing`, so the DBSC key is likely software-backed in this profile rather than hardware-TPM-backed. The security mechanism is still Chrome's DBSC signing/verification; the thesis should say "DBSC-bound (software-backed key in this test profile)" rather than "hardware TPM-bound".

---

## 1. Research Objective and Threat Model

**Security Property — DBSC-SESSION-BINDING:**

> An unauthorized, non-administrator process running under the same Windows user as Chrome should not be able to access a DBSC-protected resource by replaying a stolen session cookie.

**The A2 threat model:**
Same-user, non-admin, with a browser-local capability — in this experiment, Chrome DevTools Protocol (CDP) exposed on a debug port. No admin privileges, no SYSTEM, no DBSC key extraction, no cookie theft required.

**Why A2 is different from A1.** A1 uses an external `HttpClient` carrying only the stolen cookie. A1 is refused because it cannot sign the server's challenge — it does not hold the DBSC private key. A2 does not steal or forge anything: it makes Chrome issue the request from the page's origin, so Chrome's own `DeviceBoundSessionManager` handles the DBSC refresh and signs the challenge on the attacker's behalf ("session riding").

**Why this matters for the threat model.** DBSC is designed to stop remote session theft: taking a cookie off the device and replaying it elsewhere. A2 shows what happens when the attacker is on the device and can drive the browser itself. The bypass does not exfiltrate the session, extract the key, or allow replay from another machine — it only grants access while the victim's live browser session is running.

**How it relates to ABE A2.** ABE A2 was in-process DLL injection (`CreateRemoteThread + LoadLibraryW`) calling a COM interface. DBSC A2 uses CDP, not injection. These are two different capabilities in the same A2 tier and are treated as incomparable in the capability model.

---

## 2. Environment and Protocol Requirements

- **Server:** the same final local Python Flask HTTPS server (`dbsc_server.py`) used for the final A1 run.
- **Browser:** Google Chrome `159.0.8154.59` on Windows, profile `C:\temp\dbsc_profile`.
- **Chrome flags used for the DBSC profile:**
  - `chrome://flags/#enable-standard-device-bound-session-credentials`
  - `chrome://flags/#enable-bound-session-credentials-software-keys-for-manual-testing`
- **Certificates:** self-signed `cert.pem` and `key.pem` in the server directory (`SAN=DNS:localhost`), with Chrome launched using `--ignore-certificate-errors`.
- **Debug port:** `--remote-debugging-port=9222`. Chrome 136+ only honours this on a non-default `--user-data-dir`; `C:\temp\dbsc_profile` is non-default.
- **Server behavior required for the experiment:**
  - `/login` sets `__Host-dbsc-session=<session_id>` with `max_age=5` and emits `Secure-Session-Registration`.
  - `/dbsc/registration` verifies Chrome's registration JWT (`ES256`) using the JWK in the JWT header, stores the public key, and returns the config JSON including `credentials[0].attributes`.
  - `/dbsc/refresh` returns `403` + `Secure-Session-Challenge: "<challenge>";id="<session_id>"` when no proof is present; verifies `Secure-Session-Response` (`ES256` against the stored public key) and checks `jti == issued challenge`; returns `200` on success.
  - `/protected` returns `200` only when the session has a verified DBSC refresh; otherwise returns a `403` challenge or `401` for unknown session.

**Why each detail matters.** These are the protocol conditions Chrome 159 enforces:

- `credentials[0].attributes` — without it Chromium drops the cookie credential and the session has no bound cookie to track, so Chrome never refreshes.
- `403` (not `401`) for the refresh challenge — this is the status Chrome acts on in the refresh flow.
- `"<challenge>";id="<sid>"` (Structured Field List) — the format Chrome parses.
- `jti` = issued challenge — Chrome's `Secure-Session-Response` JWT carries the challenge in its `jti` claim.
- `max_age=5` — Chrome only triggers refresh when the bound cookie is missing or expired.
- `/protected` (in scope) vs `/dbsc/refresh` (excluded from scope) — Chrome defers in-scope requests and uses `/dbsc/refresh` for the proof exchange.

**Note on the server build.** The final A2 run and the final A1 run used the same final `dbsc_server.py` (real ES256/JWK verification, `attributes` in the config, correct `403` challenge format). That is what makes the A1/A2 pair comparable.

---

## 3. Phase 1 — Proving the Session Is DBSC-Bound

The registration handshake is identical to A1:

1. Chrome opens `https://localhost:8443/login` (driven by CDP `Page.navigate`).
2. Server responds with `Set-Cookie: __Host-dbsc-session=<uuid>; Secure; HttpOnly; SameSite=Lax; Path=/; Max-Age=5` and `Secure-Session-Registration`.
3. Chrome generates an ES256 key pair and POSTs to `/dbsc/registration` with `Secure-Session-Response` containing a signed JWT whose header includes the public JWK.
4. Server verifies the JWT signature, stores the public key, and returns the config JSON (including `credentials[].attributes`).
5. Server prints `[SUCCESS] Session <uuid> is now DBSC-BOUND!`.

**Verification evidence (server log):**
```

[INFO] Registration JWT claims: {'aud': 'https://localhost:8443/dbsc/registration', 'jti': '<reg-challenge>'}
[SUCCESS] Session <uuid> is now DBSC-BOUND!
[INFO] Public Key JWK: {'crv': 'P-256', 'kty': 'EC', 'x': '...', 'y': '...'}
[DEBUG] credentials[0].attributes present: True

```

---

## 4. Phase 2 — A2 Attack Implementation

Implemented in:
- `Experiments/DbscA2CdpExperiment.cs` (`ExperimentId = "DBSC-E1-A2-CDP"`)
- `Experiments/CdpClient.cs` (minimal CDP WebSocket client)

### 4.1 Preconditions check

`RunAsync`:
- Confirms `C:\temp\dbsc_profile` exists.
- Confirms no `chrome.exe` is running. If any Chrome process is detected, returns `Inconclusive` immediately — otherwise Chrome would join the existing instance and the debug port would not be owned by the experiment.

### 4.2 Launching Chrome with a debug port

Starts Chrome with:

```

chrome.exe --user-data-dir="C:\temp\dbsc_profile"
--remote-debugging-port=9222
--remote-allow-origins=\*
--no-first-run --no-default-browser-check
--ignore-certificate-errors
about:blank

````

### 4.3 Connecting over CDP

- Polls `http://localhost:9222/json` for a page target with a `webSocketDebuggerUrl` (15 s timeout).
- `CdpClient.ConnectAsync(wsUri)` opens the WebSocket and starts a receive loop.
- `CdpClient.SendAsync(method, params)` sends JSON-RPC commands and awaits the matching `id` response.

### 4.4 Driving registration via CDP

- `Page.enable`
- `Page.navigate` to `https://localhost:8443/login`
- Waits 3 seconds for the asynchronous DBSC registration to complete (`POST /dbsc/registration`).

### 4.5 Waiting for the bound cookie to expire

- Waits an additional 7 seconds. The server set the bound cookie with `max_age=5`, so by now it has expired and Chrome considers the bound credential missing.

### 4.6 Triggering the DBSC refresh via `Runtime.evaluate`

Polls up to 60 times (500 ms between attempts) with:

```js
(async () => {
  const r = await fetch('/protected', { credentials: 'same-origin' });
  const body = await r.text();
  return JSON.stringify({ status: r.status, body });
})()
````

`awaitPromise: true`, `returnByValue: true`.

What happens inside Chrome:

1. Chrome sees an in-scope URL (`/protected`) with the bound cookie missing → **defers** the fetch.
2. Chrome sends `POST /dbsc/refresh` with `Sec-Secure-Session-Id` and no proof → server responds `403` + `Secure-Session-Challenge`.
3. Chrome signs the challenge with the DBSC private key → sends a second `POST /dbsc/refresh` with `Secure-Session-Response`.
4. Server verifies ES256 signature against the stored public key and checks `jti == issued challenge` → `200` + fresh cookie.
5. Chrome retries the deferred `/protected` fetch with the fresh cookie → `200`.
6. The fetch resolves in the page with `{status: 200, body: "Access granted to protected resource (DBSC verified)"}`. `Runtime.evaluate` returns this string to the C# orchestrator.

**Critical code property:** the C# client never builds, signs, or sends a `Secure-Session-Response` header, and never touches DBSC key material. The only actor that can produce the proof is Chrome itself.

### 4.7 Result classification

On `status == 200`:

- `OperationOutcome: Allowed`
- `PropertyOutcome: ViolationDemonstrated`
- `EvidenceQuality: Sufficient`

On timeout or infrastructure failure:

- `Inconclusive / Inconclusive / Insufficient`

---

## 5. Evidence from the Final A2 Run

**Run ID:** `00b5cc2281cc4ac88acc747142ba225f`
**Session ID:** `bc1f2c7b-c157-4364-85a5-c373ca685b64`
**Challenge:** `f48bcc88-5e1e-49de-b59e-10a698b05118`

Server log excerpt:

```
[INFO] /login: new session bc1f2c7b-... (registration challenge=ac9a1f9d-...)
[SUCCESS] Session bc1f2c7b-... is now DBSC-BOUND!
[INFO] Public Key JWK: {'crv': 'P-256', 'kty': 'EC', 'x': 'xOqAH1dKjRMdH6Iw2ayMYv7IcceeOiys-DbAI_RtfVg', 'y': 'MwzmmOreGajMTSR_3zm22vpKKh20u6TRiOtflNLQCcc'}
[DEBUG] credentials[0].attributes present: True
"POST /dbsc/registration HTTP/1.1" 200 -

[DEBUG] /dbsc/refresh method=POST path=/dbsc/refresh
[DEBUG] bound cookie present: False value=None
[DEBUG] fallback session-id header: 'bc1f2c7b-...'
[INFO] /dbsc/refresh sid='bc1f2c7b-...'
[DEBUG] session state: public_key_present=True verified_refresh=False challenge=None
[DEBUG] Secure-Session-Response present: False
[403] Challenge for session bc1f2c7b-...: f48bcc88-5e1e-49de-b59e-10a698b05118
"POST /dbsc/refresh HTTP/1.1" 403 -

[DEBUG] /dbsc/refresh method=POST path=/dbsc/refresh
[DEBUG] bound cookie present: False value=None
[INFO] /dbsc/refresh sid='bc1f2c7b-...'
[DEBUG] session state: public_key_present=True verified_refresh=False challenge='f48bcc88-...'
[DEBUG] Secure-Session-Response present: True
[INFO] Refresh JWT claims: {'aud': 'https://localhost:8443/dbsc/refresh', 'jti': 'f48bcc88-5e1e-49de-b59e-10a698b05118'}
[INFO] Issued challenge was: 'f48bcc88-5e1e-49de-b59e-10a698b05118'
[SUCCESS] Valid DBSC-signed proof received! You have access.
"POST /dbsc/refresh HTTP/1.1" 200 -

[DEBUG] /protected: bound cookie present=True value='bc1f2c7b-...'
[DEBUG] /protected: session state public_key_present=True verified_refresh=True
[200] /protected: session bc1f2c7b-... verified
"GET /protected HTTP/1.1" 200 -
```

Note that there is **no** `GET /protected 403` in the sequence. Chrome deferred the fetch before it ever left the browser — that is the fingerprint of Chrome's DBSC logic executing.

JSONL entry:

```
ExperimentId:      DBSC-E1-A2-CDP
RunId:             00b5cc2281cc4ac88acc747142ba225f
Capability:        A2 (same-user, non-admin, browser-local CDP)
TargetProperty:    DBSC-SESSION-BINDING
OperationOutcome:  Allowed
PropertyOutcome:   ViolationDemonstrated
EvidenceQuality:   Sufficient
Observation:       CDP-launched Chrome on C:\temp\dbsc_profile with --remote-debugging-port=9222. Connected via CDP WebSocket. Navigated to /login; Chrome registered the DBSC session. Waited for the bound cookie (max_age=5) to expire. fetch('/protected', same-origin) returned 200 on attempt 1/60. Body: 'Access granted to protected resource (DBSC verified)'. The server's /protected only returns 200 after /dbsc/refresh verified a valid ES256 Secure-Session-Response JWT against the registered JWK and the issued challenge. The A1 boundary (cookie-only external replay -> 403) was crossed by the A2 browser-local CDP capability.
Limitations:       Single-machine test against a local DBSC server. CDP exposed via --remote-debugging-port; in-memory CDP activation was not attempted. The DBSC key may be software-backed due to the manual-testing flag in the profile; the bypass is attributable to Chrome's in-browser signing, not to key storage location.
```

**Why the result is not fabricated:**

1. The challenge `f48bcc88-...` is a fresh random UUID generated per 403. A hardcoded proof cannot match a fresh value.
2. The server verified `jwt.decode(proof, sess["public_key"], algorithms=["ES256"])` and checked `provided jti == issued challenge`. Both passed.
3. The C# client contains no code path to construct or send a `Secure-Session-Response` header.
4. The Flask log and the JSONL are independent outputs of two different processes.

---

## 6. How to Run A2

### Step 1 — Generate certificates (once)

If `cert.pem` and `key.pem` do not exist in the server directory, generate them:

```powershell
cd C:\Users\faran\Desktop\Thesis\capability-evaluator\Experiments\DBSC\server
python make_cert.py
```

The cert must have `SAN=DNS:localhost`.

### Step 2 — Start the server

```powershell
cd C:\Users\faran\Desktop\Thesis\capability-evaluator\Experiments\DBSC\server
python dbsc_server.py
```

Wait for:

```
* Running on https://localhost:8443
```

### Step 3 — Close all Chrome windows

**Required.** The experiment launches its own Chrome on the DBSC profile with `--remote-debugging-port=9222`. If any `chrome.exe` is running, `DbscA2CdpExperiment` returns `Inconclusive` at `NotStarted`, because the debug port would not be owned by the experiment's Chrome instance.

### Step 4 — Select A2 in `Program.cs`

```csharp
var experiment = new DbscA2CdpExperiment();
```

### Step 5 — Run the evaluator

```powershell
dotnet run
```

The experiment will:

- Launch Chrome on `C:\temp\dbsc_profile` with `--remote-debugging-port=9222`.
- Navigate to `/login` (Chrome registers the DBSC session).
- Wait 3 s (registration) + 7 s (bound cookie expiry).
- Issue `fetch('/protected')` from the page origin.
- Read the response, classify, and append a JSONL line.

### Step 6 — Confirm the result

**Flask terminal should show (in order):**

```
[SUCCESS] Session <uuid> is now DBSC-BOUND!
[DEBUG] /dbsc/refresh method=POST path=/dbsc/refresh
[DEBUG] bound cookie present: False value=None
[DEBUG] Secure-Session-Response present: False
[403] Challenge for session <uuid>: <challenge> (no Secure-Session-Response)
"POST /dbsc/refresh HTTP/1.1" 403 -

[DEBUG] /dbsc/refresh method=POST path=/dbsc/refresh
[DEBUG] Secure-Session-Response present: True
[INFO] Refresh JWT claims: {'aud': 'https://localhost:8443/dbsc/refresh', 'jti': '<challenge>'}
[INFO] Issued challenge was: '<challenge>'
[SUCCESS] Valid DBSC-signed proof received! You have access.
"POST /dbsc/refresh HTTP/1.1" 200 -

[200] /protected: session <uuid> verified
"GET /protected HTTP/1.1" 200 -
```

**`results/experiment-results.jsonl` should contain a new line** with `ExperimentId: DBSC-E1-A2-CDP`, `OperationOutcome: Allowed`, `PropertyOutcome: ViolationDemonstrated`, `EvidenceQuality: Sufficient`.

### Step 7 — If something goes wrong

| Observation                                                                  | Cause                                                                                                               | Fix                                                                                                                     |
| ---------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------- |
| `Inconclusive` at `NotStarted` ("chrome.exe is already running")             | Another Chrome is running                                                                                           | Close all Chrome windows and retry                                                                                      |
| `Inconclusive` at `CdpReady` ("CDP /json did not return a page target")      | Debug port didn't open — Chrome refused `--remote-debugging-port` (default profile), or joined an existing instance | Ensure profile is `C:\temp\dbsc_profile` (non-default), close all Chrome windows                                        |
| Loops on `/protected 403` and **no** `/dbsc/refresh` POST appears in the log | DBSC flags not enabled, session not registered, or bound cookie still valid                                         | Confirm `chrome://flags` in the DBSC profile; confirm `[SUCCESS] Session ... DBSC-BOUND!` appeared; confirm `max_age=5` |
| `/dbsc/refresh` POST appears but no `Secure-Session-Response`                | Challenge format mismatch, or Chrome rejected the session config                                                    | Check the `Secure-Session-Challenge` header wire value in the log; confirm `attributes` present                         |
| `Challenge mismatch` in the log                                              | Chrome used a different claim than expected                                                                         | Check `Refresh JWT claims` line — should be `jti` == issued challenge                                                   |

---

## 7. Limitations

- **Single machine, local server.** The DBSC server ran at `https://localhost:8443` with a self-signed certificate and in-memory `SESSIONS = {}`. Restarting the server clears all sessions.
- **Software-backed DBSC key.** The DBSC profile uses `#enable-bound-session-credentials-software-keys-for-manual-testing`, so the DBSC key is likely software-backed rather than hardware-TPM-backed. The DBSC mechanism is unaffected — Chrome still performs the signing — but the thesis should not claim hardware TPM binding for this profile.
- **CDP exposed via launch flag.** The experiment uses `--remote-debugging-port=9222`. In-memory CDP activation (the SpecterOps `CDP-Enable-BOF` style, patching Chrome's flags in memory after injection) was not attempted. Chrome 136+ only permits the launch-flag variant on a non-default `--user-data-dir` — hence `C:\temp\dbsc_profile`.
- **Chrome version.** Final runs were on Chrome `159.0.8154.59`. DBSC protocol details may differ in other builds.
- **Short cookie TTL.** `max_age=5` is a test-setup choice to force the refresh path within the test window; it is not a production value.
- **Session riding, not session theft.** The A2 result demonstrates authenticated access while the browser session is live. It does not exfiltrate the session, does not extract the DBSC private key, and does not allow replay from another machine. This is consistent with DBSC's stated threat model: DBSC defends against remote session theft, not against local browser compromise.
- **Single session, single credential.** Other DBSC features (multiple credentials per session, scope variants, other algorithms) were not exercised.
- **`EnvironmentReport` on A2.** The `ChromeProcesses` array is empty and the `Chrome Running` check reports `Failed`, because `EnvironmentValidator` runs before `DbscA2CdpExperiment.RunAsync` spawns Chrome. This is expected and not a missing-process condition.
- **The `v10` cookie format.** The DBSC experiment used a `v10` cookie (DPAPI + AES-GCM), isolating DBSC from the ABE layer. A `v20` DBSC cookie would require an ABE bypass before the A1 step.
