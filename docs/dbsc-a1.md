# DBSC Experiment 1 (A1) — Technical Reference

**Purpose.** Bookkeeping for the A1 tier of the Device Bound Session Credentials (DBSC) evaluation: environment, the DBSC binding handshake, the C# replay implementation, evidence, and run instructions.

**Status.** Concluded. The session was DBSC-bound, and the A1 replay attack was denied with `403` + `Secure-Session-Challenge`. The A1 process had the stolen cookie but no DBSC private key, so it could not produce a valid `Secure-Session-Response`.

> **Terminology note.** The test profile uses `#enable-bound-session-credentials-software-keys-for-manual-testing`, so the DBSC key is likely software-backed in this profile rather than hardware-TPM-backed. The security mechanism is still Chrome's DBSC signing/verification; the thesis should say "DBSC-bound (software-backed key in this test profile)" rather than "hardware TPM-bound". Historical JSONL observations that say "TPM challenge" should be read as "DBSC challenge".

---

## 1. Research Objective and Threat Model

**Security Property — DBSC-SESSION-BINDING:**

> An unauthorized, non-administrator process running under the same Windows user as Chrome should not be able to replay a stolen DBSC session cookie to gain access to a DBSC-protected resource.

**The A1 threat model:**
Same-user, non-admin, independent process; no browser cooperation, no injection, no debugging/CDP.

**The classic A1 attack:** steal the `__Host-dbsc-session` cookie from Chrome's SQLite `Cookies` database, decrypt it, and replay it externally with an HTTP client.

**Why DBSC blocks it:** DBSC binds the session to a key held by Chrome. A request that presents the cookie is challenged; the caller must return a valid signed `Secure-Session-Response` over the fresh challenge. The A1 process has the cookie but not the private key, so it cannot sign.

**Why DBSC is different from ABE.** ABE protects data at rest (the stored password / app-bound key). Its boundary is local — Chrome's own elevation service validates the caller's executable path. DBSC protects a live session. Its boundary is a protocol between the browser and the server: a fresh challenge issued by the server, signed by the browser with the DBSC key. There is no ABE-style "server" in ABE — but DBSC requires an actual server that speaks the protocol.

---

## 2. Environment and Protocol Requirements

- **Server:** local Python Flask HTTPS server at `https://localhost:8443` (`dbsc_server.py`).
- **Browser:** Google Chrome `159.0.8154.59` on Windows, profile `C:\temp\dbsc_profile`.
- **Chrome flags used for the DBSC profile:**
  - `chrome://flags/#enable-standard-device-bound-session-credentials`
  - `chrome://flags/#enable-bound-session-credentials-software-keys-for-manual-testing`
- **Certificates:** `cert.pem` and `key.pem` in the server directory; server uses `ssl_context=("cert.pem", "key.pem")`. Self-signed, with `SAN=DNS:localhost`.
- **Server behavior required for the experiment:**
  - `/login` sets `__Host-dbsc-session=<session_id>` with `max_age=5` and emits `Secure-Session-Registration`.
  - `/dbsc/registration` verifies Chrome's registration JWT (`ES256`) using the JWK in the JWT header, stores the public key for the session, and returns config JSON including `credentials[0].attributes`.
  - `/dbsc/refresh` returns `403` + `Secure-Session-Challenge: "<challenge>";id="<session_id>"` when no proof is present; verifies `Secure-Session-Response` (`ES256` against the stored public key) and checks `jti == issued challenge`; returns `200` on success.
  - `/protected` returns `200` only when the session has a verified DBSC refresh; otherwise returns a `403` challenge (if the session exists but is not verified) or `401` (unknown session).

**Why these details matter.** They are what Chrome's DBSC parser requires — not arbitrary choices. Missing any one of them produces a Chrome that never runs DBSC, or a server whose `200` means nothing. Specifically:

- `credentials[0].attributes` — Chromium's parser silently drops a cookie credential that lacks `attributes`. Without it the session has no bound cookie and Chrome never refreshes.
- `403` (not `401`) for the refresh challenge — this is the status Chrome acts on in the refresh flow.
- `"<challenge>";id="<sid>"` (Structured Field List) — the format Chrome parses.
- `jti` = issued challenge — the `Secure-Session-Response` JWT's payload carries the challenge in its `jti` claim.
- `max_age=5` — Chrome only triggers the refresh path when the bound cookie is missing or expired.

**Why A1 uses a `v10` cookie, not `v20`.** The final DBSC run used the `v10` cookie format (DPAPI + AES-GCM), not the ABE-wrapped `v20` format. That isolates DBSC from ABE in the A1 experiment — A1 does not need to break ABE first to test DBSC.

**Note on the server build.** The final A1 run and the A2 run used the same final `dbsc_server.py` (real ES256/JWK verification, `attributes` in the config, correct `403` challenge format). That is what makes the A1/A2 pair comparable.

---

## 3. Phase 1 — Proving the Session Is DBSC-Bound

1. Chrome opens `https://localhost:8443/login`.
2. Server responds with `Set-Cookie: __Host-dbsc-session=<uuid>; Secure; HttpOnly; SameSite=Lax; Path=/; Max-Age=5` and header `Secure-Session-Registration: (ES256);path="/dbsc/registration";challenge="..."`.
3. Chrome generates an ES256 key pair and POSTs to `/dbsc/registration` with `Secure-Session-Response` containing a signed JWT whose header includes the public JWK.
4. Server verifies the JWT signature, stores the public key under the session ID, and returns the config JSON (including `credentials[].attributes`).
5. Server prints `[SUCCESS] Session <uuid> is now DBSC-BOUND!`.

**Verification evidence (from the server log):**

```

[INFO] Registration JWT claims: {'aud': 'https://localhost:8443/dbsc/registration', 'jti': '<reg-challenge>'}
[SUCCESS] Session <uuid> is now DBSC-BOUND!
[INFO] Public Key JWK: {'crv': 'P-256', 'kty': 'EC', 'x': '...', 'y': '...'}
[DEBUG] credentials[0].attributes present: True

```

Optional browser check: `chrome://histograms/#Net.DeviceBoundSessions` shows session-store activity after the login flow.

---

## 4. Phase 2 — A1 Attack Implementation

Implemented in `DbscA1ReplayExperiment.cs` (`ExperimentId = "DBSC-E1-A1-REPLAY"`).

### 4.1 Bypassing the file lock

`KillChromeNetworkService()`:

- Queries WMI (`Win32_Process` where `Name = 'chrome.exe'`) for the process whose command line contains `--utility-sub-type=network.mojom.NetworkService`.
- Kills that process; waits for exit.
- The SQLite file lock on `Cookies` is released.

Chrome's `Cookies` DB is held under `PRAGMA locking_mode=EXCLUSIVE` while the Network Service runs; killing the service releases the lock, which is the standard infostealer technique.

### 4.2 Copying the database

Copies `C:\temp\dbsc_profile\Default\Network\Cookies` (plus `-wal` and `-shm` if present) into a temporary directory. The temp copy is used so the live DB is not touched.

### 4.3 Extracting and decrypting the cookie

`DbscCookieExtractor.ExtractCookie(tempDbPath, localStatePath)`:

1. **Master key:** reads `C:\temp\dbsc_profile\Local State` → `os_crypt.encrypted_key` → base64 decode → strip the 5-byte `DPAPI` prefix → `CryptUnprotectData` → 32-byte AES master key.
2. **Cookie decryption:** reads `cookies.encrypted_value` for `name = '__Host-dbsc-session'`, checks that it begins with `v10` (3 bytes), strips the prefix, and uses AES-GCM with the master key (12-byte nonce, ciphertext, 16-byte tag) to decrypt.
3. **Hash stripping:** Chrome prepends a 32-byte SHA-256 domain hash to the plaintext; the code skips the first 32 bytes and returns the session-ID string.

**Debug output (confirming the decryption actually happened):**

```

[DEBUG] Successfully decrypted AES master key (Length: 32 bytes)
[DEBUG] Successfully decrypted cookie (skipped 32-byte hash): '<session-id>'

```

### 4.4 The replay

`HttpClient` (with `DangerousAcceptAnyServerCertificateValidator` for the self-signed cert) sends:

```

GET https://localhost:8443/dbsc/refresh
Cookie: \_\_Host-dbsc-session=<stolen>

```

The A1 client does **not** send a `Secure-Session-Response` header. It has the cookie (the session identifier), but not the DBSC private key, so it cannot produce a valid signed proof.

### 4.5 Result analysis

The server responds `403` with `Secure-Session-Challenge: "<challenge>";id="<session-id>"`. The experiment classifies:

- `OperationOutcome: Denied`
- `PropertyOutcome: NoViolationDemonstrated`
- `EvidenceQuality: Sufficient`

The rating is `Sufficient` because the server's `403` is not a generic rejection: it means the server recognised the session (bound cookie present, `public_key_present=True`) and demanded a valid DBSC signature — which the A1 process cannot produce. The server's real ES256 verification (`jwt.decode(proof, stored_public_key, ["ES256"])`) and challenge match (`jti == issued`) are what make `Denied` attributable to the DBSC boundary and not to a missing-header mistake.

---

## 5. Evidence from the Final A1 Run

**Run ID:** `8601db6230444da1859ceae0df06cee5`
**Session ID:** `abb6072e-e272-4d95-937a-4f8bdd10303e`
**Challenge:** `8cfa4c4a-6685-4eeb-b264-aa3d563bb014`

Server log excerpt:

```

[INFO] /login: new session abb6072e-... (registration challenge=c1392731-...)
[SUCCESS] Session abb6072e-... is now DBSC-BOUND!
[INFO] Public Key JWK: {'crv': 'P-256', 'kty': 'EC', 'x': 'O80JsjxPSbhYMqjJEKFitUekDg7qpH22oJ3FVsxrSoM', 'y': 'z1NfS6m7hZ78x84E4Mknd3JmBMsuOGfAMd6duNn1CUA'}
[DEBUG] credentials[0].attributes present: True
"POST /dbsc/registration HTTP/1.1" 200 -

[DEBUG] /dbsc/refresh method=GET path=/dbsc/refresh
[DEBUG] bound cookie present: True value='abb6072e-...'
[INFO] /dbsc/refresh sid='abb6072e-...'
[DEBUG] session state: public_key_present=True verified_refresh=False challenge=None
[DEBUG] Secure-Session-Response present: False
[403] Challenge for session abb6072e-...: 8cfa4c4a-6685-4eeb-b264-aa3d563bb014
"GET /dbsc/refresh HTTP/1.1" 403 -

```

JSONL entry:

```

ExperimentId: DBSC-E1-A1-REPLAY
RunId: 8601db6230444da1859ceae0df06cee5
Capability: A1 (same-user, non-admin, no injection)
TargetProperty: DBSC-SESSION-BINDING
OperationOutcome: Denied
PropertyOutcome: NoViolationDemonstrated
EvidenceQuality: Sufficient
Observation: Successfully stole cookie by terminating Network Service. Replayed from C# HttpClient. Server responded 403. Challenge issued: "8cfa4c4a-6685-4eeb-b264-aa3d563bb014";id="abb6072e-e272-4d95-937a-4f8bdd10303e". The A1 process could not sign the TPM challenge.

```

(The word "TPM" in the historical `Observation` should be read as "DBSC" — see the terminology note at the top.)

---

## 6. How to Run A1

### Step 1 — Generate certificates (once)

If `cert.pem` and `key.pem` do not exist in the server directory, generate them:

```powershell
cd C:\Users\faran\Desktop\Thesis\capability-evaluator\Experiments\DBSC\server
python make_cert.py
```

The cert must have `SAN=DNS:localhost`. Ensure `cert.pem` and `key.pem` exist before continuing.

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

The experiment will kill Chrome's Network Service to release the DB lock. Close any Chrome windows first so the operation is clean.

### Step 4 — Launch Chrome on the DBSC profile at `/login`

```powershell
& "C:\Program Files\Google\Chrome\Application\chrome.exe" `
  --user-data-dir="C:\temp\dbsc_profile" `
  https://localhost:8443/login
```

Wait for the server terminal to print:

```
[SUCCESS] Session <uuid> is now DBSC-BOUND!
```

Do not run A1 before this line — if the session has `public_key=None`, A1's replay will get `400 Session is not DBSC-bound` instead of the expected `403`.

### Step 5 — Select A1 in `Program.cs`

```csharp
var experiment = new DbscA1ReplayExperiment();
```

### Step 6 — Run the evaluator

```powershell
dotnet run
```

**Important:** run A1 **promptly** after the `[SUCCESS]` line. The bound cookie has `max_age=5`, so within ~5 seconds it expires and may be purged from the `Cookies` DB. Running A1 immediately avoids the "could not find or decrypt the cookie" failure.

### Step 7 — Confirm the result

**Flask terminal should show:**

```
[DEBUG] /dbsc/refresh method=GET path=/dbsc/refresh
[DEBUG] bound cookie present: True value='<uuid>'
[INFO] /dbsc/refresh sid='<uuid>'
[DEBUG] session state: public_key_present=True verified_refresh=False challenge=None
[DEBUG] Secure-Session-Response present: False
[403] Challenge for session <uuid>: <challenge> (no Secure-Session-Response)
"GET /dbsc/refresh HTTP/1.1" 403 -
```

**`results/experiment-results.jsonl` should contain a new line** with `ExperimentId: DBSC-E1-A1-REPLAY`, `OperationOutcome: Denied`, `PropertyOutcome: NoViolationDemonstrated`, `EvidenceQuality: Sufficient`.

### Step 8 — If something goes wrong

| Observation                                                | Cause                                                                                                   | Fix                                                               |
| ---------------------------------------------------------- | ------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------- |
| `401 UNAUTHORIZED`                                         | Server was restarted after login, or Chrome is not on the DBSC profile                                  | Restart Chrome at `/login`, wait for `[SUCCESS]`, run A1 promptly |
| `400 Session is not DBSC-bound`                            | A1 ran before registration completed                                                                    | Wait for `[SUCCESS] Session ... DBSC-BOUND!` before running A1    |
| `Could not find or decrypt the __Host-dbsc-session cookie` | Bound cookie expired and was purged, or wrong profile path                                              | Re-do the login and run A1 within a few seconds                   |
| `200` (unexpected)                                         | Session was already `verified_refresh=True` from a prior A2 run, or A1 sent a proof header (it doesn't) | Restart the server to clear `SESSIONS`, redo login, re-run A1     |

---

## 7. Limitations

- **Single machine, local server.** The DBSC server ran at `https://localhost:8443` with a self-signed certificate and in-memory `SESSIONS = {}`. Restarting the server clears all sessions.
- **Software-backed DBSC key.** The DBSC profile uses `#enable-bound-session-credentials-software-keys-for-manual-testing`, so the DBSC key is likely software-backed rather than hardware-TPM-backed. The DBSC mechanism is unaffected — Chrome still performs the signing — but the thesis should not claim hardware TPM binding for this profile.
- **Chrome version.** Final A1 and A2 runs were on Chrome `159.0.8154.59`; earlier A1 iterations were on 158. The `EnvironmentReport` in each JSONL entry records the exact version.
- **Short cookie TTL.** `max_age=5` is a test-setup choice to force the refresh path within the test window (mainly for A2); for A1 it means the run must happen promptly after `/login`.
- **Single session, single credential.** The experiment tested one session, one cookie. Other DBSC features (multiple credentials per session, scope variants, other algorithms) were not exercised.
- **The `v10` cookie format.** A1 decrypts a `v10` cookie. A `v20` cookie would be ABE-protected at rest and would require an ABE bypass first; the final DBSC experiment isolated DBSC by using `v10`.
