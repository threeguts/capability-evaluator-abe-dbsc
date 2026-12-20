from flask import Flask, request, make_response, jsonify
import uuid
import jwt
from jwt import PyJWK

app = Flask(__name__)
SESSIONS = {}
BOUND_COOKIE_NAME = "__Host-dbsc-session"
BOUND_COOKIE_ATTRIBUTES = "Path=/; Secure; HttpOnly; SameSite=Lax"


def _dump_headers(prefix, headers):
    print(f"[DEBUG] {prefix} headers: {dict(headers)}")


def _challenge_response(session_id, reason="challenge issued"):
    """Return a 403 with a DBSC challenge header (Structured Field List)."""
    challenge = str(uuid.uuid4())
    SESSIONS[session_id]["challenge"] = challenge
    resp = make_response(f"Forbidden - {reason}", 403)
    header_value = f'"{challenge}";id="{session_id}"'
    resp.headers["Secure-Session-Challenge"] = header_value
    resp.headers["Sec-Session-Challenge"] = header_value
    print(f"[403] Challenge for session {session_id}: {challenge} ({reason})")
    print(f"[DEBUG] Secure-Session-Challenge wire value: {header_value}")
    _dump_headers("challenge response", resp.headers)
    return resp


def _get_response_header():
    return (request.headers.get("Secure-Session-Response")
            or request.headers.get("Sec-Session-Response"))


@app.route("/")
def index():
    return "DBSC Test Server is running. Go to /login to start."


@app.route("/login")
def login():
    session_id = str(uuid.uuid4())
    SESSIONS[session_id] = {
        "public_key": None,
        "jwk": None,
        "challenge": None,
        "verified_refresh": False,
    }

    challenge = str(uuid.uuid4())
    registration_header = f'(ES256);path="/dbsc/registration";challenge="{challenge}"'

    resp = make_response("Logged in successfully. You should now be DBSC-bound.")
    resp.set_cookie(
        BOUND_COOKIE_NAME,
        session_id,
        secure=True,
        httponly=True,
        max_age=5,
        samesite="Lax",
        path="/",
    )
    resp.headers["Secure-Session-Registration"] = registration_header

    print(f"\n[INFO] /login: new session {session_id} "
          f"(registration challenge={challenge})")
    print(f"[DEBUG] Set-Cookie attributes: {BOUND_COOKIE_ATTRIBUTES}")
    print(f"[DEBUG] Secure-Session-Registration: {registration_header}")
    return resp


@app.route("/dbsc/registration", methods=["POST"])
def registration():
    print("\n--- INCOMING REGISTRATION REQUEST ---")
    _dump_headers("registration", request.headers)
    print(f"[DEBUG] registration cookies: {dict(request.cookies)}")
    print("------------------------------------\n")

    response_header = _get_response_header()
    if not response_header:
        print("[ERROR] Missing Secure-Session-Response header.")
        return "Missing Response Header", 400

    session_id = request.cookies.get(BOUND_COOKIE_NAME)
    if not session_id:
        print("[ERROR] Missing session cookie.")
        return "Missing session cookie", 400
    if session_id not in SESSIONS:
        SESSIONS[session_id] = {}

    try:
        hdr = jwt.get_unverified_header(response_header)
    except jwt.InvalidTokenError as e:
        print(f"[ERROR] Malformed JWT header: {e}")
        return "Malformed JWT", 400

    jwk_dict = hdr.get("jwk")
    if not jwk_dict:
        print(f"[ERROR] JWT header missing 'jwk'. Header was: {hdr}")
        return "Missing jwk in JWT header", 400

    try:
        jwk = PyJWK.from_dict(jwk_dict)
        claims = jwt.decode(
            response_header,
            jwk.key,
            algorithms=["ES256"],
            options={"verify_aud": False, "verify_exp": False, "verify_iat": False},
        )
    except jwt.InvalidSignatureError:
        print("[SECURITY] Registration JWT signature invalid")
        return "Invalid Signature", 400
    except Exception as e:
        print(f"[ERROR] Registration JWT invalid: {e}")
        return "Invalid JWT", 400

    print(f"[INFO] Registration JWT claims: {claims}")

    SESSIONS[session_id].update({
        "public_key": jwk.key,
        "jwk": jwk_dict,
        "challenge": None,
        "verified_refresh": False,
    })

    config = {
        "session_identifier": session_id,
        "refresh_url": "/dbsc/refresh",
        "scope": {"origin": "https://localhost:8443", "include_site": False},
        "credentials": [
            {
                "type": "cookie",
                "name": BOUND_COOKIE_NAME,
                "attributes": BOUND_COOKIE_ATTRIBUTES,
            }
        ],
    }

    print(f"\n[SUCCESS] Session {session_id} is now DBSC-BOUND!")
    print(f"[INFO] Public Key JWK: {jwk_dict}")
    print(f"[DEBUG] Returning config JSON: {config}")
    print(f"[DEBUG] credentials[0].attributes present: "
          f"{'attributes' in config['credentials'][0]!r}")
    return jsonify(config), 200


@app.route("/dbsc/refresh", methods=["GET", "POST"])
def refresh():
    print(f"\n[DEBUG] /dbsc/refresh method={request.method} "
          f"path={request.path}")

    session_id = request.cookies.get(BOUND_COOKIE_NAME)
    print(f"[DEBUG] bound cookie present: {session_id is not None} "
          f"value={session_id!r}")

    if not session_id:
        raw = (request.headers.get("Sec-Secure-Session-Id")
               or request.headers.get("Sec-Session-Id"))
        print(f"[DEBUG] fallback session-id header: {raw!r}")
        if raw:
            session_id = raw.strip().strip('"')

    _dump_headers("refresh", request.headers)
    print(f"[INFO] /dbsc/refresh sid={session_id!r}")

    if not session_id or session_id not in SESSIONS:
        print(f"[401] Unknown session: {session_id!r} "
              f"(known: {list(SESSIONS.keys())})")
        return "No valid session found", 401

    sess = SESSIONS[session_id]
    print(f"[DEBUG] session state: public_key_present={sess.get('public_key') is not None} "
          f"verified_refresh={sess.get('verified_refresh')} "
          f"challenge={sess.get('challenge')!r}")

    if sess.get("public_key") is None:
        return "Session is not DBSC-bound", 400

    proof = _get_response_header()
    print(f"[DEBUG] Secure-Session-Response present: {proof is not None}")
    if not proof:
        return _challenge_response(session_id, "no Secure-Session-Response")

    try:
        claims = jwt.decode(
            proof,
            sess["public_key"],
            algorithms=["ES256"],
            options={"verify_aud": False, "verify_exp": False, "verify_iat": False},
        )
    except jwt.InvalidSignatureError:
        print("[SECURITY] Forged Secure-Session-Response (invalid signature)")
        return _challenge_response(session_id, "invalid signature")
    except jwt.InvalidTokenError as e:
        print(f"[SECURITY] Invalid JWT in proof: {e}")
        return _challenge_response(session_id, "invalid jwt")

    print(f"[INFO] Refresh JWT claims: {claims}")
    print(f"[INFO] Issued challenge was: {sess.get('challenge')!r}")

    issued = sess.get("challenge")
    if issued is None:
        return _challenge_response(session_id, "no prior challenge")

    provided = claims.get("jti") or claims.get("challenge")
    if provided != issued:
        print(f"[SECURITY] Challenge mismatch: got jti={claims.get('jti')!r} "
              f"challenge={claims.get('challenge')!r}, expected {issued!r}")
        return _challenge_response(session_id, "challenge mismatch")

    sess["verified_refresh"] = True
    sess["challenge"] = None

    print("\n[SUCCESS] Valid DBSC-signed proof received! You have access.\n")

    resp = make_response("Access granted", 200)
    resp.set_cookie(
        BOUND_COOKIE_NAME,
        session_id,
        secure=True,
        httponly=True,
        max_age=5,
        samesite="Lax",
        path="/",
    )
    return resp


@app.route("/protected")
def protected():
    session_id = request.cookies.get(BOUND_COOKIE_NAME)
    print(f"\n[DEBUG] /protected: bound cookie present={session_id is not None} "
          f"value={session_id!r}")

    if not session_id or session_id not in SESSIONS:
        print(f"[401] /protected: no valid session (cookie={session_id!r})")
        return "Unauthorized", 401

    sess = SESSIONS[session_id]
    print(f"[DEBUG] /protected: session state public_key_present="
          f"{sess.get('public_key') is not None} verified_refresh="
          f"{sess.get('verified_refresh')}")

    if sess.get("public_key") is None:
        return "Session not bound", 400

    if sess.get("verified_refresh"):
        print(f"[200] /protected: session {session_id} verified")
        return "Access granted to protected resource (DBSC verified)", 200

    return _challenge_response(session_id, "DBSC proof required for /protected")


if __name__ == "__main__":
    app.run(host="localhost", port=8443, ssl_context=("cert.pem", "key.pem"))