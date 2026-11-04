import asyncio
import hmac
import json
import logging
import sys
import os
import threading
import time
from collections import defaultdict, deque
from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from typing import Optional

# Ensure project root is on path (works in dev and PyInstaller)
_app_dir = os.path.dirname(os.path.abspath(__file__))
_proj_root = os.path.dirname(_app_dir)
if _proj_root not in sys.path:
    sys.path.insert(0, _proj_root)
if getattr(sys, 'frozen', False) and sys._MEIPASS not in sys.path:
    sys.path.insert(0, sys._MEIPASS)

from websec_auditor import WebSecAuditor, Logger, ReportGenerator

# Security: no fallback key. The backend refuses to start without SCAN_API_KEY.
SCAN_API_KEY = os.environ.get("SCAN_API_KEY", "")
if len(SCAN_API_KEY) < 16:
    raise RuntimeError("SCAN_API_KEY must be set (min 16 chars). Generate one with: openssl rand -hex 32")

# Exact origin allowlist. In production set ALLOWED_ORIGINS, e.g.
# "https://xd-audit.web.app,https://xd-audit.firebaseapp.com" (replaces the dev defaults).
# "file://" is what Electron's loadFile() sends. "null" is never a default: any page can send
# it from a sandboxed iframe. The desktop app sets ALLOWED_ORIGINS explicitly.
_DEFAULT_ORIGINS = "http://localhost:5173,http://127.0.0.1:5173,file://"
ALLOWED_ORIGINS = {o.strip() for o in os.getenv("ALLOWED_ORIGINS", _DEFAULT_ORIGINS).split(",") if o.strip()}

# Abuse / cost limits (per instance). Cloud Run: also cap --max-instances.
MAX_CONCURRENT_SCANS = int(os.getenv("MAX_CONCURRENT_SCANS", "2"))
SCAN_TIMEOUT_SECONDS = int(os.getenv("SCAN_TIMEOUT_SECONDS", "600"))
RATE_LIMIT_PER_HOUR = int(os.getenv("RATE_LIMIT_PER_HOUR", "20"))
# Number of trusted reverse proxies in front of the app (0 = use the socket peer address).
TRUSTED_PROXY_HOPS = int(os.getenv("TRUSTED_PROXY_HOPS", "0"))
MAX_MESSAGE_BYTES = 4096
MAX_URL_LENGTH = 2048

# Threading semaphore: a slot is released only when the scan thread really finishes,
# even if the client disconnects or the scan times out.
_scan_slots = threading.BoundedSemaphore(MAX_CONCURRENT_SCANS)
_rate_hits = defaultdict(deque)
_rate_lock = threading.Lock()

logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s %(message)s")
logger = logging.getLogger("xdscan")

def client_ip(websocket: WebSocket) -> str:
    if TRUSTED_PROXY_HOPS > 0:
        # Each trusted proxy appends the address it saw; entries further left are client-controlled.
        hops = [h.strip() for h in websocket.headers.get("x-forwarded-for", "").split(",") if h.strip()]
        if len(hops) >= TRUSTED_PROXY_HOPS:
            return hops[-TRUSTED_PROXY_HOPS]
    return websocket.client.host if websocket.client else "unknown"

def rate_limited(ip: str) -> bool:
    now = time.monotonic()
    with _rate_lock:
        hits = _rate_hits[ip]
        while hits and now - hits[0] > 3600:
            hits.popleft()
        if len(hits) >= RATE_LIMIT_PER_HOUR:
            return True
        hits.append(now)
        # Drop idle entries so the table cannot grow without bound
        if len(_rate_hits) > 10000:
            for k in [k for k, v in _rate_hits.items() if not v]:
                del _rate_hits[k]
        return False

# Firebase Auth (web users). Fail closed: a signed-in user is authorized only if their
# verified email is in ALLOWED_EMAILS or its domain is in ALLOWED_EMAIL_DOMAINS.
FIREBASE_PROJECT_ID = os.getenv("FIREBASE_PROJECT_ID", "xd-audit")
ALLOWED_EMAILS = {e.strip().lower() for e in os.getenv("ALLOWED_EMAILS", "").split(",") if e.strip()}
ALLOWED_EMAIL_DOMAINS = {d.strip().lower() for d in os.getenv("ALLOWED_EMAIL_DOMAINS", "").split(",") if d.strip()}

def verify_firebase_user(id_token_str: str) -> Optional[str]:
    """Return the user's email if the Firebase ID token is valid and allowlisted, else None."""
    try:
        from google.oauth2 import id_token as google_id_token
        from google.auth.transport import requests as google_requests
        claims = google_id_token.verify_firebase_token(
            id_token_str, google_requests.Request(), audience=FIREBASE_PROJECT_ID
        )
    except Exception:
        return None
    if not claims or claims.get("iss") != f"https://securetoken.google.com/{FIREBASE_PROJECT_ID}":
        return None
    if not claims.get("email_verified"):
        return None
    email = str(claims.get("email", "")).lower()
    if email in ALLOWED_EMAILS or email.rsplit("@", 1)[-1] in ALLOWED_EMAIL_DOMAINS:
        return email
    return None

# Public (anonymous) passive scans: bot protection and global caps.
FIREBASE_PROJECT_NUMBER = os.getenv("FIREBASE_PROJECT_NUMBER", "131417927760")
APP_CHECK_REQUIRED = os.getenv("APP_CHECK_REQUIRED", "false").lower() == "true"
PUBLIC_DAILY_SCAN_LIMIT = int(os.getenv("PUBLIC_DAILY_SCAN_LIMIT", "200"))
PER_TARGET_DAILY_LIMIT = int(os.getenv("PER_TARGET_DAILY_LIMIT", "10"))

_jwks_client = None

def verify_app_check(token: str) -> bool:
    """Verify a Firebase App Check token (proves the request comes from our web app, not a bot)."""
    global _jwks_client
    try:
        import jwt
        if _jwks_client is None:
            _jwks_client = jwt.PyJWKClient("https://firebaseappcheck.googleapis.com/v1/jwks", cache_keys=True)
        key = _jwks_client.get_signing_key_from_jwt(token).key
        jwt.decode(
            token, key, algorithms=["RS256"],
            audience=f"projects/{FIREBASE_PROJECT_NUMBER}",
            issuer=f"https://firebaseappcheck.googleapis.com/{FIREBASE_PROJECT_NUMBER}",
        )
        return True
    except Exception:
        return False

_daily_lock = threading.Lock()
_daily = {"day": None, "total": 0, "targets": defaultdict(int)}

def consume_public_quota(target_url: str) -> Optional[str]:
    """Count one public scan; return an error message if a daily cap is reached."""
    from urllib.parse import urlparse
    host = (urlparse(target_url if "://" in target_url else "https://" + target_url).hostname or "").lower()
    today = time.strftime("%Y-%m-%d", time.gmtime())
    with _daily_lock:
        if _daily["day"] != today:
            _daily.update(day=today, total=0, targets=defaultdict(int))
        if _daily["total"] >= PUBLIC_DAILY_SCAN_LIMIT:
            return "Daily free scan capacity reached. Please try again tomorrow."
        if _daily["targets"][host] >= PER_TARGET_DAILY_LIMIT:
            return "This website has reached its free scan limit for today."
        _daily["total"] += 1
        _daily["targets"][host] += 1
    return None

_SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

# Audit trail: who scanned what, when, and on whose authorization. Always written to the
# log stream (Cloud Logging on Cloud Run); also appended to AUDIT_LOG_FILE when set (desktop).
AUDIT_LOG_FILE = os.getenv("AUDIT_LOG_FILE", "")
MAX_AUTH_REFERENCE = 200
_audit_lock = threading.Lock()
audit_logger = logging.getLogger("xdscan.audit")

def audit(event: dict) -> None:
    entry = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), **event}
    line = json.dumps(entry, ensure_ascii=False)
    audit_logger.info(line)
    if AUDIT_LOG_FILE:
        with _audit_lock:
            fd = os.open(AUDIT_LOG_FILE, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            with os.fdopen(fd, "a", encoding="utf-8") as f:
                f.write(line + "\n")

def parse_authorization(value) -> Optional[str]:
    """Full scans need a written authorization reference (registration ID, contract number)."""
    if not isinstance(value, dict) or value.get("confirmed") is not True:
        return None
    ref = value.get("reference")
    if not isinstance(ref, str):
        return None
    ref = " ".join(ref.split())
    return ref if 3 <= len(ref) <= MAX_AUTH_REFERENCE else None

def public_summary(results: dict) -> dict:
    """Teaser for anonymous visitors: enough to show value, not the remediation detail.
    The full report is delivered by the X-DMAIC team after the visitor registers."""
    security = [f for f in results.get("findings", []) if f.get("category") != "SEO"]
    risk_rating, _, _, _, counts = ReportGenerator._calculate_risk(security)
    # Areas only, never specific vulnerabilities: the visitor has not proven they own the site
    areas = {}
    for f in sorted(security, key=lambda f: _SEVERITY_ORDER.get(f.get("severity"), 5)):
        if f.get("severity") == "info":
            continue
        a = areas.setdefault(f.get("category") or "Other", {"category": f.get("category") or "Other", "severity": f.get("severity"), "count": 0})
        a["count"] += 1
    headers = results.get("headers", {})
    return {
        "summary_only": True,
        "target": results.get("target"),
        "domain": results.get("domain"),
        "scan_mode": results.get("scan_mode"),
        "risk_rating": risk_rating,
        "severity_counts": counts,
        "total_findings": len(security),
        "top_areas": list(areas.values())[:3],
        "seo_score": results.get("seo", {}).get("score"),
        "seo_grade": results.get("seo", {}).get("grade"),
        "header_score": f"{headers.get('header_score', 0)}/{headers.get('max_score', 0)}",
        "tls_valid": bool(results.get("ssl", {}).get("certificate_valid")),
    }

app = FastAPI(title="XD-Scan Auditor API")

app.add_middleware(
    CORSMiddleware,
    allow_origins=[o for o in ALLOWED_ORIGINS if o.startswith("http")],
    allow_credentials=False,
    allow_methods=["GET"],
    allow_headers=["*"],
)

class ScanRequest(BaseModel):
    url: str
    token: Optional[str] = None

# Single-host deployment (scan.x-dmaic.com): the container also serves the built web UI.
STATIC_DIR = os.getenv("STATIC_DIR", "")
SERVE_WEB = bool(STATIC_DIR) and os.path.isdir(STATIC_DIR)

_ws_sources = " ".join("wss://" + o[len("https://"):] for o in sorted(ALLOWED_ORIGINS) if o.startswith("https://"))
SECURITY_HEADERS = {
    # Allows the Firebase Auth popup, reCAPTCHA (App Check) and same-origin WebSocket
    "Content-Security-Policy": (
        "default-src 'self'; "
        "script-src 'self' https://apis.google.com https://www.google.com https://www.gstatic.com; "
        "style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; "
        f"connect-src 'self' {_ws_sources} https://identitytoolkit.googleapis.com "
        "https://securetoken.googleapis.com https://www.googleapis.com https://content-firebaseappcheck.googleapis.com; "
        f"frame-src https://{FIREBASE_PROJECT_ID}.firebaseapp.com https://accounts.google.com https://www.google.com; "
        "object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'"
    ),
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=()",
    "Cross-Origin-Opener-Policy": "same-origin-allow-popups",
}

@app.middleware("http")
async def security_headers(request, call_next):
    response = await call_next(request)
    for key, value in SECURITY_HEADERS.items():
        response.headers.setdefault(key, value)
    return response

@app.get("/healthz")
async def healthz():
    return {"status": "online"}

if not SERVE_WEB:
    # API-only mode (desktop app, local dev): Electron polls "/" for readiness
    @app.get("/")
    async def root():
        # The desktop app checks this id so it never hands its token to another process on the port
        return {"message": "WebSec Auditor API is running", "status": "online", "instance": os.getenv("XDSCAN_INSTANCE_ID", "")}

@app.websocket("/ws/scan")
async def websocket_endpoint(websocket: WebSocket):
    # CORS does not apply to WebSockets: reject cross-site browser connections explicitly.
    # Non-browser clients send no Origin header and still have to pass the token check.
    origin = websocket.headers.get("origin")
    if origin is not None and origin not in ALLOWED_ORIGINS:
        await websocket.close(code=1008)
        return

    await websocket.accept()
    auditor_task = None
    ip = client_ip(websocket)
    # slot_owned: we hold a scan slot that the scan thread has not yet taken over
    slot_owned = False

    try:
        if rate_limited(ip):
            await websocket.send_json({"type": "error", "message": "Rate limit exceeded. Try again later."})
            await websocket.close(code=1008)
            return

        # Receive the target data
        data = await asyncio.wait_for(websocket.receive_text(), timeout=30)
        if len(data) > MAX_MESSAGE_BYTES:
            await websocket.send_json({"type": "error", "message": "Request too large"})
            await websocket.close(code=1009)
            return
        request_data = json.loads(data)
        if not isinstance(request_data, dict):
            raise ValueError("Invalid request")
        target_url = request_data.get("url")
        token = request_data.get("token")
        id_token_str = request_data.get("id_token")
        app_check_token = request_data.get("app_check")
        mode = request_data.get("mode", "passive")
        if mode not in ("passive", "full"):
            mode = "passive"
        auth_reference = parse_authorization(request_data.get("authorization"))
        consent = request_data.get("consent") is True

        # Authentication: operator/desktop API key (constant-time compare) or allowlisted Firebase user
        principal = None
        if isinstance(token, str) and token and hmac.compare_digest(token.encode(), SCAN_API_KEY.encode()):
            principal = "api-key"
        elif isinstance(id_token_str, str) and id_token_str:
            principal = await asyncio.to_thread(verify_firebase_user, id_token_str)
        # Credentials, when supplied, must be valid (no silent downgrade to public access)
        if not principal and (token or id_token_str):
            await websocket.send_json({"type": "error", "message": "Unauthorized: Invalid or missing API Key"})
            await websocket.close()
            return
        # Intrusive (full) scans are for the team only. Anonymous visitors get passive scans.
        if mode == "full" and not principal:
            await websocket.send_json({"type": "error", "message": "Unauthorized: full scan requires team sign-in"})
            await websocket.close()
            return
        if not principal:
            if APP_CHECK_REQUIRED and not (
                isinstance(app_check_token, str) and app_check_token
                and await asyncio.to_thread(verify_app_check, app_check_token)
            ):
                await websocket.send_json({"type": "error", "message": "Verification failed. Please reload the page and try again."})
                await websocket.close()
                return

        if not isinstance(target_url, str) or not target_url.strip() or len(target_url) > MAX_URL_LENGTH:
            await websocket.send_json({"type": "error", "message": "No valid URL provided"})
            await websocket.close()
            return

        # Consent before any request reaches the target
        if mode == "full" and not auth_reference:
            audit({"event": "scan_refused", "reason": "no_authorization", "mode": mode, "principal": principal, "ip": ip, "target": target_url})
            await websocket.send_json({"type": "error", "message": "Authorization required: full scans need the site owner's written authorization reference"})
            await websocket.close()
            return
        if mode == "passive" and not principal and not consent:
            await websocket.send_json({"type": "error", "message": "Consent required: confirm you own or are authorized to check this website"})
            await websocket.close()
            return

        if not principal:
            quota_error = consume_public_quota(target_url)
            if quota_error:
                await websocket.send_json({"type": "error", "message": quota_error})
                await websocket.close()
                return

        if not _scan_slots.acquire(blocking=False):
            await websocket.send_json({"type": "error", "message": "Server busy: too many scans running. Try again shortly."})
            await websocket.close()
            return
        slot_owned = True

        audit({"event": "scan_start", "mode": mode, "principal": principal or "public", "ip": ip, "target": target_url,
               "authorization": auth_reference, "consent": consent or bool(auth_reference)})

        # Queue to stream logs from background thread to websocket
        log_queue = asyncio.Queue()
        loop = asyncio.get_running_loop()

        def sync_log_callback(level, msg):
            loop.call_soon_threadsafe(log_queue.put_nowait, {"type": "log", "level": level, "message": msg})

        auditor = WebSecAuditor(callback=sync_log_callback)

        def scan_and_release():
            try:
                return auditor.run_scan(target_url, mode=mode)
            finally:
                _scan_slots.release()

        # Run the scan in a separate thread
        async def run_auditor():
            nonlocal slot_owned
            try:
                # run_in_executor submits synchronously, so from here the thread owns the slot
                scan_future = loop.run_in_executor(None, scan_and_release)
                slot_owned = False
                results = await asyncio.wait_for(scan_future, timeout=SCAN_TIMEOUT_SECONDS)
                if results:
                    if not principal:
                        results = public_summary(results)
                    await log_queue.put({"type": "done", "results": results})
                else:
                    await log_queue.put({"type": "error", "message": "Scan failed or aborted due to safety constraints"})
            except asyncio.TimeoutError:
                await log_queue.put({"type": "error", "message": f"Scan exceeded {SCAN_TIMEOUT_SECONDS}s limit and was aborted"})
            except asyncio.CancelledError:
                pass
            except Exception:
                logger.exception("scan failed ip=%s target=%s", ip, target_url)
                await log_queue.put({"type": "error", "message": "Internal scan error"})

        # Start auditor task
        auditor_task = asyncio.create_task(run_auditor())

        # Consumer loop to send logs to websocket
        while True:
            log_item = await log_queue.get()
            await websocket.send_json(log_item)
            if log_item["type"] in ["done", "error"]:
                break

    except WebSocketDisconnect:
        logger.info("websocket client disconnected ip=%s", ip)
    except Exception:
        # Never leak internals (stack traces, paths) to the client
        logger.exception("websocket handler error ip=%s", ip)
        try:
            await websocket.send_json({"type": "error", "message": "Invalid request or internal error"})
        except Exception:
            pass
    finally:
        if auditor_task and not auditor_task.done():
            auditor_task.cancel()
        if slot_owned:
            _scan_slots.release()

# Mounted last so /ws/scan and /healthz take precedence over the catch-all static route
if SERVE_WEB:
    app.mount("/", StaticFiles(directory=STATIC_DIR, html=True), name="web")

if __name__ == "__main__":
    import uvicorn
    port = int(os.getenv("PORT", "8000"))
    # Security: Bind to 127.0.0.1 by default to prevent exposure to external LAN
    host = os.getenv("HOST", "127.0.0.1")
    uvicorn.run(app, host=host, port=port)
