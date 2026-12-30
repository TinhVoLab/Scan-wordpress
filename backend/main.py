import asyncio
import hmac
import json
import logging
import sys
import os
import threading
import time
import uuid
from collections import defaultdict, deque
from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from typing import Optional

# Ensure project root is on path (works in dev and PyInstaller)
_app_dir = os.path.dirname(os.path.abspath(__file__))
_proj_root = os.path.dirname(_app_dir)
if _proj_root not in sys.path:
    sys.path.insert(0, _proj_root)
if getattr(sys, 'frozen', False) and sys._MEIPASS not in sys.path:
    sys.path.insert(0, sys._MEIPASS)

from backend.scan_control import ScanCancelled
from websec_auditor import WebSecAuditor

# Security: no fallback key. The backend refuses to start without SCAN_API_KEY.
SCAN_API_KEY = os.environ.get("SCAN_API_KEY", "")
if len(SCAN_API_KEY) < 16:
    raise RuntimeError("SCAN_API_KEY must be set (min 16 chars). Generate one with: openssl rand -hex 32")

# Exact origin allowlist for the WebSocket. "file://" is what Electron's loadFile() sends; the
# Vite dev server is allowed for local UI work. The desktop app sets ALLOWED_ORIGINS explicitly.
_DEFAULT_ORIGINS = "http://localhost:5173,http://127.0.0.1:5173,file://"
ALLOWED_ORIGINS = {o.strip() for o in os.getenv("ALLOWED_ORIGINS", _DEFAULT_ORIGINS).split(",") if o.strip()}

# Local resource limits
MAX_CONCURRENT_SCANS = int(os.getenv("MAX_CONCURRENT_SCANS", "2"))
SCAN_TIMEOUT_SECONDS = int(os.getenv("SCAN_TIMEOUT_SECONDS", "600"))
RATE_LIMIT_PER_HOUR = int(os.getenv("RATE_LIMIT_PER_HOUR", "20"))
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

# Audit trail: who scanned what, when, on whose authorization, and how it ended. The operator's
# name is self-declared, so the computer account (set by the desktop app) is kept next to it. Written to
# the log stream and appended to AUDIT_LOG_FILE when set (the desktop app keeps it in its user data folder).
AUDIT_LOG_FILE = os.getenv("AUDIT_LOG_FILE", "")
OS_USER = os.getenv("XDSCAN_OS_USER", "")
MAX_AUTH_REFERENCE = 200
MAX_OPERATOR = 100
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

def clean_text(value, min_len: int, max_len: int) -> Optional[str]:
    if not isinstance(value, str):
        return None
    value = " ".join(value.split())
    return value if min_len <= len(value) <= max_len else None

def parse_authorization(value) -> Optional[str]:
    """Full scans need a written authorization reference (registration ID, contract number)."""
    if not isinstance(value, dict) or value.get("confirmed") is not True:
        return None
    return clean_text(value.get("reference"), 3, MAX_AUTH_REFERENCE)

app = FastAPI(title="XD-Scan Auditor API")

SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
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

@app.get("/")
async def root():
    # The desktop app polls this for readiness and checks the id, so it never hands its
    # token to another process listening on the port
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
    listener_task = None
    auditor = None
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
        mode = request_data.get("mode", "passive")
        if mode not in ("passive", "full"):
            mode = "passive"
        auth_reference = parse_authorization(request_data.get("authorization"))

        # Authentication: the per-launch desktop key (constant-time compare)
        if not (isinstance(token, str) and token and hmac.compare_digest(token.encode(), SCAN_API_KEY.encode())):
            await websocket.send_json({"type": "error", "message": "Unauthorized: Invalid or missing API Key"})
            await websocket.close()
            return
        operator = clean_text(request_data.get("operator"), 2, MAX_OPERATOR)
        who = {"operator": operator, "os_user": OS_USER, "ip": ip}

        if not isinstance(target_url, str) or not target_url.strip() or len(target_url) > MAX_URL_LENGTH:
            await websocket.send_json({"type": "error", "message": "No valid URL provided"})
            await websocket.close()
            return

        # Written authorization before any intrusive request reaches the target
        if mode == "full" and not auth_reference:
            audit({"event": "scan_refused", "reason": "no_authorization", "mode": mode, **who, "target": target_url})
            await websocket.send_json({"type": "error", "message": "Authorization required: full scans need the site owner's written authorization reference"})
            await websocket.close()
            return

        if mode == "full" and not operator:
            audit({"event": "scan_refused", "reason": "no_operator", "mode": mode, **who, "target": target_url})
            await websocket.send_json({"type": "error", "message": "Operator required: full scans need the name of the person running them"})
            await websocket.close()
            return

        if not _scan_slots.acquire(blocking=False):
            await websocket.send_json({"type": "error", "message": "Server busy: too many scans running. Try again shortly."})
            await websocket.close()
            return
        slot_owned = True

        scan = {"scan_id": uuid.uuid4().hex[:12], "mode": mode, **who, "target": target_url, "authorization": auth_reference}
        audit({"event": "scan_start", **scan})

        # Queue to stream logs from background thread to websocket
        log_queue = asyncio.Queue()
        loop = asyncio.get_running_loop()

        def sync_log_callback(level, msg):
            loop.call_soon_threadsafe(log_queue.put_nowait, {"type": "log", "level": level, "message": msg})

        auditor = WebSecAuditor(callback=sync_log_callback)

        def scan_and_release():
            # The outcome is written when the thread really ends: until then the site may still get requests
            outcome = "failed"
            try:
                results = auditor.run_scan(target_url, mode=mode)
                outcome = "done" if results else "not_assessed"
                return results
            except ScanCancelled:
                outcome = "stopped"
                return None
            finally:
                _scan_slots.release()
                audit({"event": "scan_end", "outcome": outcome, **scan})

        # Run the scan in a separate thread
        async def run_auditor():
            nonlocal slot_owned
            try:
                # run_in_executor submits synchronously, so from here the thread owns the slot
                scan_future = loop.run_in_executor(None, scan_and_release)
                slot_owned = False
                results = await asyncio.wait_for(scan_future, timeout=SCAN_TIMEOUT_SECONDS)
                if results:
                    await log_queue.put({"type": "done", "results": results})
                else:
                    await log_queue.put({"type": "error", "message": auditor.failure or "Scan failed or aborted due to safety constraints"})
            except asyncio.TimeoutError:
                auditor.cancel()
                await log_queue.put({"type": "error", "message": f"Scan exceeded {SCAN_TIMEOUT_SECONDS}s limit and was aborted"})
            except asyncio.CancelledError:
                pass
            except Exception:
                logger.exception("scan failed ip=%s target=%s", ip, target_url)
                await log_queue.put({"type": "error", "message": "Internal scan error"})

        async def listen():
            """Stop the scan when the operator asks, or when the window goes away."""
            try:
                while True:
                    message = json.loads(await websocket.receive_text())
                    if isinstance(message, dict) and message.get("type") == "cancel":
                        break
                reply = {"type": "cancelled"}
            except WebSocketDisconnect:
                reply = {"type": "disconnected"}
            except (ValueError, KeyError, RuntimeError):
                reply = {"type": "error", "message": "Invalid message; scan stopped"}
            auditor.cancel()
            await log_queue.put(reply)

        # Start auditor task
        auditor_task = asyncio.create_task(run_auditor())
        listener_task = asyncio.create_task(listen())

        # Consumer loop to send logs to websocket
        while True:
            log_item = await log_queue.get()
            if log_item["type"] == "disconnected":
                break
            await websocket.send_json(log_item)
            if log_item["type"] in ["done", "error", "cancelled"]:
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
        # Harmless after a finished scan; otherwise no scan may outlive its connection
        if auditor:
            auditor.cancel()
        if listener_task:
            listener_task.cancel()
        if auditor_task and not auditor_task.done():
            auditor_task.cancel()
        if slot_owned:
            _scan_slots.release()

if __name__ == "__main__":
    import uvicorn
    port = int(os.getenv("PORT", "8000"))
    # Security: Bind to 127.0.0.1 by default to prevent exposure to external LAN
    host = os.getenv("HOST", "127.0.0.1")
    uvicorn.run(app, host=host, port=port)
