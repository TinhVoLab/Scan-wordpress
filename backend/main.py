import asyncio
import hmac
import json
import sys
import os
from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from typing import Optional

# Ensure project root is on path (works in dev and PyInstaller)
_app_dir = os.path.dirname(os.path.abspath(__file__))
_proj_root = os.path.dirname(_app_dir)
if _proj_root not in sys.path:
    sys.path.insert(0, _proj_root)
if getattr(sys, 'frozen', False) and sys._MEIPASS not in sys.path:
    sys.path.insert(0, sys._MEIPASS)

from websec_auditor import WebSecAuditor, Logger

# Security: no fallback key. The backend refuses to start without SCAN_API_KEY.
SCAN_API_KEY = os.environ.get("SCAN_API_KEY", "")
if len(SCAN_API_KEY) < 16:
    raise RuntimeError("SCAN_API_KEY must be set (min 16 chars). Generate one with: openssl rand -hex 32")

# Exact origin allowlist. In production set ALLOWED_ORIGINS, e.g.
# "https://xd-short.web.app,https://xd-short.firebaseapp.com" (replaces the dev defaults).
# "file://" / "null" are what Electron's loadFile() sends.
_DEFAULT_ORIGINS = "http://localhost:5173,http://127.0.0.1:5173,file://,null"
ALLOWED_ORIGINS = {o.strip() for o in os.getenv("ALLOWED_ORIGINS", _DEFAULT_ORIGINS).split(",") if o.strip()}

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

@app.get("/")
async def root():
    return {"message": "WebSec Auditor API is running", "status": "online"}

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
    
    try:
        # Receive the target data
        data = await websocket.receive_text()
        request_data = json.loads(data)
        target_url = request_data.get("url")
        token = request_data.get("token")

        # Security Token Validation (constant-time compare)
        if not isinstance(token, str) or not hmac.compare_digest(token.encode(), SCAN_API_KEY.encode()):
            await websocket.send_json({"type": "error", "message": "Unauthorized: Invalid or missing API Key"})
            await websocket.close()
            return

        if not target_url:
            await websocket.send_json({"type": "error", "message": "No URL provided"})
            await websocket.close()
            return

        # Queue to stream logs from background thread to websocket
        log_queue = asyncio.Queue()
        loop = asyncio.get_running_loop()

        def sync_log_callback(level, msg):
            loop.call_soon_threadsafe(log_queue.put_nowait, {"type": "log", "level": level, "message": msg})

        auditor = WebSecAuditor(callback=sync_log_callback)

        # Run the scan in a separate thread
        async def run_auditor():
            try:
                results = await asyncio.to_thread(auditor.run_scan, target_url)
                if results:
                    await log_queue.put({"type": "done", "results": results})
                else:
                    await log_queue.put({"type": "error", "message": "Scan failed or aborted due to safety constraints"})
            except asyncio.CancelledError:
                pass
            except Exception as e:
                await log_queue.put({"type": "error", "message": str(e)})

        # Start auditor task
        auditor_task = asyncio.create_task(run_auditor())

        # Consumer loop to send logs to websocket
        while True:
            log_item = await log_queue.get()
            await websocket.send_json(log_item)
            if log_item["type"] in ["done", "error"]:
                break

    except WebSocketDisconnect:
        print("[INFO] WebSocket client disconnected.")
    except Exception as e:
        try:
            await websocket.send_json({"type": "error", "message": str(e)})
        except Exception:
            pass
    finally:
        if auditor_task and not auditor_task.done():
            auditor_task.cancel()

if __name__ == "__main__":
    import uvicorn
    port = int(os.getenv("PORT", "8000"))
    # Security: Bind to 127.0.0.1 by default to prevent exposure to external LAN
    host = os.getenv("HOST", "127.0.0.1")
    uvicorn.run(app, host=host, port=port)
