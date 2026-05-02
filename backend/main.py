import asyncio
import json
from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from typing import Dict, List, Optional, Any
import sys
import os

# Add paths to handle both development and PyInstaller environments
current_dir = os.path.dirname(os.path.abspath(__file__))
parent_dir = os.path.dirname(current_dir)
sys.path.insert(0, current_dir)
sys.path.insert(0, parent_dir)
if getattr(sys, 'frozen', False):
    sys.path.insert(0, sys._MEIPASS)

try:
    from websec_auditor import WebSecAuditor, Logger
except ImportError:
    import os
    sys.path.append(os.getcwd())
    from websec_auditor import WebSecAuditor, Logger

app = FastAPI()

# Enable CORS for all origins (Required for Electron file:// protocol)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"], 
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

class ScanRequest(BaseModel):
    url: str
    token: Optional[str] = None

@app.get("/")
async def root():
    return {"message": "WebSec Auditor API is running"}

@app.websocket("/ws/scan")
async def websocket_endpoint(websocket: WebSocket):
    await websocket.accept()
    
    try:
        # Receive the target data
        data = await websocket.receive_text()
        request_data = json.loads(data)
        target_url = request_data.get("url")
        token = request_data.get("token")

        # Basic Token Validation (Phase 1 placeholder)
        EXPECTED_TOKEN = os.getenv("SCAN_API_KEY", "tinhvo_premium_2026")
        if token != EXPECTED_TOKEN:
            await websocket.send_json({"type": "error", "message": "Unauthorized: Invalid or missing API Key"})
            await websocket.close()
            return

        if not target_url:
            await websocket.send_json({"type": "error", "message": "No URL provided"})
            await websocket.close()
            return

        # Create a queue to handle logs between sync and async
        log_queue = asyncio.Queue()
        loop = asyncio.get_running_loop()

        def sync_log_callback(level, msg):
            loop.call_soon_threadsafe(log_queue.put_nowait, {"type": "log", "level": level, "message": msg})

        Logger.set_callback(sync_log_callback)
        auditor = WebSecAuditor()

        # Run the scan in a separate thread
        async def run_auditor():
            try:
                results = await asyncio.to_thread(auditor.run_scan, target_url)
                if results:
                    await log_queue.put({"type": "done", "results": results})
                else:
                    await log_queue.put({"type": "error", "message": "Scan failed or aborted"})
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
        print("Client disconnected")
    except Exception as e:
        await websocket.send_json({"type": "error", "message": str(e)})
    finally:
        Logger.set_callback(None)

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
