from __future__ import annotations
from pathlib import Path
from fastapi import FastAPI
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

ROOT = Path(__file__).resolve().parent.parent
WEB_DIR = ROOT / "web"
app = FastAPI(title="DepAudit", version="1.0.0")

@app.get("/api/health")
def health():
    return {"ok": True, "service": "DepAudit", "offline_mode": True}

if (WEB_DIR / "dist").exists():
    app.mount("/dist", StaticFiles(directory=str(WEB_DIR / "dist")), name="dist")

@app.get("/styles.css")
def styles_css():
    return FileResponse(WEB_DIR / "styles.css")

@app.get("/")
def index():
    return FileResponse(WEB_DIR / "index.html")
