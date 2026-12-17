"""FastAPI app: JSON API + the built dashboard.

The API uses `.json` paths (api/scans.json, api/scans/<id>.json) so the very
same frontend also works as a static site (see `depdiff export-site`), e.g. on
GitHub Pages, with no server at all.
"""

from __future__ import annotations

import threading
import uuid
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from .store import Store

WEB_DIST = Path(__file__).parent / "web" / "dist"


class ScanRequest(BaseModel):
    package: str = Field(min_length=1, max_length=200, pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
    old_version: str = Field(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9._+!-]+$")
    new_version: str = Field(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9._+!-]+$")


def create_app(db: str | Path, backend: str = "auto") -> FastAPI:
    store = Store(db)
    app = FastAPI(title="depdiff", docs_url="/api/docs")
    jobs: dict[str, dict] = {}
    lock = threading.Lock()

    @app.get("/api/meta.json")
    def meta():
        try:
            from .backends import get_backend
            be = get_backend(backend).name
        except Exception as e:  # e.g. Windows laptop: no sandbox available
            be = None
            reason = str(e)
        else:
            reason = None
        return {"mode": "server", "backend": be, "can_scan": be is not None, "reason": reason}

    @app.get("/api/scans.json")
    def list_scans():
        return {"scans": store.list()}

    @app.get("/api/scans/{scan_id}.json")
    def get_scan(scan_id: str):
        r = store.get(scan_id)
        if not r:
            raise HTTPException(404, "scan not found")
        return r

    @app.delete("/api/scans/{scan_id}.json")
    def delete_scan(scan_id: str):
        if not store.delete(scan_id):
            raise HTTPException(404, "scan not found")
        return {"deleted": scan_id}

    @app.post("/api/jobs")
    def start_job(req: ScanRequest):
        from .scan import run_scan
        job_id = uuid.uuid4().hex[:10]
        job = {"id": job_id, "status": "running", "log": [], "scan_id": None, "error": None,
               **req.model_dump()}
        with lock:
            jobs[job_id] = job

        def work():
            try:
                r = run_scan(req.package, req.old_version, req.new_version, backend=backend,
                             log=lambda m: job["log"].append(m))
                store.save(r)
                job.update(status="done", scan_id=r["id"])
            except Exception as e:
                job.update(status="error", error=str(e)[-1500:])

        threading.Thread(target=work, daemon=True).start()
        return job

    @app.get("/api/jobs/{job_id}")
    def get_job(job_id: str):
        if job_id not in jobs:
            raise HTTPException(404, "job not found")
        return jobs[job_id]

    if WEB_DIST.exists():
        app.mount("/assets", StaticFiles(directory=WEB_DIST / "assets"), name="assets")

        @app.get("/{path:path}")
        def spa(path: str):
            f = WEB_DIST / path
            if path and f.is_file() and WEB_DIST in f.resolve().parents:
                return FileResponse(f)
            return FileResponse(WEB_DIST / "index.html")
    else:
        @app.get("/")
        def no_ui():
            return JSONResponse({"error": "dashboard not built: cd web && npm ci && npm run build"}, 503)

    return app
