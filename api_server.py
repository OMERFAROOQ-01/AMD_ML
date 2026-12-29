"""HTTP API for the shared APK analyzer, used by Android clients."""
from __future__ import annotations

import hmac
import os
import tempfile
from pathlib import Path

from fastapi import FastAPI, File, Form, Header, HTTPException, UploadFile
from starlette.concurrency import run_in_threadpool

from analyzer.fast_analyzer import MODEL_PATHS, analyze_apk

MAX_UPLOAD_BYTES = int(os.environ.get("AMD_ML_MAX_UPLOAD_BYTES", str(1024 * 1024 * 1024)))
API_TOKEN = os.environ.get("AMD_ML_API_TOKEN", "").strip()
CHUNK_BYTES = 1024 * 1024
app = FastAPI(title="AMD ML APK Scan API", version="1.0.0")


@app.get("/health")
def health():
    return {"status": "ok", "models": list(MODEL_PATHS)}


def _analyze(path: str, model_name: str):
    return analyze_apk(path, model_name=model_name)


@app.post("/v1/scans")
async def scan_apk(
    file: UploadFile = File(...),
    model_name: str = Form("Random Forest"),
    authorization: str | None = Header(default=None),
):
    if API_TOKEN:
        supplied_token = authorization.removeprefix("Bearer ") if authorization else ""
        if not hmac.compare_digest(supplied_token, API_TOKEN):
            raise HTTPException(status_code=401, detail="Authentication required.")
    filename = Path(file.filename or "upload.apk").name
    if Path(filename).suffix.lower() != ".apk":
        raise HTTPException(status_code=400, detail="Choose an APK file.")
    if model_name not in MODEL_PATHS:
        raise HTTPException(status_code=400, detail="Unknown classification model.")

    temp_path = None
    total = 0
    try:
        with tempfile.NamedTemporaryFile(delete=False, suffix=".apk") as temp_file:
            temp_path = temp_file.name
            while True:
                chunk = await file.read(CHUNK_BYTES)
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_UPLOAD_BYTES:
                    limit_mib = max(1, MAX_UPLOAD_BYTES // (1024 * 1024))
                    raise HTTPException(status_code=413, detail=f"APK exceeds the {limit_mib} MiB upload limit.")
                temp_file.write(chunk)

        result = await run_in_threadpool(_analyze, temp_path, model_name)
        return {
            "file_name": filename,
            "model_name": result["model_name"],
            "package_name": result["package_name"],
            "prediction": result["prediction"],
            "benign_probability": result["benign_probability"],
            "malware_probability": result["malware_probability"],
            "permissions": result["permissions"],
            "detected_features": result["detected_features"],
            "feature_sources": result.get("feature_sources", {}),
            "apk_size_mb": result["apk_size_mb"],
            "analysis_time_seconds": result["total_analysis_time"],
            "analysis_mode": result["analysis_mode"],
            "dex_count": result["dex_count"],
        }
    except HTTPException:
        raise
    except (ValueError, FileNotFoundError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    finally:
        await file.close()
        if temp_path and os.path.exists(temp_path):
            os.remove(temp_path)
