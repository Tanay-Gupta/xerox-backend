"""
Pawprint Club — Lightweight FastAPI Backend (Render Free Tier + Supabase)

- Public Wall & Studio API (`/api/studio/status`, `/api/wall`, `/api/prints/*`).
- Skips real printer hardware: compresses submissions to 1-bit PNGs and saves to Supabase.
- Records uploader IP, User-Agent, Accept-Language, Referer, proxy geo headers,
  and optional client metadata in Supabase Postgres — strictly NEVER returned on public endpoints.
- Mounts the protected backend-only Admin Panel at `/admin`.
"""

from __future__ import annotations

import os
import random
import re
import secrets
import time
from collections import defaultdict, deque
from datetime import datetime, timezone
from typing import Any, Deque, Dict, Literal, Optional

from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from admin import create_admin_router
from compression import compress_thermal_image, decode_data_url
from supabase_client import SupabaseClient

load_dotenv()

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
SUPABASE_URL = os.getenv("SUPABASE_URL", "").rstrip("/")
SUPABASE_SERVICE_ROLE_KEY = os.getenv("SUPABASE_SERVICE_ROLE_KEY", "")
SUPABASE_BUCKET = os.getenv("SUPABASE_BUCKET", "pawprints")

ALLOWED_ORIGINS_RAW = os.getenv("ALLOWED_ORIGINS", "*")
ALLOWED_ORIGINS = (
    ["*"]
    if ALLOWED_ORIGINS_RAW.strip() == "*"
    else [o.strip().rstrip("/") for o in ALLOWED_ORIGINS_RAW.split(",") if o.strip()]
)

RATE_LIMIT_PER_HOUR = int(os.getenv("RATE_LIMIT_PER_HOUR", "15"))

VALID_MODES = ("photo", "quote", "poem", "doodle", "template")
TAPE_COLORS = ("#FFB644", "#C9F04B", "#EF8CDE", "#61A9F5", "#FF6B70", "#FFF9C7")

_submit_timestamps: Dict[str, Deque[float]] = defaultdict(deque)


# ---------------------------------------------------------------------------
# Schemas
# ---------------------------------------------------------------------------
class PreviewRequest(BaseModel):
    mode: Literal["photo", "quote", "poem", "doodle", "template"] = "photo"
    paperWidthPx: int = Field(default=1200, ge=200, le=1200)
    heightPx: int = Field(default=480, ge=60, le=4000)
    previewDataUrl: str = Field(..., min_length=32)


class SubmitRequest(BaseModel):
    mode: Literal["photo", "quote", "poem", "doodle", "template"]
    title: str = Field(default="Tiny Print", max_length=120)
    caption: str = Field(default="", max_length=240)
    nickname: str = Field(default="", max_length=48)
    country: str = Field(default="", max_length=48)
    paperWidthPx: int = Field(default=1200)
    previewDataUrl: str = Field(..., min_length=32)
    clientMeta: Optional[Dict[str, Any]] = Field(default=None)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def _clean_text(value: str, fallback: str, max_len: int) -> str:
    cleaned = re.sub(r"\s+", " ", (value or "").strip())
    return (cleaned or fallback)[:max_len]


def _extract_client_ip(request: Request) -> str:
    # Prefer trusted proxy headers (Cloudflare / Render / Vercel) before socket IP
    for header in ("cf-connecting-ip", "x-real-ip", "x-forwarded-for"):
        val = request.headers.get(header)
        if val:
            first = val.split(",")[0].strip()
            if first:
                return first[:64]
    return (request.client.host if request.client else "unknown")[:64]


def _collect_private_metadata(request: Request, client_meta: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Capture moderation/protection telemetry for Postgres (never exposed to public frontend)."""
    ip = _extract_client_ip(request)
    ua = (request.headers.get("user-agent") or "")[:512]
    lang = (request.headers.get("accept-language") or "")[:128]
    referer = (request.headers.get("referer") or request.headers.get("origin") or "")[:512]
    geo_country = (
        request.headers.get("cf-ipcountry")
        or request.headers.get("x-vercel-ip-country")
        or ""
    )[:16]

    safe_client_meta: Dict[str, Any] = {}
    if isinstance(client_meta, dict):
        # Store only small primitive telemetry fields (timezone, screen, platform, language)
        for key in ("timezone", "language", "screen", "viewport", "platform"):
            val = client_meta.get(key)
            if isinstance(val, (str, int, float, bool)):
                safe_client_meta[key] = str(val)[:120]

    return {
        "uploader_ip": ip,
        "user_agent": ua or None,
        "accept_language": lang or None,
        "referer": referer or None,
        "geo_country": geo_country or None,
        "client_meta": safe_client_meta,
    }


def _format_relative_time(iso_str: Optional[str]) -> str:
    if not iso_str:
        return "Just now"
    try:
        dt = datetime.fromisoformat(iso_str.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        diff = max(0, int((datetime.now(timezone.utc) - dt).total_seconds()))
        if diff < 60:
            return "Just now"
        if diff < 3600:
            mins = diff // 60
            return f"{mins} min ago" if mins == 1 else f"{mins} mins ago"
        if diff < 86400:
            hrs = diff // 3600
            return f"{hrs} hour ago" if hrs == 1 else f"{hrs} hours ago"
        days = diff // 86400
        if days < 14:
            return f"{days} day ago" if days == 1 else f"{days} days ago"
        return dt.strftime("%b %d, %Y")
    except Exception:
        return "Recently"


def _row_to_public_entry(row: Dict[str, Any]) -> Dict[str, Any]:
    """Strictly map only public-safe fields for the frontend Wall."""
    return {
        "id": row["job_id"],
        "type": row["type"],
        "title": row["title"],
        "caption": row.get("caption") or row["title"],
        "nickname": row.get("nickname") or "Anonymous Stranger",
        "country": row.get("country") or "Somewhere on Earth",
        "createdAt": _format_relative_time(row.get("created_at")),
        "createdAtIso": row.get("created_at"),
        "rotation": float(row.get("rotation", 0.0)),
        "tapeColor": row.get("tape_color") or "#FFB644",
        "thermalDataUrl": row["image_url"],
        "paperWidthPx": int(row.get("paper_width_px") or 384),
        "status": row.get("status") or "PINNED_TO_WALL",
    }


def _check_rate_limit(client_ip: str) -> None:
    if RATE_LIMIT_PER_HOUR <= 0:
        return
    now = time.monotonic()
    window = 3600.0
    bucket = _submit_timestamps[client_ip]
    while bucket and (now - bucket[0]) > window:
        bucket.popleft()
    if len(bucket) >= RATE_LIMIT_PER_HOUR:
        raise HTTPException(
            status_code=429,
            detail="Whoa, slow down speedy paws! Too many prints this hour — try again shortly.",
        )
    bucket.append(now)


def _generate_job_id() -> str:
    year = datetime.now(timezone.utc).year
    token = secrets.token_hex(3).upper()
    return f"CAT-{year}-{token}"


# ---------------------------------------------------------------------------
# FastAPI App
# ---------------------------------------------------------------------------
db = SupabaseClient(SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY, SUPABASE_BUCKET)

app = FastAPI(
    title="Pawprint Club API",
    version="2.0.0",
    description="Lightweight Supabase-backed wall API + backend-only admin panel.",
    docs_url=None,   # Disable public Swagger UI in production
    redoc_url=None,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["*"],
)

# Mount backend-only protected admin panel at /admin
app.include_router(create_admin_router(db))


@app.on_event("shutdown")
async def _shutdown() -> None:
    await db.close()


@app.get("/health")
async def health(db_ping: bool = Query(default=False, alias="db")) -> Dict[str, Any]:
    result: Dict[str, Any] = {
        "ok": True,
        "service": "pawprint-club-api",
        "supabaseConfigured": db.configured,
    }
    if db_ping and db.configured:
        result["totalPrints"] = await db.count_public_prints()
    return result


@app.get("/api/studio/status")
async def get_studio_status() -> Dict[str, Any]:
    total_prints = await db.count_public_prints()
    queued_prints = await db.count_public_prints(status_filter="QUEUED")
    return {
        "simulated": False,
        "available": True,
        "state": "READY",
        "message": "The cat is ready to print.",
        "queueLength": queued_prints,
        "totalPrints": total_prints,
        "paperWidthMm": 58,
        "hardwareConnected": False,
    }


@app.get("/api/wall")
async def get_wall(
    filter: str = Query(default="all"),
    limit: int = Query(default=60, ge=1, le=120),
    offset: int = Query(default=0, ge=0),
) -> Dict[str, Any]:
    clean_filter = filter.lower().strip()
    if clean_filter != "all" and clean_filter not in VALID_MODES:
        raise HTTPException(status_code=400, detail="Invalid filter category.")

    rows, filtered_total = await db.list_public_prints(
        filter_type=clean_filter, limit=limit, offset=offset
    )
    total_all = (
        filtered_total if clean_filter == "all" else await db.count_public_prints()
    )
    return {
        "simulated": False,
        "total": total_all,
        "filteredTotal": filtered_total,
        "entries": [_row_to_public_entry(r) for r in rows],
    }


@app.post("/api/prints/preview")
async def preview_print(payload: PreviewRequest) -> Dict[str, Any]:
    paper_width = 576 if payload.paperWidthPx >= 500 else 384
    return {
        "simulated": False,
        "paperWidthPx": paper_width,
        "previewDataUrl": payload.previewDataUrl,
        "estimatedHeightMm": round(payload.heightPx * 0.14),
    }


@app.post("/api/prints/submit")
async def submit_print(payload: SubmitRequest, request: Request) -> Dict[str, Any]:
    private_meta = _collect_private_metadata(request, payload.clientMeta)
    client_ip = private_meta["uploader_ip"]

    if await db.is_ip_blocked(client_ip):
        raise HTTPException(
            status_code=403,
            detail="Submissions from your network are currently paused.",
        )

    _check_rate_limit(client_ip)

    raw_bytes = decode_data_url(payload.previewDataUrl)
    webp_bytes, final_w, final_h = compress_thermal_image(
        raw_bytes, target_width_px=1200
    )

    job_id = _generate_job_id()
    object_path = f"prints/{job_id}.webp"
    public_url = await db.upload_image(object_path, webp_bytes, content_type="image/webp")

    record = {
        "job_id": job_id,
        "type": payload.mode,
        "title": _clean_text(payload.title, "Tiny Print", 120),
        "caption": _clean_text(payload.caption or payload.title, "", 240),
        "nickname": _clean_text(payload.nickname, "Anonymous Stranger", 48),
        "country": _clean_text(payload.country, "Somewhere on Earth", 48),
        "paper_width_px": final_w,
        "image_url": public_url,
        "image_path": object_path,
        "image_bytes": len(webp_bytes),
        "rotation": round(random.uniform(-2.5, 2.5), 1),
        "tape_color": random.choice(TAPE_COLORS),
        "status": "QUEUED",
        **private_meta,
    }

    saved_row = await db.insert_print(record)
    entry = _row_to_public_entry(saved_row)

    return {
        "simulated": False,
        "jobId": job_id,
        "status": "QUEUED FOR STUDIO WALL",
        "compressedBytes": len(webp_bytes),
        "format": "webp-2bit",
        "dimensions": {"width": final_w, "height": final_h},
        "entry": entry,
    }


@app.get("/api/prints/{job_id}")
async def get_print_status(job_id: str) -> Dict[str, Any]:
    if not re.match(r"^CAT-\d{4}-[A-Z0-9]{4,8}$", job_id):
        raise HTTPException(status_code=400, detail="Invalid job ID format.")

    row = await db.get_print_by_job_id(job_id, include_private=False)
    if not row:
        raise HTTPException(status_code=404, detail="Print job not found.")

    return {
        "simulated": False,
        "jobId": row["job_id"],
        "status": "PINNED TO THE WALL · READY TO PRINT",
        "done": True,
    }
