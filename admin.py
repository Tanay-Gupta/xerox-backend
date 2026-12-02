"""
Backend-Only Protected Admin Panel for Pawprint Club.
Accessible ONLY on the FastAPI backend URL (e.g. https://your-api.onrender.com/admin).
Never exposed in the Next.js frontend.

Security features:
- Fails closed (HTTP 503) if ADMIN_PASSWORD is not set in environment variables.
- Constant-time credential checks (`hmac.compare_digest`).
- HttpOnly, SameSite=Strict, HMAC-SHA256 signed session cookie (plus Basic Auth fallback).
- Brute-force login rate limiter per IP.
- X-Robots-Tag: noindex, nofollow & Cache-Control: no-store on every admin response.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import html
import os
import secrets
import time
from collections import defaultdict, deque
from typing import Any, Deque, Dict, Literal, Optional

from fastapi import APIRouter, Depends, Form, HTTPException, Query, Request, Response
from fastapi.responses import HTMLResponse, RedirectResponse
from pydantic import BaseModel, Field

from supabase_client import SupabaseClient

SESSION_COOKIE_NAME = "pawprint_admin_session"
SESSION_TTL_SECONDS = 60 * 60 * 12  # 12 hours
LOGIN_MAX_ATTEMPTS = 8
LOGIN_WINDOW_SECONDS = 900  # 15 minutes

_login_attempts: Dict[str, Deque[float]] = defaultdict(deque)
_fallback_secret = secrets.token_hex(32)


def _admin_username() -> str:
    return os.getenv("ADMIN_USERNAME", "admin").strip()


def _admin_password() -> str:
    return os.getenv("ADMIN_PASSWORD", "")


def _signing_secret() -> bytes:
    secret = os.getenv("ADMIN_SECRET_KEY", "").strip() or _admin_password() or _fallback_secret
    return secret.encode("utf-8")


def _create_session_token(username: str) -> str:
    exp = int(time.time()) + SESSION_TTL_SECONDS
    payload = f"{username}|{exp}"
    sig = hmac.new(_signing_secret(), payload.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{payload}|{sig}"


def _verify_session_token(token: Optional[str]) -> bool:
    if not token or not _admin_password():
        return False
    parts = token.split("|")
    if len(parts) != 3:
        return False
    username, exp_str, sig = parts
    try:
        exp = int(exp_str)
    except ValueError:
        return False
    if exp < int(time.time()):
        return False
    if not hmac.compare_digest(username, _admin_username()):
        return False
    expected = hmac.new(
        _signing_secret(), f"{username}|{exp_str}".encode("utf-8"), hashlib.sha256
    ).hexdigest()
    return hmac.compare_digest(sig, expected)


def _verify_basic_auth(auth_header: Optional[str]) -> bool:
    if not auth_header or not auth_header.startswith("Basic ") or not _admin_password():
        return False
    try:
        decoded = base64.b64decode(auth_header[6:].strip()).decode("utf-8")
        user, pwd = decoded.split(":", 1)
    except Exception:
        return False
    return hmac.compare_digest(user, _admin_username()) and hmac.compare_digest(
        pwd, _admin_password()
    )


def _is_authenticated(request: Request) -> bool:
    return _verify_session_token(
        request.cookies.get(SESSION_COOKIE_NAME)
    ) or _verify_basic_auth(request.headers.get("authorization"))


def _client_ip(request: Request) -> str:
    return (
        request.headers.get("cf-connecting-ip")
        or request.headers.get("x-forwarded-for", "").split(",")[0].strip()
        or (request.client.host if request.client else "unknown")
    )


def _check_login_rate_limit(ip: str) -> None:
    now = time.monotonic()
    q = _login_attempts[ip]
    while q and (now - q[0]) > LOGIN_WINDOW_SECONDS:
        q.popleft()
    if len(q) >= LOGIN_MAX_ATTEMPTS:
        raise HTTPException(
            status_code=429,
            detail="Too many failed login attempts. Wait 15 minutes and try again.",
        )


def _record_failed_login(ip: str) -> None:
    _login_attempts[ip].append(time.monotonic())


def _no_index_headers() -> Dict[str, str]:
    return {
        "X-Robots-Tag": "noindex, nofollow, noarchive",
        "Cache-Control": "no-store, no-cache, must-revalidate",
        "X-Frame-Options": "DENY",
        "X-Content-Type-Options": "nosniff",
    }


class StatusUpdateBody(BaseModel):
    status: Literal["QUEUED", "PINNED_TO_WALL", "PRINTED", "HIDDEN"]


class BlockIpBody(BaseModel):
    ip: str = Field(..., min_length=3, max_length=64)
    reason: str = Field(default="Blocked by admin", max_length=160)


def create_admin_router(db: SupabaseClient) -> APIRouter:
    router = APIRouter(prefix="/admin", tags=["admin"])

    def require_admin(request: Request) -> None:
        if not _admin_password():
            raise HTTPException(
                status_code=503,
                detail="Admin panel is disabled until ADMIN_PASSWORD is set in backend env vars.",
            )
        if not _is_authenticated(request):
            raise HTTPException(status_code=401, detail="Admin authentication required.")

    @router.get("/login", response_class=HTMLResponse)
    async def admin_login_page(request: Request, err: Optional[str] = None) -> Response:
        if _is_authenticated(request):
            return RedirectResponse(url="/admin", status_code=303, headers=_no_index_headers())
        disabled = not bool(_admin_password())
        err_html = f'<div class="err">{html.escape(err)}</div>' if err else ""
        if disabled:
            err_html = '<div class="err">ADMIN_PASSWORD is not configured on the backend server yet.</div>'
        page = f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <meta name="robots" content="noindex,nofollow" />
  <title>Pawprint Club · Admin Login</title>
  <style>
    body{{margin:0;min-height:100vh;display:grid;place-items:center;background:#FFFDF2;color:#151515;font-family:system-ui,-apple-system,sans-serif;padding:20px;}}
    .card{{width:100%;max-width:380px;background:#fff;border:2px solid #151515;border-radius:18px;box-shadow:6px 6px 0 #151515;padding:28px;}}
    h1{{margin:0 0 6px;font-size:1.5rem;}}
    p{{margin:0 0 20px;color:#555;font-size:.92rem;}}
    label{{display:block;font-weight:700;font-size:.85rem;margin:12px 0 6px;}}
    input{{width:100%;box-sizing:border-box;padding:11px 12px;border:2px solid #151515;border-radius:10px;font-size:1rem;}}
    button{{width:100%;margin-top:18px;padding:12px;background:#C9F04B;color:#151515;border:2px solid #151515;border-radius:12px;font-weight:800;font-size:1rem;cursor:pointer;box-shadow:4px 4px 0 #151515;}}
    button:active{{transform:translate(2px,2px);box-shadow:2px 2px 0 #151515;}}
    .err{{background:#FFE4E6;border:2px solid #151515;border-radius:10px;padding:10px 12px;margin-bottom:14px;font-size:.88rem;font-weight:600;}}
  </style>
</head>
<body>
  <form class="card" method="post" action="/admin/login">
    <h1>Pawprint Admin</h1>
    <p>Backend-only moderation &amp; queue control.</p>
    {err_html}
    <label for="username">Username</label>
    <input id="username" name="username" type="text" required autocomplete="username" value="{html.escape(_admin_username())}" />
    <label for="password">Password</label>
    <input id="password" name="password" type="password" required autocomplete="current-password" />
    <button type="submit" {"disabled" if disabled else ""}>Sign In →</button>
  </form>
</body>
</html>"""
        return HTMLResponse(content=page, headers=_no_index_headers())

    @router.post("/login")
    async def admin_login_submit(
        request: Request,
        username: str = Form(...),
        password: str = Form(...),
    ) -> Response:
        if not _admin_password():
            return RedirectResponse(
                url="/admin/login?err=ADMIN_PASSWORD+not+configured",
                status_code=303,
                headers=_no_index_headers(),
            )
        ip = _client_ip(request)
        _check_login_rate_limit(ip)

        ok_user = hmac.compare_digest(username.strip(), _admin_username())
        ok_pwd = hmac.compare_digest(password, _admin_password())
        if not (ok_user and ok_pwd):
            _record_failed_login(ip)
            return RedirectResponse(
                url="/admin/login?err=Invalid+username+or+password",
                status_code=303,
                headers=_no_index_headers(),
            )

        token = _create_session_token(_admin_username())
        is_https = request.url.scheme == "https" or request.headers.get("x-forwarded-proto") == "https"
        resp = RedirectResponse(url="/admin", status_code=303, headers=_no_index_headers())
        resp.set_cookie(
            key=SESSION_COOKIE_NAME,
            value=token,
            max_age=SESSION_TTL_SECONDS,
            httponly=True,
            secure=is_https,
            samesite="strict",
            path="/admin",
        )
        return resp

    @router.post("/logout")
    async def admin_logout() -> Response:
        resp = RedirectResponse(url="/admin/login", status_code=303, headers=_no_index_headers())
        resp.delete_cookie(SESSION_COOKIE_NAME, path="/admin")
        return resp

    @router.get("", response_class=HTMLResponse)
    @router.get("/", response_class=HTMLResponse)
    async def admin_dashboard(request: Request) -> Response:
        if not _admin_password():
            return RedirectResponse(url="/admin/login", status_code=303, headers=_no_index_headers())
        if not _is_authenticated(request):
            return RedirectResponse(url="/admin/login", status_code=303, headers=_no_index_headers())
        return HTMLResponse(content=ADMIN_DASHBOARD_HTML, headers=_no_index_headers())

    # ------------------------------------------------------------------
    # Admin JSON APIs
    # ------------------------------------------------------------------
    @router.get("/api/prints")
    async def admin_list_prints(
        status: str = Query(default="all"),
        limit: int = Query(default=100, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
        _: None = Depends(require_admin),
    ) -> Dict[str, Any]:
        valid_statuses = ("all", "QUEUED", "PINNED_TO_WALL", "PRINTED", "HIDDEN")
        if status not in valid_statuses:
            raise HTTPException(status_code=400, detail="Invalid status filter.")
        rows, total = await db.list_admin_prints(status_filter=status, limit=limit, offset=offset)
        blocked = await db.list_blocked_ips()
        return {"total": total, "prints": rows, "blockedIps": blocked}

    @router.patch("/api/prints/{job_id}/status")
    async def admin_update_status(
        job_id: str,
        body: StatusUpdateBody,
        _: None = Depends(require_admin),
    ) -> Dict[str, Any]:
        updated = await db.update_print_status(job_id, body.status)
        if not updated:
            raise HTTPException(status_code=404, detail="Print not found.")
        return {"ok": True, "print": updated}

    @router.delete("/api/prints/{job_id}")
    async def admin_delete_print(
        job_id: str,
        _: None = Depends(require_admin),
    ) -> Dict[str, Any]:
        return await db.delete_print(job_id)

    @router.post("/api/blocked-ips")
    async def admin_block_ip(
        body: BlockIpBody,
        _: None = Depends(require_admin),
    ) -> Dict[str, Any]:
        entry = await db.block_ip(body.ip, body.reason)
        return {"ok": True, "blocked": entry}

    @router.delete("/api/blocked-ips/{ip}")
    async def admin_unblock_ip(
        ip: str,
        _: None = Depends(require_admin),
    ) -> Dict[str, Any]:
        await db.unblock_ip(ip)
        return {"ok": True, "unblocked": ip}

    return router


ADMIN_DASHBOARD_HTML = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <meta name="robots" content="noindex,nofollow" />
  <title>Pawprint Club · Backend Admin</title>
  <style>
    :root{--bg:#FFFDF2;--ink:#151515;--lime:#C9F04B;--coral:#FF6B70;--yellow:#FFF9C7;--sky:#61A9F5;--orange:#FFB644;}
    *{box-sizing:border-box;}
    body{margin:0;background:var(--bg);color:var(--ink);font-family:system-ui,-apple-system,sans-serif;padding:24px;}
    .wrap{max-width:1200px;margin:0 auto;}
    header{display:flex;flex-wrap:wrap;gap:12px;align-items:center;justify-content:space-between;background:#fff;border:2px solid var(--ink);border-radius:16px;padding:16px 20px;box-shadow:5px 5px 0 var(--ink);margin-bottom:20px;}
    h1{margin:0;font-size:1.4rem;}
    .sub{font-size:.85rem;color:#555;}
    .row{display:flex;flex-wrap:wrap;gap:10px;align-items:center;}
    button,.tab{border:2px solid var(--ink);border-radius:10px;padding:8px 14px;font-weight:700;cursor:pointer;background:#fff;color:var(--ink);}
    .tab.active{background:var(--lime);box-shadow:3px 3px 0 var(--ink);}
    .btn-danger{background:var(--coral);}
    .btn-sky{background:var(--sky);}
    .btn-orange{background:var(--orange);}
    input.search{border:2px solid var(--ink);border-radius:10px;padding:8px 12px;min-width:240px;font-size:.92rem;}
    .stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px;margin:16px 0 20px;}
    .stat{background:#fff;border:2px solid var(--ink);border-radius:14px;padding:14px 16px;box-shadow:4px 4px 0 var(--ink);}
    .stat strong{display:block;font-size:1.6rem;}
    .grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(310px,1fr));gap:16px;}
    .card{background:#fff;border:2px solid var(--ink);border-radius:16px;padding:14px;box-shadow:4px 4px 0 var(--ink);display:flex;flex-direction:column;gap:10px;}
    .thumb{width:100%;max-height:260px;object-fit:contain;background:#f7f7f7;border:2px solid var(--ink);border-radius:8px;}
    .meta{font-size:.8rem;font-family:ui-monospace,monospace;background:var(--yellow);border:1.5px solid var(--ink);border-radius:8px;padding:8px;word-break:break-word;line-height:1.45;}
    .badge{display:inline-block;padding:2px 8px;border:1.5px solid var(--ink);border-radius:999px;font-size:.75rem;font-weight:800;background:#eee;}
    .badge.QUEUED{background:var(--orange);}
    .badge.PINNED_TO_WALL{background:var(--lime);}
    .badge.PRINTED{background:var(--sky);}
    .badge.HIDDEN{background:#ddd;}
    .actions{display:flex;flex-wrap:wrap;gap:6px;margin-top:auto;}
    .actions button{padding:6px 10px;font-size:.78rem;}
    .blocked-box{margin-top:26px;background:#fff;border:2px solid var(--ink);border-radius:16px;padding:16px;box-shadow:4px 4px 0 var(--ink);}
    .chip{display:inline-flex;align-items:center;gap:8px;background:#FFE4E6;border:1.5px solid var(--ink);border-radius:999px;padding:4px 10px;margin:4px;font-size:.82rem;font-family:ui-monospace,monospace;}
    .chip button{padding:2px 7px;font-size:.72rem;}
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <div>
        <h1>Pawprint Club · Backend Admin</h1>
        <div class="sub">Delete Wall/Queue photos, inspect uploader IPs &amp; metadata, and block abusive IPs.</div>
      </div>
      <div class="row">
        <button id="refreshBtn" class="btn-sky">Refresh</button>
        <form method="post" action="/admin/logout" style="margin:0;">
          <button type="submit">Log Out</button>
        </form>
      </div>
    </header>

    <div class="row" style="justify-content:space-between;">
      <div class="row" id="tabs">
        <button class="tab active" data-status="all">All Prints</button>
        <button class="tab" data-status="QUEUED">In Queue</button>
        <button class="tab" data-status="PINNED_TO_WALL">On Wall</button>
        <button class="tab" data-status="PRINTED">Printed</button>
        <button class="tab" data-status="HIDDEN">Hidden</button>
      </div>
      <input id="searchBox" class="search" type="search" placeholder="Search job ID, nickname, or IP…" />
    </div>

    <div class="stats" id="stats"></div>
    <div class="grid" id="grid">Loading prints…</div>

    <section class="blocked-box">
      <h2 style="margin:0 0 10px;font-size:1.05rem;">Blocked IPs</h2>
      <div id="blockedList">None</div>
    </section>
  </div>

  <script>
    let currentStatus = 'all';
    let allPrints = [];
    let blockedIps = [];

    function esc(s) {
      return String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
    }

    async function loadData() {
      const grid = document.getElementById('grid');
      grid.textContent = 'Loading…';
      const res = await fetch('/admin/api/prints?status=' + encodeURIComponent(currentStatus));
      if (res.status === 401) { location.href = '/admin/login'; return; }
      const data = await res.json();
      allPrints = data.prints || [];
      blockedIps = data.blockedIps || [];
      render();
    }

    function render() {
      const q = document.getElementById('searchBox').value.trim().toLowerCase();
      const filtered = allPrints.filter(p => {
        if (!q) return true;
        return [p.job_id, p.title, p.nickname, p.country, p.uploader_ip, p.user_agent]
          .some(v => String(v || '').toLowerCase().includes(q));
      });

      const queuedCount = allPrints.filter(p => p.status === 'QUEUED').length;
      const wallCount = allPrints.filter(p => p.status === 'PINNED_TO_WALL').length;
      const totalKb = Math.round(allPrints.reduce((s, p) => s + (p.image_bytes || 0), 0) / 1024);

      document.getElementById('stats').innerHTML = `
        <div class="stat"><span>Showing</span><strong>${filtered.length}</strong></div>
        <div class="stat"><span>In Queue</span><strong>${queuedCount}</strong></div>
        <div class="stat"><span>Pinned to Wall</span><strong>${wallCount}</strong></div>
        <div class="stat"><span>Storage Used</span><strong>${totalKb} KB</strong></div>
      `;

      const grid = document.getElementById('grid');
      if (!filtered.length) {
        grid.innerHTML = '<p>No prints match this filter.</p>';
      } else {
        grid.innerHTML = filtered.map(p => `
          <article class="card">
            <div class="row" style="justify-content:space-between;">
              <strong>${esc(p.job_id)}</strong>
              <span class="badge ${esc(p.status)}">${esc(p.status)}</span>
            </div>
            <img class="thumb" src="${esc(p.image_url)}" alt="${esc(p.title)}" loading="lazy" />
            <div>
              <strong>${esc(p.title)}</strong> · ${esc(p.type)}<br/>
              <small>By ${esc(p.nickname)} (${esc(p.country)}) · ${Math.round((p.image_bytes || 0)/1024)} KB</small>
            </div>
            <div class="meta">
              <div><strong>IP:</strong> ${esc(p.uploader_ip || 'unknown')} ${p.geo_country ? '(' + esc(p.geo_country) + ')' : ''}</div>
              <div><strong>UA:</strong> ${esc((p.user_agent || 'n/a').slice(0, 120))}</div>
              <div><strong>Lang:</strong> ${esc(p.accept_language || 'n/a')}</div>
              <div><strong>Time:</strong> ${esc(p.created_at || '')}</div>
            </div>
            <div class="actions">
              <button onclick="setStatus('${esc(p.job_id)}','PINNED_TO_WALL')">Pin Wall</button>
              <button onclick="setStatus('${esc(p.job_id)}','QUEUED')">Queue</button>
              <button onclick="setStatus('${esc(p.job_id)}','PRINTED')">Printed</button>
              ${p.uploader_ip ? `<button class="btn-orange" onclick="banIp('${esc(p.uploader_ip)}')">Ban IP</button>` : ''}
              <button class="btn-danger" onclick="deletePrint('${esc(p.job_id)}')">Delete</button>
            </div>
          </article>
        `).join('');
      }

      const bl = document.getElementById('blockedList');
      bl.innerHTML = blockedIps.length
        ? blockedIps.map(b => `<span class="chip">${esc(b.ip)} <button onclick="unbanIp('${esc(b.ip)}')">Unban</button></span>`).join('')
        : 'No blocked IPs.';
    }

    async function setStatus(jobId, status) {
      await fetch('/admin/api/prints/' + encodeURIComponent(jobId) + '/status', {
        method: 'PATCH',
        headers: {'Content-Type':'application/json'},
        body: JSON.stringify({ status })
      });
      await loadData();
    }

    async function deletePrint(jobId) {
      if (!confirm('Permanently delete ' + jobId + ' from both Supabase Storage and The Wall/Queue?')) return;
      await fetch('/admin/api/prints/' + encodeURIComponent(jobId), { method: 'DELETE' });
      await loadData();
    }

    async function banIp(ip) {
      if (!confirm('Block future uploads from IP ' + ip + '?')) return;
      await fetch('/admin/api/blocked-ips', {
        method: 'POST',
        headers: {'Content-Type':'application/json'},
        body: JSON.stringify({ ip, reason: 'Blocked from admin dashboard' })
      });
      await loadData();
    }

    async function unbanIp(ip) {
      await fetch('/admin/api/blocked-ips/' + encodeURIComponent(ip), { method: 'DELETE' });
      await loadData();
    }

    document.getElementById('tabs').addEventListener('click', e => {
      const btn = e.target.closest('.tab');
      if (!btn) return;
      document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
      btn.classList.add('active');
      currentStatus = btn.dataset.status;
      loadData();
    });
    document.getElementById('searchBox').addEventListener('input', render);
    document.getElementById('refreshBtn').addEventListener('click', loadData);
    loadData();
  </script>
</body>
</html>
"""
