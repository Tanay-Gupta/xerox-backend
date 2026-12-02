"""
Lightweight httpx client for Supabase PostgREST + Storage APIs.
Avoids heavyweight SDKs so FastAPI runs comfortably inside Render Free's 512 MB RAM.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import quote

import httpx
from fastapi import HTTPException

# Strictly public-safe columns (NEVER includes uploader_ip, user_agent, referer, client_meta)
PUBLIC_PRINT_COLUMNS = (
    "job_id,type,title,caption,nickname,country,paper_width_px,"
    "image_url,image_bytes,rotation,tape_color,status,created_at"
)

# Full columns for backend-only /admin panel
ADMIN_PRINT_COLUMNS = (
    "job_id,type,title,caption,nickname,country,paper_width_px,"
    "image_url,image_path,image_bytes,rotation,tape_color,status,"
    "uploader_ip,user_agent,accept_language,referer,geo_country,client_meta,created_at"
)


class SupabaseClient:
    def __init__(self, url: str, service_role_key: str, bucket: str) -> None:
        self.url = url.rstrip("/")
        self.key = service_role_key
        self.bucket = bucket
        self._client: Optional[httpx.AsyncClient] = None

    @property
    def configured(self) -> bool:
        return bool(self.url and self.key)

    def _headers(self, extra: Optional[Dict[str, str]] = None) -> Dict[str, str]:
        if not self.configured:
            raise HTTPException(
                status_code=503,
                detail="Backend is missing SUPABASE_URL or SUPABASE_SERVICE_ROLE_KEY.",
            )
        headers = {
            "apikey": self.key,
            "Authorization": f"Bearer {self.key}",
        }
        if extra:
            headers.update(extra)
        return headers

    async def client(self) -> httpx.AsyncClient:
        if self._client is None or self._client.is_closed:
            self._client = httpx.AsyncClient(timeout=20.0)
        return self._client

    async def close(self) -> None:
        if self._client is not None and not self._client.is_closed:
            await self._client.aclose()

    def public_storage_url(self, object_path: str) -> str:
        clean_path = object_path.lstrip("/")
        return f"{self.url}/storage/v1/object/public/{self.bucket}/{clean_path}"

    # ------------------------------------------------------------------
    # Storage Operations
    # ------------------------------------------------------------------
    async def upload_image(self, object_path: str, image_bytes: bytes, content_type: str = "image/webp") -> str:
        clean_path = object_path.lstrip("/")
        endpoint = f"{self.url}/storage/v1/object/{self.bucket}/{clean_path}"
        http = await self.client()
        resp = await http.post(
            endpoint,
            content=image_bytes,
            headers=self._headers(
                {
                    "Content-Type": content_type,
                    "Cache-Control": "public, max-age=31536000, immutable",
                    "x-upsert": "true",
                }
            ),
        )
        if resp.status_code not in (200, 201):
            raise HTTPException(
                status_code=502,
                detail=f"Supabase Storage upload failed ({resp.status_code}). Check bucket '{self.bucket}' exists.",
            )
        return self.public_storage_url(clean_path)

    async def delete_storage_object(self, object_path: str) -> bool:
        clean_path = object_path.lstrip("/")
        if not clean_path:
            return False
        endpoint = f"{self.url}/storage/v1/object/{self.bucket}/{quote(clean_path, safe='/')}"
        http = await self.client()
        resp = await http.delete(endpoint, headers=self._headers())
        return resp.status_code in (200, 204, 404)

    # ------------------------------------------------------------------
    # Public Wall & Submission Queries
    # ------------------------------------------------------------------
    async def insert_print(self, record: Dict[str, Any]) -> Dict[str, Any]:
        endpoint = f"{self.url}/rest/v1/prints"
        http = await self.client()
        resp = await http.post(
            endpoint,
            json=record,
            headers=self._headers(
                {
                    "Content-Type": "application/json",
                    "Prefer": "return=representation",
                }
            ),
        )
        if resp.status_code not in (200, 201):
            raise HTTPException(
                status_code=502,
                detail=f"Supabase database insert failed ({resp.status_code}). Did you run supabase/schema.sql?",
            )
        rows = resp.json()
        return rows[0] if isinstance(rows, list) and rows else record

    async def list_public_prints(
        self,
        filter_type: str = "all",
        limit: int = 60,
        offset: int = 0,
    ) -> Tuple[List[Dict[str, Any]], int]:
        endpoint = f"{self.url}/rest/v1/prints"
        params: Dict[str, str] = {
            "select": PUBLIC_PRINT_COLUMNS,
            "status": "neq.HIDDEN",
            "order": "created_at.desc",
            "limit": str(limit),
            "offset": str(offset),
        }
        if filter_type != "all":
            params["type"] = f"eq.{filter_type}"

        http = await self.client()
        resp = await http.get(
            endpoint,
            params=params,
            headers=self._headers({"Prefer": "count=exact"}),
        )
        if resp.status_code not in (200, 206):
            raise HTTPException(
                status_code=502,
                detail=f"Could not fetch wall prints from Supabase ({resp.status_code}).",
            )
        rows = resp.json()
        total = self._parse_total(resp, len(rows))
        return rows, total

    async def count_public_prints(self, status_filter: Optional[str] = None) -> int:
        endpoint = f"{self.url}/rest/v1/prints"
        params: Dict[str, str] = {"select": "id", "limit": "1"}
        if status_filter:
            params["status"] = f"eq.{status_filter}"
        else:
            params["status"] = "neq.HIDDEN"
        http = await self.client()
        resp = await http.get(
            endpoint,
            params=params,
            headers=self._headers({"Prefer": "count=exact"}),
        )
        if resp.status_code not in (200, 206):
            raise HTTPException(
                status_code=502,
                detail=f"Could not reach Supabase ({resp.status_code}).",
            )
        return self._parse_total(resp, len(resp.json()))

    async def get_print_by_job_id(
        self, job_id: str, include_private: bool = False
    ) -> Optional[Dict[str, Any]]:
        endpoint = f"{self.url}/rest/v1/prints"
        cols = ADMIN_PRINT_COLUMNS if include_private else PUBLIC_PRINT_COLUMNS
        http = await self.client()
        resp = await http.get(
            endpoint,
            params={"select": cols, "job_id": f"eq.{job_id}", "limit": "1"},
            headers=self._headers(),
        )
        if resp.status_code != 200:
            raise HTTPException(
                status_code=502,
                detail=f"Could not fetch print job ({resp.status_code}).",
            )
        rows = resp.json()
        return rows[0] if rows else None

    # ------------------------------------------------------------------
    # Admin-Only Queries (Protected by admin.py)
    # ------------------------------------------------------------------
    async def list_admin_prints(
        self,
        status_filter: str = "all",
        limit: int = 100,
        offset: int = 0,
    ) -> Tuple[List[Dict[str, Any]], int]:
        endpoint = f"{self.url}/rest/v1/prints"
        params: Dict[str, str] = {
            "select": ADMIN_PRINT_COLUMNS,
            "order": "created_at.desc",
            "limit": str(limit),
            "offset": str(offset),
        }
        if status_filter != "all":
            params["status"] = f"eq.{status_filter}"

        http = await self.client()
        resp = await http.get(
            endpoint,
            params=params,
            headers=self._headers({"Prefer": "count=exact"}),
        )
        if resp.status_code not in (200, 206):
            raise HTTPException(
                status_code=502,
                detail=f"Admin query failed ({resp.status_code}).",
            )
        rows = resp.json()
        return rows, self._parse_total(resp, len(rows))

    async def update_print_status(self, job_id: str, new_status: str) -> Optional[Dict[str, Any]]:
        endpoint = f"{self.url}/rest/v1/prints"
        http = await self.client()
        resp = await http.patch(
            endpoint,
            params={"job_id": f"eq.{job_id}"},
            json={"status": new_status},
            headers=self._headers(
                {
                    "Content-Type": "application/json",
                    "Prefer": "return=representation",
                }
            ),
        )
        if resp.status_code not in (200, 204):
            raise HTTPException(
                status_code=502,
                detail=f"Failed to update status ({resp.status_code}).",
            )
        rows = resp.json() if resp.content else []
        return rows[0] if isinstance(rows, list) and rows else None

    async def delete_print(self, job_id: str) -> Dict[str, Any]:
        """Delete print from both Supabase Storage and Postgres."""
        existing = await self.get_print_by_job_id(job_id, include_private=True)
        if not existing:
            raise HTTPException(status_code=404, detail="Print not found.")

        storage_deleted = False
        if existing.get("image_path"):
            storage_deleted = await self.delete_storage_object(existing["image_path"])

        endpoint = f"{self.url}/rest/v1/prints"
        http = await self.client()
        resp = await http.delete(
            endpoint,
            params={"job_id": f"eq.{job_id}"},
            headers=self._headers(),
        )
        if resp.status_code not in (200, 204):
            raise HTTPException(
                status_code=502,
                detail=f"Failed to delete print row ({resp.status_code}).",
            )
        return {"deleted": True, "jobId": job_id, "storageDeleted": storage_deleted}

    # ------------------------------------------------------------------
    # IP Blocklist (Admin Moderation)
    # ------------------------------------------------------------------
    async def is_ip_blocked(self, ip: str) -> bool:
        if not ip or ip == "unknown":
            return False
        endpoint = f"{self.url}/rest/v1/blocked_ips"
        http = await self.client()
        resp = await http.get(
            endpoint,
            params={"select": "ip", "ip": f"eq.{ip}", "limit": "1"},
            headers=self._headers(),
        )
        if resp.status_code != 200:
            # Fail open if blocked_ips table wasn't created yet
            return False
        return len(resp.json()) > 0

    async def list_blocked_ips(self) -> List[Dict[str, Any]]:
        endpoint = f"{self.url}/rest/v1/blocked_ips"
        http = await self.client()
        resp = await http.get(
            endpoint,
            params={"select": "ip,reason,created_at", "order": "created_at.desc"},
            headers=self._headers(),
        )
        if resp.status_code != 200:
            return []
        return resp.json()

    async def block_ip(self, ip: str, reason: str = "Blocked by admin") -> Dict[str, Any]:
        endpoint = f"{self.url}/rest/v1/blocked_ips"
        http = await self.client()
        resp = await http.post(
            endpoint,
            json={"ip": ip.strip(), "reason": reason.strip()[:160] or "Blocked by admin"},
            headers=self._headers(
                {
                    "Content-Type": "application/json",
                    "Prefer": "resolution=merge-duplicates,return=representation",
                }
            ),
        )
        if resp.status_code not in (200, 201):
            raise HTTPException(status_code=502, detail="Could not block IP.")
        rows = resp.json()
        return rows[0] if rows else {"ip": ip, "reason": reason}

    async def unblock_ip(self, ip: str) -> bool:
        endpoint = f"{self.url}/rest/v1/blocked_ips"
        http = await self.client()
        resp = await http.delete(
            endpoint,
            params={"ip": f"eq.{ip.strip()}"},
            headers=self._headers(),
        )
        return resp.status_code in (200, 204)

    @staticmethod
    def _parse_total(resp: httpx.Response, fallback: int) -> int:
        content_range = resp.headers.get("content-range", "")
        if "/" in content_range:
            raw_total = content_range.split("/")[-1]
            if raw_total.isdigit():
                return int(raw_total)
        return fallback
