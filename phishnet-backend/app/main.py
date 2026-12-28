"""FastAPI application for PhishNet URL scanning, bulk analysis, and SPA serving."""

from __future__ import annotations

import csv
import io
import ipaddress
import json
import logging
import os
import re
import threading
import time
from collections import defaultdict, deque
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager
from html import escape
from pathlib import Path
from typing import Any, Literal

from fastapi import FastAPI, Header, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import (
    FileResponse,
    HTMLResponse,
    JSONResponse,
    PlainTextResponse,
    Response,
    StreamingResponse,
)
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from app import db, feeds, scanner

_CLIENT_ID_RE = re.compile(r"^[A-Za-z0-9_-]{16,64}$")
_REPORT_ID_RE = re.compile(r"^[A-Za-z0-9_-]{4,64}$")

_BASE_DIR = Path(__file__).resolve().parent.parent
_DEFAULT_STATIC_DIR = _BASE_DIR.parent / "dist"

_log = logging.getLogger("phishnet")

_SECURITY_HEADERS = {
    "Strict-Transport-Security": "max-age=63072000; includeSubDomains",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "X-Frame-Options": "DENY",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
}
_CONTENT_SECURITY_POLICY = (
    "default-src 'self'; img-src 'self' data:; script-src 'self'; style-src 'self'; "
    "connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; "
    "frame-ancestors 'none'"
)

_FEEDBACK_PER_MINUTE = 10
_SHARE_IMAGES = {"phishing", "suspicious", "safe"}
_HINDI_VERDICTS = {
    "phishing": "ठगी का लिंक लगता है",
    "suspicious": "संदिग्ध",
    "safe": "खतरे का कोई बड़ा संकेत नहीं",
    "unreachable": "जाँच नहीं हो पाई",
}

_MAX_REQUEST_BYTES = 1_000_000  # 50 links of the longest kind need about a tenth of this

_RATE_WINDOW_SECONDS = 60.0
_RATE_SWEEP_SIZE = 1000

_rate_lock = threading.Lock()
_rate_buckets: dict[str, deque[float]] = defaultdict(deque)


def _api_keys() -> set[str]:
    raw = os.environ.get("PHISHNET_API_KEYS", "")
    return {k.strip() for k in raw.split(",") if k.strip()}


def _client_ip_header() -> str:
    """Name of the header the hosting platform sets to the caller's real IP.

    X-Forwarded-For is never used: callers can put anything in it. Render sets RENDER=true
    and sits behind Cloudflare, which overwrites True-Client-IP on every request.
    """
    configured = os.environ.get("CLIENT_IP_HEADER")
    if configured is not None:
        return configured.strip()
    return "true-client-ip" if os.environ.get("RENDER") else ""


def _contact_email() -> str:
    return os.environ.get("CONTACT_EMAIL", "").strip()


def _free_scans_per_minute() -> int:
    try:
        return max(1, int(os.environ.get("FREE_SCANS_PER_MINUTE", "8")))
    except ValueError:
        return 8


def _bulk_max_urls() -> int:
    try:
        return max(1, int(os.environ.get("BULK_MAX_URLS", "50")))
    except ValueError:
        return 50


def _cors_origins() -> list[str]:
    raw = os.environ.get("CORS_ORIGINS", "http://localhost:3000")
    origins = [o.strip() for o in raw.split(",") if o.strip()]
    for dev_origin in ("http://localhost:3000", "http://localhost:5173"):
        if dev_origin not in origins:
            origins.append(dev_origin)
    return origins


def _static_dir() -> Path:
    raw = os.environ.get("STATIC_DIR", "").strip()
    return Path(raw) if raw else _DEFAULT_STATIC_DIR


def _site_url(request: Request) -> str:
    env_url = os.environ.get("SITE_URL", "").strip().rstrip("/")
    if env_url:
        return env_url
    return str(request.base_url).rstrip("/")


def _client_ip(request: Request) -> str:
    """Return the caller's rate-limit identity: an IPv4 address or an IPv6 /64 network."""
    raw = request.client.host if request.client else "unknown"
    header = _client_ip_header()
    if header:
        raw = request.headers.get(header, "").strip() or raw
    try:
        addr = ipaddress.ip_address(raw)
    except ValueError:
        return request.client.host if request.client else "unknown"
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is None:
        return str(ipaddress.ip_network((addr, 64), strict=False))
    return str(addr)


def _check_rate_limit(ip: str, limit: int, what: str = "scans") -> None:
    now = time.monotonic()
    cutoff = now - _RATE_WINDOW_SECONDS
    with _rate_lock:
        if len(_rate_buckets) >= _RATE_SWEEP_SIZE:
            for key in [k for k, b in _rate_buckets.items() if not b or b[-1] < cutoff]:
                del _rate_buckets[key]
        bucket = _rate_buckets[f"{what}:{ip}"]
        while bucket and bucket[0] < cutoff:
            bucket.popleft()
        if len(bucket) >= limit:
            raise HTTPException(
                status_code=429,
                detail=f"Rate limit exceeded ({limit} {what} per minute). Please wait a moment and try again.",
            )
        bucket.append(now)


def _require_api_key(x_api_key: str | None) -> None:
    keys = _api_keys()
    if not keys:
        raise HTTPException(
            status_code=503,
            detail="Pro bulk scanning is not configured on this server.",
        )
    if not x_api_key or x_api_key.strip() not in keys:
        raise HTTPException(status_code=401, detail="Invalid or missing API key.")


def _csv_safe(value: Any) -> Any:
    """Stop spreadsheets running a cell as a formula: a scanned URL is untrusted text."""
    if isinstance(value, str) and value.startswith(("=", "+", "-", "@", "\t", "\r")):
        return f"'{value}"
    return value


def _valid_client_id(raw: str | None) -> str:
    if raw and _CLIENT_ID_RE.match(raw):
        return raw
    return ""


@asynccontextmanager
async def lifespan(_app: FastAPI):
    db.init()
    if os.environ.get("RENDER") and not _contact_email():
        _log.warning("CONTACT_EMAIL is not set: the contact page has no address on it")
    scanner.get_model()
    feeds.start()
    yield
    feeds.stop()


app = FastAPI(
    title="PhishNet API",
    docs_url="/api/docs",
    openapi_url="/api/openapi.json",
    lifespan=lifespan,
)


class LimitRequestSize:
    """Stop reading a request that is too large, before it fills the server's memory."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        size = 0

        async def limited() -> Message:
            nonlocal size
            message = await receive()
            size += len(message.get("body", b""))
            if size > _MAX_REQUEST_BYTES:
                raise HTTPException(status_code=413, detail="This request is too large.")
            return message

        await self.app(scope, limited, send)


app.add_middleware(LimitRequestSize)
app.add_middleware(
    CORSMiddleware,
    allow_origins=_cors_origins(),
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers.update(_SECURITY_HEADERS)
    if request.url.path != "/api/docs":  # Swagger UI loads its scripts from a CDN
        response.headers["Content-Security-Policy"] = _CONTENT_SECURITY_POLICY
    return response


@app.exception_handler(db.Unavailable)
def saved_scans_unavailable(_request: Request, _exc: db.Unavailable) -> JSONResponse:
    return JSONResponse(
        {"detail": "Saved scans can't be reached right now. Please try again in a minute."},
        status_code=503,
    )


@app.exception_handler(scanner.InvalidUrl)
def link_refused(_request: Request, exc: scanner.InvalidUrl) -> JSONResponse:
    return JSONResponse({"detail": str(exc), "code": exc.code}, status_code=422)


class ScanRequest(BaseModel):
    url: str


class Feedback(BaseModel):
    label: Literal["phishing", "legitimate", "unsure"]
    comment: str = Field(default="", max_length=1000)


class BulkScanRequest(BaseModel):
    urls: list[str]


@app.get("/api/health")
def health() -> dict[str, str]:
    return {"status": "ok", "saving": db.status()}


@app.get("/api/contact")
def contact() -> dict[str, str]:
    return {"email": _contact_email()}


def _scan_events(raw_url: str, client_id: str) -> Iterator[str]:
    """Send each check as it finishes, then the saved report.

    When the visitor cancels, the server stops reading this and nothing is saved.
    """
    for event in scanner.scan_steps(raw_url):
        if "report" in event:
            event["report"]["saved"] = db.save(event["report"], client_id)
        yield f"data: {json.dumps(event)}\n\n"


@app.post("/api/scan", response_model=None)
def scan_url(
    payload: ScanRequest,
    request: Request,
    accept: str = Header(default=""),
    x_client_id: str | None = Header(default=None),
) -> dict[str, Any] | StreamingResponse:
    _check_rate_limit(_client_ip(request), _free_scans_per_minute())
    client_id = _valid_client_id(x_client_id)
    if "text/event-stream" in accept:
        scanner.normalize(payload.url)  # a bad link is refused before the stream starts
        return StreamingResponse(
            _scan_events(payload.url, client_id),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-store, no-transform", "X-Accel-Buffering": "no"},
        )
    report = scanner.scan(payload.url)
    return {**report, "saved": db.save(report, client_id)}


@app.get("/api/report/{scan_id}")
def get_report(scan_id: str) -> dict[str, Any]:
    if not _REPORT_ID_RE.match(scan_id):
        raise HTTPException(status_code=404, detail="Report not found.")
    report = db.get(scan_id)
    if report is None:
        raise HTTPException(status_code=404, detail="Report not found.")
    return report


@app.post("/api/report/{scan_id}/feedback")
def give_feedback(
    scan_id: str,
    payload: Feedback,
    request: Request,
    x_client_id: str | None = Header(default=None),
) -> dict[str, bool]:
    _check_rate_limit(_client_ip(request), _FEEDBACK_PER_MINUTE, "answers")
    cid = _valid_client_id(x_client_id)
    if not _REPORT_ID_RE.match(scan_id) or not db.add_feedback(
        scan_id, cid, payload.label, payload.comment.strip()
    ):
        raise HTTPException(status_code=404, detail="Report not found.")
    return {"ok": True}


@app.get("/api/history")
def get_history(x_client_id: str | None = Header(default=None)) -> dict[str, Any]:
    cid = _valid_client_id(x_client_id)
    if not cid:
        return {"items": []}
    return {"items": db.history(cid)}


@app.delete("/api/history")
def delete_history(x_client_id: str | None = Header(default=None)) -> dict[str, int]:
    cid = _valid_client_id(x_client_id)
    if not cid:
        return {"deleted": 0}
    return {"deleted": db.clear(cid)}


@app.delete("/api/history/{scan_id}")
def delete_one(scan_id: str, x_client_id: str | None = Header(default=None)) -> dict[str, bool]:
    cid = _valid_client_id(x_client_id)
    # Bulk scans belong to nobody, so a missing ID must not match them.
    if not cid or not _REPORT_ID_RE.match(scan_id) or not db.delete(scan_id, cid):
        raise HTTPException(status_code=404, detail="Report not found.")
    return {"ok": True}


def _scan_one_for_bulk(raw_url: str) -> dict[str, Any]:
    try:
        report = scanner.scan(raw_url)
        return {**report, "saved": db.save(report, "")}
    except scanner.InvalidUrl as exc:
        return {"url": raw_url, "error": str(exc)}
    except Exception:
        _log.exception("bulk scan item failed")
        return {"url": raw_url, "error": "This link could not be checked."}


@app.post("/api/bulk")
def bulk_scan(
    payload: BulkScanRequest,
    x_api_key: str | None = Header(default=None),
    format: str | None = Query(default=None),
):
    _require_api_key(x_api_key)
    max_urls = _bulk_max_urls()
    if len(payload.urls) > max_urls:
        raise HTTPException(
            status_code=422,
            detail=f"Too many URLs (maximum {max_urls} per request).",
        )

    with ThreadPoolExecutor(max_workers=6) as pool:
        results = list(pool.map(_scan_one_for_bulk, payload.urls))

    if (format or "").lower() == "csv":
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(
            [
                "url",
                "verdict",
                "risk_score",
                "domain",
                "domain_age_days",
                "https",
                "main_reasons",
                "report_id",
                "error",
            ]
        )
        for item in results:
            if "error" in item:
                writer.writerow(
                    [_csv_safe(item.get("url", "")), "", "", "", "", "", "", "", item["error"]]
                )
            else:
                tech = item.get("technical", {})
                reasons = "; ".join(
                    s["title"]
                    for s in item.get("signals", [])
                    if s.get("level") in ("bad", "warn")
                )[:300]
                writer.writerow(
                    [
                        _csv_safe(item.get("url", "")),
                        item.get("verdict", {}).get("label", ""),
                        item.get("risk", ""),
                        _csv_safe(item.get("domain", "")),
                        tech.get("domain_age_days", ""),
                        tech.get("https", ""),
                        _csv_safe(reasons),
                        _csv_safe(item["id"]) if item["saved"] else "",
                        "",
                    ]
                )
        return Response(
            content=buf.getvalue(),
            media_type="text/csv",
            headers={"Content-Disposition": 'attachment; filename="phishnet-bulk.csv"'},
        )

    return {"results": results}


@app.get("/api/pro/check")
def check_pro_key(x_api_key: str | None = Header(default=None)) -> dict[str, bool]:
    _require_api_key(x_api_key)
    return {"ok": True}


@app.get("/api/model-info")
def model_info() -> dict[str, Any]:
    return scanner.get_model().card


@app.get("/robots.txt", response_class=PlainTextResponse)
def robots_txt(request: Request) -> str:
    site = _site_url(request)
    return (
        "User-agent: *\n"
        "Allow: /\n"
        "Disallow: /api/\n"
        f"Sitemap: {site}/sitemap.xml\n"
    )


@app.get("/sitemap.xml")
def sitemap_xml(request: Request) -> Response:
    site = _site_url(request)
    urls = [f"{site}/{page}" for page in ("", "about", "privacy", "contact")]
    entries = "".join(f"<url><loc>{u}</loc></url>" for u in urls)
    xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
        f"{entries}"
        "</urlset>"
    )
    return Response(content=xml, media_type="application/xml")


def _saved_report(scan_id: str) -> dict[str, Any] | None:
    if not _REPORT_ID_RE.match(scan_id):
        return None
    try:
        return db.get(scan_id)
    except db.Unavailable:
        return None


def _with_share_preview(html: str, report: dict[str, Any], site: str, hindi: bool = False) -> str:
    """Describe one report in the page's tags: WhatsApp previews are built without JavaScript."""
    verdict = report["verdict"]
    link = f"{site}/r/{report['id']}"
    image = verdict["id"] if verdict["id"] in _SHARE_IMAGES else "default"
    if hindi:
        html = html.replace('<html lang="en">', '<html lang="hi">', 1)
        title = f"{_HINDI_VERDICTS[verdict['id']]}: {report['domain']}"
        about = f"खतरा 100 में से {report['risk']}। PhishNet ने जाँचा है। वजह देखने के लिए खोलें।"
        link += "?lang=hi"
        image += "-hi"
    else:
        title = f"{verdict['label']}: {report['domain']}"
        about = f"Risk {report['risk']} of 100. Checked by PhishNet. Open to see why."
    html = re.sub(r"<title>[^<]*", lambda _: f"<title>{escape(title)}", html, count=1)
    for name, value in {
        "description": about,
        "og:title": title,
        "og:description": about,
        "og:url": link,
        "og:image": f"{site}/og/{image}.png",
        "twitter:title": title,
        "twitter:description": about,
    }.items():
        tag = rf'(<meta\s+(?:name|property)="{name}"\s+content=")[^"]*'
        html = re.sub(tag, lambda m, v=value: m.group(1) + escape(v), html, count=1)
    return html


_static_root = _static_dir()
if _static_root.is_dir():
    _assets_dir = _static_root / "assets"
    if _assets_dir.is_dir():
        app.mount("/assets", StaticFiles(directory=str(_assets_dir)), name="assets")

    @app.get("/{full_path:path}")
    def spa_catch_all(full_path: str, request: Request):
        if full_path == "api" or full_path.startswith("api/"):
            return JSONResponse({"detail": "Not found"}, status_code=404)

        resolved_root = _static_root.resolve()
        if full_path:
            candidate = (_static_root / full_path).resolve()
            if resolved_root in candidate.parents and candidate.is_file():
                return FileResponse(str(candidate))

        index_file = _static_root / "index.html"
        if index_file.is_file():
            site = _site_url(request)
            html = index_file.read_text(encoding="utf-8").replace("__SITE_URL__", site)
            headers = {}
            if full_path.startswith("r/"):
                headers["X-Robots-Tag"] = "noindex"  # reports are for sharing, not for Google
                report = _saved_report(full_path[2:].rstrip("/"))
                if report:
                    hindi = request.query_params.get("lang") == "hi"
                    html = _with_share_preview(html, report, site, hindi)
            return HTMLResponse(content=html, headers=headers)
        return JSONResponse({"detail": "Not found"}, status_code=404)
