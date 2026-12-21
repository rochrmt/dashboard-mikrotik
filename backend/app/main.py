import asyncio
import logging
import os
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from .config import BASE_DIR, settings
from .db import audit, connect, init_db, rows_to_dicts
from .routes_auth import router as auth_router
from .routes_provision import router as provision_router
from .routes_routers import delete_temp_network_everywhere, router as routers_router, sync_router_identity

STATIC_DIR = Path(os.getenv("STATIC_DIR", str(BASE_DIR / "static")))

logger = logging.getLogger("dashboard-mikrotik.janitor")
if not logger.handlers:
    _handler = logging.StreamHandler()
    _handler.setFormatter(logging.Formatter("%(levelname)s [%(name)s] %(message)s"))
    logger.addHandler(_handler)
    logger.setLevel(logging.INFO)
    logger.propagate = False


def cleanup_expired_temp_networks() -> None:
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with connect() as conn:
        expired = rows_to_dicts(
            conn.execute("SELECT * FROM temp_networks WHERE expire_at <= ?", (now,)).fetchall()
        )
    for row in expired:
        with connect() as conn:
            router_row = conn.execute("SELECT * FROM routers WHERE id = ?", (row["router_id"],)).fetchone()
        if not router_row:
            with connect() as conn:
                conn.execute("DELETE FROM temp_networks WHERE id = ?", (row["id"],))
                conn.commit()
            logger.info("Réseau temporaire %s oublié: routeur supprimé de la console", row["iface"])
            continue
        item = {key: router_row[key] for key in router_row.keys()}
        try:
            delete_temp_network_everywhere(item, row["iface"])
        except Exception as exc:
            logger.warning(
                "Nettoyage du réseau temporaire %s (%s) impossible sur %s: %s",
                row["iface"], row["ssid"], item["name"], str(exc)[:300],
            )
            continue
        logger.info("Réseau temporaire expiré supprimé: %s (%s) sur %s", row["iface"], row["ssid"], item["name"])
        try:
            audit(
                "console",
                "router.temp_network_expire",
                "success",
                item["id"],
                item["name"],
                f"iface={row['iface']}; ssid={row['ssid']}; suppression automatique à l'expiration",
            )
        except Exception:
            logger.warning("Audit du nettoyage %s impossible", row["iface"])


IDENTITY_SYNC_INTERVAL = 600


def sync_router_identities() -> None:
    with connect() as conn:
        routers = rows_to_dicts(conn.execute("SELECT * FROM routers WHERE enabled = 1").fetchall())
    for item in routers:
        try:
            changed, actual = sync_router_identity(item)
        except Exception as exc:
            logger.warning("Lecture de l'identité de « %s » impossible: %s", item["name"], str(exc)[:240])
            continue
        if changed:
            logger.info("Identité synchronisée depuis le routeur: « %s » → « %s »", item["name"], actual)


async def temp_network_janitor() -> None:
    last_identity_sync = 0.0
    while True:
        try:
            await asyncio.to_thread(cleanup_expired_temp_networks)
        except Exception as exc:
            logger.warning("Cycle de nettoyage des réseaux temporaires en échec: %s", str(exc)[:240])
        loop = asyncio.get_running_loop()
        if loop.time() - last_identity_sync >= IDENTITY_SYNC_INTERVAL:
            last_identity_sync = loop.time()
            try:
                await asyncio.to_thread(sync_router_identities)
            except Exception as exc:
                logger.warning("Synchronisation des identités en échec: %s", str(exc)[:240])
        await asyncio.sleep(60)


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings.effective_secret_key
    init_db()
    janitor = asyncio.create_task(temp_network_janitor())
    try:
        yield
    finally:
        janitor.cancel()


app = FastAPI(
    title="Dashboard MikroTik",
    version="1.0.0",
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
    lifespan=lifespan,
)
app.add_middleware(GZipMiddleware, minimum_size=1024)


@app.exception_handler(RequestValidationError)
async def validation_exception_handler(request, exc: RequestValidationError):
    safe_errors = []
    for error in exc.errors():
        safe_errors.append(
            {
                "type": error.get("type", "value_error"),
                "loc": error.get("loc", []),
                "msg": error.get("msg", "Valeur invalide"),
            }
        )
    return JSONResponse(status_code=422, content={"detail": safe_errors})


@app.middleware("http")
async def security_headers(request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "same-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    if request.url.path.startswith("/api"):
        response.headers["Cache-Control"] = "no-store"
    else:
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
            "font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'self'; "
            "frame-ancestors 'none'; form-action 'self'"
        )
    return response


app.include_router(auth_router)
app.include_router(routers_router)
app.include_router(provision_router)


@app.get("/api/health")
def health():
    return {"ok": True, "service": "dashboard-mikrotik"}


if (STATIC_DIR / "assets").exists():
    app.mount("/assets", StaticFiles(directory=STATIC_DIR / "assets"), name="assets")


def index_file() -> Path:
    return STATIC_DIR / "index.html"


@app.get("/")
def serve_index():
    index = index_file()
    if not index.exists():
        return JSONResponse(
            {
                "ok": False,
                "detail": "Frontend non compilé. Exécutez npm ci && npm run build puis copiez frontend/dist vers backend/static.",
            },
            status_code=503,
        )
    return FileResponse(index)


@app.get("/{path:path}")
def serve_spa(path: str):
    if path.startswith("api"):
        raise HTTPException(status_code=404, detail="Route API introuvable")
    index = index_file()
    if not index.exists():
        raise HTTPException(status_code=503, detail="Frontend non compilé")
    candidate = (STATIC_DIR / path).resolve()
    try:
        candidate.relative_to(STATIC_DIR.resolve())
    except ValueError:
        raise HTTPException(status_code=404, detail="Introuvable")
    if candidate.is_file():
        return FileResponse(candidate)
    return FileResponse(index)
