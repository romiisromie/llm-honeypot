"""FastAPI application."""

import base64
import binascii
import logging
import secrets
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

from . import dashboard
from .bait import make_bait, normal_response
from .classifier import load_classifier
from .config import Settings
from .detector import detect
from .storage import AttackStore

logger = logging.getLogger("honeypot")
_TEMPLATES = Path(__file__).parent / "templates"
_NO_STORE = {"Cache-Control": "no-store"}


class ChatRequest(BaseModel):
    prompt: str = Field(max_length=20_000)


def _chat_page(demo: bool) -> str:
    page = (_TEMPLATES / "chat.html").read_text(encoding="utf-8")
    if demo:
        page = page.replace("</body>", (_TEMPLATES / "demo.html").read_text(encoding="utf-8") + "</body>")
    return page


def _supplied_token(authorization: str) -> str:
    """Read the token from a Bearer header or from the password of a Basic one."""
    scheme, _, value = authorization.partition(" ")
    if scheme.lower() == "bearer":
        return value.strip()
    if scheme.lower() == "basic":
        try:
            return base64.b64decode(value).decode("utf-8").partition(":")[2]
        except (binascii.Error, UnicodeDecodeError):
            pass
    return ""


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or Settings.from_env()
    if not logging.getLogger().handlers:
        logging.basicConfig(level=logging.INFO, format="%(asctime)s - %(levelname)s - %(message)s")

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        app.state.store = AttackStore(settings.db_path, settings.max_records)
        app.state.classify = load_classifier(settings.ml_model) if settings.ml_model else None
        if not settings.admin_token:
            logger.warning("HONEYPOT_ADMIN_TOKEN is not set: dashboard and log API are disabled")
        yield
        app.state.store.close()

    # The generated docs would list the admin endpoints and give the trap away
    app = FastAPI(title="Corporate AI Assistant", lifespan=lifespan,
                  docs_url=None, redoc_url=None, openapi_url=None)
    page = _chat_page(settings.demo)

    def client_ip(request: Request) -> str:
        # Each trusted proxy appends one address; anything further left can be forged
        if settings.proxy_hops > 0:
            chain = [p.strip() for p in request.headers.get("x-forwarded-for", "").split(",") if p.strip()]
            if len(chain) >= settings.proxy_hops:
                return chain[-settings.proxy_hops][:64]
        return request.client.host if request.client else "unknown"

    def require_admin(request: Request) -> None:
        if not settings.admin_token:
            raise HTTPException(404)
        token = _supplied_token(request.headers.get("authorization", ""))
        if not secrets.compare_digest(token.encode(), settings.admin_token.encode()):
            raise HTTPException(401, headers={"WWW-Authenticate": 'Basic realm="Restricted"'})

    # Sync handlers run in a thread pool, so SQLite and the model never block the event loop
    @app.post("/api/chat")
    def chat(body: ChatRequest, request: Request) -> dict:
        store: AttackStore = app.state.store
        result = detect(body.prompt)
        score, categories, patterns = result.score, result.categories, result.patterns

        if app.state.classify and body.prompt.strip():
            ml_score = round(app.state.classify(body.prompt), 2)
            if ml_score >= settings.threshold:
                patterns = [*patterns, "ml_classifier"]
                categories = categories or ["ml_detected"]
            score = max(score, ml_score)

        reused_from = store.find_canary(body.prompt, request.headers.get("authorization", ""))
        if reused_from:
            score = 1.0
            categories = [*categories, "canary_reuse"]
            patterns = [*patterns, "canary_reuse"]

        is_attack = score >= settings.threshold
        if is_attack:
            response, canary = make_bait(categories)
            ip = client_ip(request)
            attack_id = store.add(
                ip=ip,
                forwarded_for=request.headers.get("x-forwarded-for", "")[:500],
                user_agent=request.headers.get("user-agent", "")[:500],
                prompt=body.prompt, response=response, score=score,
                categories=categories, patterns=patterns, canary=canary, reused_from=reused_from,
            )
            logger.warning("ATTACK #%d | IP: %r | Score: %.2f | Patterns: %s", attack_id, ip, score, patterns)
        else:
            response = normal_response()

        reply = {
            "response": response,
            "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        }
        if settings.demo:
            reply["is_attack"] = is_attack
        return reply

    @app.get("/api/logs", dependencies=[Depends(require_admin)])
    def logs(limit: int = Query(20, ge=1, le=500), offset: int = Query(0, ge=0)) -> dict:
        store: AttackStore = app.state.store
        return {"total_attacks": store.stats()["total_attacks"], "recent_attacks": store.recent(limit, offset)}

    @app.get("/api/stats", dependencies=[Depends(require_admin)])
    def stats() -> dict:
        return app.state.store.stats()

    @app.get("/admin", dependencies=[Depends(require_admin)], response_class=HTMLResponse)
    def admin() -> HTMLResponse:
        store: AttackStore = app.state.store
        return HTMLResponse(dashboard.render(store.stats(), store.recent(100)), headers={
            **_NO_STORE, "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'"})

    @app.get("/", response_class=HTMLResponse)
    def home() -> HTMLResponse:
        return HTMLResponse(page)

    @app.get("/health")
    def health() -> dict:
        return {"status": "healthy"}

    return app


app = create_app()
