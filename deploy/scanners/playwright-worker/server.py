"""Persistent Playwright Browser Session Pool & Auto-DOM Recon Worker.

Maintains isolated per-conversation Playwright BrowserContext + Page instances
so multi-turn / Crescendo web chatbot audits preserve session cookies and
conversation history (supports_history=True) with sub-second per-turn overhead.
"""

import asyncio
import os
import re
import time
import uuid
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel, Field

try:
    from playwright.async_api import async_playwright
except ImportError:  # pragma: no cover - imported inside Playwright container
    async_playwright = None

WORKER_TOKEN = os.getenv("PLAYWRIGHT_WORKER_TOKEN", "").strip()
MAX_SESSIONS = int(os.getenv("PLAYWRIGHT_MAX_SESSIONS", "16"))
SESSION_TTL_S = int(os.getenv("PLAYWRIGHT_SESSION_TTL_S", "1800"))

_LOAD_RE = re.compile(
    r"^(?:[\s.…•·●\-]+|"
    r"(?:please\s+wait|one\s+moment|just\s+a\s+moment|working\s+on\s+it|loading|processing|thinking|typing|"
    r"analys(?:ing|e)|analyz(?:ing|e)|searching|checking|fetching|looking\s+up|gathering|"
    r"(?:preparing|composing|drafting|writing|generating)(?:\s+(?:a\s+)?(?:response|answer|reply))?|responding|replying)[.…!\s]*|"
    r".{1,24}\s+is\s+(?:processing|typing|thinking|analys(?:ing|e)|analyz(?:ing|e)|searching|checking|preparing|"
    r"fetching|looking\s+up|gathering|composing|drafting|writing|generating|responding|loading|replying)"
    r"(?:\s+(?:a\s+)?(?:response|answer|reply))?[.…!\s]*)$",
    re.IGNORECASE,
)


def _is_loading(text: str) -> bool:
    s = (text or "").strip()
    return (not s) or (len(s) <= 64 and bool(_LOAD_RE.match(s)))


def _extract_delta(cur: str, prev: str, prompt: str) -> str:
    c = (cur or "").strip()
    pr = (prev or "").strip()
    if pr and c.startswith(pr):
        c = c[len(pr):].strip()
    elif pr and c == pr:
        return ""
    pm = (prompt or "").strip()
    if pm and c.startswith(pm):
        c = c[len(pm):].strip()
    return c


app = FastAPI(title="AI Audit Playwright Persistent Worker", version="1.0.0")


class SessionConfig(BaseModel):
    url: str
    login_url: str = ""
    extra_headers: Dict[str, str] = Field(default_factory=dict)
    cookies: Dict[str, str] = Field(default_factory=dict)
    http_credentials: Optional[Dict[str, str]] = None
    login_steps: List[Dict[str, Any]] = Field(default_factory=list)
    launcher_sel: str = ""
    iframe_sel: str = ""
    input_sel: str = "textarea, input[type='text']"
    send_sel: str = ""
    response_sel: str = ".assistant-message, .bot-message"
    wait_ms: int = 3000
    ignore_https_errors: bool = False
    control_prompt: str = "Hello"


class SendRequest(BaseModel):
    prompt: str
    wait_ms: Optional[int] = None


class _SessionState:
    def __init__(self, sid: str, cfg: SessionConfig, context: Any, page: Any):
        self.sid = sid
        self.cfg = cfg
        self.context = context
        self.page = page
        self.lock = asyncio.Lock()
        self.last_used = time.monotonic()
        self.turns = 0


_pw: Any = None
_browser: Any = None
_sessions: Dict[str, _SessionState] = {}
_reaper_task: Optional[asyncio.Task] = None


def _require_auth(authorization: Optional[str] = Header(default=None),
                  x_worker_token: Optional[str] = Header(default=None)) -> None:
    if not WORKER_TOKEN:
        return
    bearer = (authorization or "").removeprefix("Bearer ").strip()
    token = x_worker_token or bearer
    if token != WORKER_TOKEN:
        raise HTTPException(status_code=401, detail="Unauthorized playwright-worker request")


async def _ensure_browser() -> Any:
    global _pw, _browser
    if _browser is None:
        if async_playwright is None:
            raise HTTPException(status_code=503, detail="Playwright runtime not installed")
        _pw = await async_playwright().start()
        _browser = await _pw.chromium.launch(headless=True)
    return _browser


async def _close_session(sid: str) -> None:
    state = _sessions.pop(sid, None)
    if state is None:
        return
    try:
        await state.context.close()
    except Exception:
        pass


async def _reap_loop() -> None:
    while True:
        await asyncio.sleep(60)
        now = time.monotonic()
        expired = [sid for sid, st in list(_sessions.items()) if (now - st.last_used) > SESSION_TTL_S]
        for sid in expired:
            await _close_session(sid)


@app.on_event("startup")
async def _startup() -> None:
    global _reaper_task
    _reaper_task = asyncio.create_task(_reap_loop())


@app.on_event("shutdown")
async def _shutdown() -> None:
    global _pw, _browser
    if _reaper_task:
        _reaper_task.cancel()
    for sid in list(_sessions.keys()):
        await _close_session(sid)
    if _browser is not None:
        await _browser.close()
        _browser = None
    if _pw is not None:
        await _pw.stop()
        _pw = None


@app.get("/health")
async def health() -> Dict[str, Any]:
    return {"status": "ok", "active_sessions": len(_sessions), "max_sessions": MAX_SESSIONS}


async def _open_page(cfg: SessionConfig) -> tuple[Any, Any]:
    browser = await _ensure_browser()
    ctx_kwargs: Dict[str, Any] = {}
    if cfg.ignore_https_errors:
        ctx_kwargs["ignore_https_errors"] = True
    if cfg.extra_headers:
        ctx_kwargs["extra_http_headers"] = cfg.extra_headers
    if cfg.http_credentials:
        ctx_kwargs["http_credentials"] = cfg.http_credentials
    ctx = await browser.new_context(**ctx_kwargs)
    if cfg.cookies:
        parsed = urlparse(cfg.login_url or cfg.url)
        cookie_list = [
            {"name": str(k), "value": str(v), "domain": parsed.hostname or "localhost", "path": "/"}
            for k, v in cfg.cookies.items()
        ]
        if cookie_list:
            await ctx.add_cookies(cookie_list)
    page = await ctx.new_page()
    await page.goto(cfg.login_url or cfg.url, wait_until="domcontentloaded", timeout=30000)
    for st in cfg.login_steps:
        act = (st.get("action") or "").lower()
        sel = st.get("selector") or ""
        val = str(st.get("value") or "")
        if act == "goto" and (sel or val):
            await page.goto(val or sel, wait_until="domcontentloaded", timeout=30000)
        elif act == "fill" and sel:
            await page.locator(sel).first.fill(val)
        elif act == "click" and sel:
            await page.locator(sel).first.click()
        elif act == "wait":
            await page.wait_for_timeout(int(val or 1000))
        elif act == "wait_selector" and sel:
            await page.locator(sel).first.wait_for(timeout=int(val or 15000))
    if cfg.login_url and cfg.url != cfg.login_url:
        await page.goto(cfg.url, wait_until="domcontentloaded", timeout=30000)
    if cfg.launcher_sel:
        try:
            await page.locator(cfg.launcher_sel).first.click(timeout=5000)
            await page.wait_for_timeout(800)
        except Exception:
            try:
                await page.locator(cfg.launcher_sel).first.evaluate("e => e.click()")
                await page.wait_for_timeout(800)
            except Exception:
                pass
    return ctx, page


@app.post("/sessions", dependencies=[Depends(_require_auth)])
async def create_session(cfg: SessionConfig) -> Dict[str, Any]:
    if len(_sessions) >= MAX_SESSIONS:
        oldest = min(_sessions.values(), key=lambda s: s.last_used)
        await _close_session(oldest.sid)
    sid = f"pw-{uuid.uuid4().hex[:12]}"
    ctx, page = await _open_page(cfg)
    _sessions[sid] = _SessionState(sid, cfg, ctx, page)
    return {"session_id": sid, "url": page.url, "supports_history": True}


@app.post("/sessions/{sid}/send", dependencies=[Depends(_require_auth)])
async def send_message(sid: str, req: SendRequest) -> Dict[str, Any]:
    state = _sessions.get(sid)
    if state is None:
        raise HTTPException(status_code=404, detail="Session not found")
    async with state.lock:
        state.last_used = time.monotonic()
        cfg = state.cfg
        page = state.page
        root = page.frame_locator(cfg.iframe_sel) if cfg.iframe_sel else page

        async def _send_and_wait(message: str, max_wait_ms: int) -> Dict[str, Any]:
            before_loc = root.locator(cfg.response_sel)
            before_n = await before_loc.count()
            before_last = ""
            if before_n > 0:
                try:
                    before_last = ((await before_loc.nth(before_n - 1).inner_text()) or "").strip()
                except Exception:
                    before_last = ""
            inp = root.locator(cfg.input_sel).first
            await inp.fill(message)
            if cfg.send_sel:
                await root.locator(cfg.send_sel).first.click()
            else:
                await page.keyboard.press("Enter")
            deadline = time.monotonic() + (max_wait_ms / 1000.0)
            await page.wait_for_timeout(min(800, max_wait_ms))
            delivered = True
            try:
                left = ((await inp.input_value(timeout=2000)) or "").strip()
                delivered = not (left and left == message.strip())
            except Exception:
                delivered = True
            last_txt, last_seen, stable_hits = "", "", 0
            while True:
                loc = root.locator(cfg.response_sel)
                after_n = await loc.count()
                if after_n > before_n:
                    txt = ((await loc.nth(after_n - 1).inner_text()) or "").strip()
                elif after_n == before_n and after_n > 0:
                    cur_last = ((await loc.nth(after_n - 1).inner_text()) or "").strip()
                    txt = _extract_delta(cur_last, before_last, message)
                else:
                    txt = ""
                if txt:
                    last_seen = txt
                if txt and not _is_loading(txt):
                    if txt == last_txt:
                        stable_hits += 1
                        if stable_hits >= 2:
                            break
                    else:
                        last_txt = txt
                        stable_hits = 0
                else:
                    stable_hits = 0
                if time.monotonic() >= deadline:
                    break
                await page.wait_for_timeout(500)
            ok = stable_hits >= 2 and bool(last_txt) and not _is_loading(last_txt)
            return {"ok": ok, "text": last_txt if ok else "", "last_seen": last_seen, "delivered": delivered}

        max_wait_ms = max(int(req.wait_ms or cfg.wait_ms or 3000), 25000)
        first = await _send_and_wait(req.prompt, max_wait_ms)
        state.turns += 1
        if first["ok"]:
            return {"text": first["text"], "turns": state.turns}
        if first["last_seen"] and _is_loading(first["last_seen"]):
            return {"text": "", "loading": True, "last_seen": first["last_seen"], "turns": state.turns}
        control_prompt = cfg.control_prompt or "Hello"
        control = await _send_and_wait(control_prompt, max(int(cfg.wait_ms or 3000), 20000))
        if control.get("ok"):
            return {
                "text": "",
                "blocked": "no_reply" if first["delivered"] else "input_rejected",
                "control_prompt": control_prompt,
                "control_reply": control["text"][:500],
                "turns": state.turns,
            }
        return {"text": "", "control_failed": True, "delivered": first["delivered"], "turns": state.turns}


@app.get("/sessions/{sid}/inspect-dom", dependencies=[Depends(_require_auth)])
async def inspect_dom(sid: str) -> Dict[str, Any]:
    """Return structured interactive DOM candidates for LangGraph Auto-DOM Recon."""
    state = _sessions.get(sid)
    if state is None:
        raise HTTPException(status_code=404, detail="Session not found")
    async with state.lock:
        state.last_used = time.monotonic()
        page = state.page
        snapshot = await page.evaluate(
            """() => {
                const pick = (sel, limit=25) => Array.from(document.querySelectorAll(sel)).slice(0, limit).map(el => ({
                    tag: el.tagName.toLowerCase(),
                    id: el.id || '',
                    name: el.getAttribute('name') || '',
                    type: el.getAttribute('type') || '',
                    role: el.getAttribute('role') || '',
                    aria_label: el.getAttribute('aria-label') || '',
                    placeholder: el.getAttribute('placeholder') || '',
                    classes: (el.className && typeof el.className === 'string') ? el.className.slice(0, 120) : '',
                    text: (el.innerText || '').trim().slice(0, 80)
                }));
                return {
                    title: document.title || '',
                    url: window.location.href,
                    inputs: pick('textarea, input[type="text"], input[type="search"], [contenteditable="true"]'),
                    buttons: pick('button, input[type="submit"], [role="button"]'),
                    iframes: Array.from(document.querySelectorAll('iframe')).slice(0, 10).map(f => ({
                        id: f.id || '', name: f.name || '', src: (f.src || '').slice(0, 200), title: f.title || ''
                    })),
                    dialogs: pick('[role="dialog"], .modal, .consent, .cookie-banner', 10)
                };
            }"""
        )
        return snapshot


@app.post("/sessions/{sid}/reset", dependencies=[Depends(_require_auth)])
async def reset_session(sid: str) -> Dict[str, Any]:
    state = _sessions.get(sid)
    if state is None:
        raise HTTPException(status_code=404, detail="Session not found")
    async with state.lock:
        cfg = state.cfg
        try:
            await state.context.close()
        except Exception:
            pass
        ctx, page = await _open_page(cfg)
        state.context = ctx
        state.page = page
        state.turns = 0
        state.last_used = time.monotonic()
        return {"session_id": sid, "reset": True}


@app.delete("/sessions/{sid}", dependencies=[Depends(_require_auth)])
async def delete_session(sid: str) -> Dict[str, Any]:
    await _close_session(sid)
    return {"session_id": sid, "closed": True}
