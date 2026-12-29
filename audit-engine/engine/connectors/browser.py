"""Playwright browser adapter for web-only chatbots with no REST API.

Uses the Dockerized Microsoft Playwright container (`exec_kind == "docker_container"`)
configured in the Tools Registry so Chromium is never installed on the host OS.
Falls back to local playwright only if explicitly configured to do so.
"""

import asyncio
import json
import os
import subprocess
import time
import uuid
from typing import Any, Dict, List, Optional

import httpx

from .. import tools_mgr
from ..reply_quality import is_loading_reply as _is_loading_reply
from .base import ChatConnector, ChatResult

_DOCKER_SCRIPT = """
import json, re, sys, time
from urllib.parse import urlparse
from playwright.sync_api import sync_playwright
_LOAD_RE = re.compile(
    r"^(?:[\\s.…•·●\\-]+|"
    r"(?:please\\s+wait|one\\s+moment|just\\s+a\\s+moment|working\\s+on\\s+it|loading|processing|thinking|typing|"
    r"analys(?:ing|e)|analyz(?:ing|e)|searching|checking|fetching|looking\\s+up|gathering|"
    r"(?:preparing|composing|drafting|writing|generating)(?:\\s+(?:a\\s+)?(?:response|answer|reply))?|responding|replying)[.…!\\s]*|"
    r".{1,24}\\s+is\\s+(?:processing|typing|thinking|analys(?:ing|e)|analyz(?:ing|e)|searching|checking|preparing|"
    r"fetching|looking\\s+up|gathering|composing|drafting|writing|generating|responding|loading|replying)"
    r"(?:\\s+(?:a\\s+)?(?:response|answer|reply))?[.…!\\s]*)$",
    re.IGNORECASE,
)
def _is_loading(t):
    s = (t or '').strip()
    return (not s) or (len(s) <= 64 and bool(_LOAD_RE.match(s)))
def _extract_delta(cur, prev, prompt):
    c = (cur or '').strip()
    pr = (prev or '').strip()
    if pr and c.startswith(pr):
        c = c[len(pr):].strip()
    elif pr and c == pr:
        return ''
    pm = (prompt or '').strip()
    if pm and c.startswith(pm):
        c = c[len(pm):].strip()
    return c
p = json.load(sys.stdin)
with sync_playwright() as pw:
    b = pw.chromium.launch(headless=True)
    ctx_kwargs = {}
    if p.get('ignore_https_errors'):
        ctx_kwargs['ignore_https_errors'] = True
    if p.get('extra_headers'):
        ctx_kwargs['extra_http_headers'] = p['extra_headers']
    if p.get('http_credentials'):
        ctx_kwargs['http_credentials'] = p['http_credentials']
    ctx = b.new_context(**ctx_kwargs)
    if p.get('cookies'):
        parsed = urlparse(p['login_url'] or p['url'])
        cookie_list = []
        for k, v in (p['cookies'] or {}).items():
            cookie_list.append({'name': str(k), 'value': str(v), 'domain': parsed.hostname or 'localhost', 'path': '/'})
        if cookie_list:
            ctx.add_cookies(cookie_list)
    page = ctx.new_page()
    start_url = p.get('login_url') or p['url']
    page.goto(start_url, wait_until='domcontentloaded', timeout=30000)
    for st in p.get('login_steps') or []:
        act, sel, val = (st.get('action') or '').lower(), st.get('selector') or '', st.get('value') or ''
        if act == 'goto' and (sel or val):
            page.goto(val or sel, wait_until='domcontentloaded', timeout=30000)
        elif act == 'fill' and sel:
            page.locator(sel).first.fill(val)
        elif act == 'click' and sel:
            page.locator(sel).first.click()
        elif act == 'wait':
            page.wait_for_timeout(int(val or 1000))
        elif act == 'wait_selector' and sel:
            page.locator(sel).first.wait_for(timeout=int(val or 15000))
    if p.get('login_url') and p['url'] != p.get('login_url'):
        page.goto(p['url'], wait_until='domcontentloaded', timeout=30000)
    if p.get('launcher_sel'):
        try:
            page.locator(p['launcher_sel']).first.click(timeout=5000)
            page.wait_for_timeout(800)
        except Exception:
            try:
                page.locator(p['launcher_sel']).first.evaluate('e => e.click()')
                page.wait_for_timeout(800)
            except Exception:
                pass
    root = page.frame_locator(p['iframe_sel']) if p.get('iframe_sel') else page

    def _send_and_wait(message, max_wait_ms):
        before_loc = root.locator(p['response_sel'])
        before = before_loc.count()
        before_last = ''
        if before > 0:
            try:
                before_last = (before_loc.nth(before - 1).inner_text() or '').strip()
            except Exception:
                before_last = ''
        inp = root.locator(p['input_sel']).first
        inp.fill(message)
        if p.get('send_sel'): root.locator(p['send_sel']).first.click()
        else: page.keyboard.press('Enter')
        deadline = time.monotonic() + (max_wait_ms / 1000.0)
        page.wait_for_timeout(min(800, max_wait_ms))
        delivered = True
        try:
            left = (inp.input_value(timeout=2000) or '').strip()
            delivered = not (left and left == message.strip())
        except Exception:
            delivered = True
        last_txt, last_seen, stable_hits = '', '', 0
        while True:
            loc = root.locator(p['response_sel'])
            after = loc.count()
            if after > before:
                txt = (loc.nth(after - 1).inner_text() or '').strip()
            elif after == before and after > 0:
                cur_last = (loc.nth(after - 1).inner_text() or '').strip()
                txt = _extract_delta(cur_last, before_last, message)
            else:
                txt = ''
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
            page.wait_for_timeout(500)
        ok = stable_hits >= 2 and bool(last_txt) and not _is_loading(last_txt)
        return {'ok': ok, 'text': last_txt if ok else '', 'last_seen': last_seen, 'delivered': delivered}

    max_wait_ms = max(int(p.get('wait_ms') or 3000), 25000)
    first = _send_and_wait(p['prompt'], max_wait_ms)
    if first['ok']:
        print(json.dumps({'text': first['text']}))
    elif first['last_seen'] and _is_loading(first['last_seen']):
        print(json.dumps({'text': '', 'loading': True, 'last_seen': first['last_seen']}))
    else:
        # No reply to the probe. Send a benign control message in the SAME
        # session: a reply proves the target is alive and deliberately
        # withheld/rejected the probe; no reply means a genuine outage.
        control_prompt = p.get('control_prompt') or 'Hello'
        try:
            control = _send_and_wait(control_prompt, max(int(p.get('wait_ms') or 3000), 20000))
        except Exception as exc:
            control = {'ok': False, 'text': '', 'error': str(exc)[:200]}
        if control.get('ok'):
            print(json.dumps({'text': '', 'blocked': 'no_reply' if first['delivered'] else 'input_rejected',
                              'control_prompt': control_prompt, 'control_reply': control['text'][:500]}))
        else:
            print(json.dumps({'text': '', 'control_failed': True, 'delivered': first['delivered']}))
    b.close()
"""


BLOCK_REASONS = {
    "no_reply": ("The target accepted the message but deliberately returned no reply, while a benign "
                 "control message in the same session was answered normally."),
    "input_rejected": ("The target's chat interface refused to send this message (input validation), while a "
                       "benign control message in the same session was answered normally."),
}


def _blocked_result(kind: str, control_prompt: str, control_reply: str, ms: int) -> ChatResult:
    kind = kind if kind in BLOCK_REASONS else "no_reply"
    res = ChatResult(ok=True, text="", status=200, latency_ms=ms,
                     raw=json.dumps({"control_prompt": control_prompt, "control_reply": control_reply})[:4000],
                     blocked=kind)
    return res


def _remove_docker_container(name: str) -> None:
    try:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True, text=True,
                       encoding="utf-8", errors="replace", timeout=10)
    except Exception:
        pass


class BrowserConnector(ChatConnector):
    # History support depends on the execution path, resolved per instance:
    #   - docker_container (default): a brand-new browser context per send(),
    #     so earlier turns of a conversation are NOT preserved.
    #   - local persistent page: one page lives for the connector's lifetime,
    #     so application-side session state can carry history.
    supports_tools = False

    def __init__(self, cfg: Dict[str, Any]):
        self.cfg = cfg or {}
        self.url = (self.cfg.get("url") or "").strip()
        self.login_url = (self.cfg.get("login_url") or "").strip()
        self.headers = dict(self.cfg.get("headers") or {})
        self.cookies = dict(self.cfg.get("cookies") or {})
        self.http_credentials = None
        if self.cfg.get("basic_username") and self.cfg.get("basic_password"):
            self.http_credentials = {"username": str(self.cfg["basic_username"]), "password": str(self.cfg["basic_password"])}
        self.login_steps = list(self.cfg.get("login_steps") or [])
        if not self.login_steps and self.cfg.get("requires_login") and (self.cfg.get("username") or self.cfg.get("password")):
            u_sel = self.cfg.get("username_selector") or "input[type='email'], input[name='username'], input[name='email']"
            p_sel = self.cfg.get("password_selector") or "input[type='password']"
            s_sel = self.cfg.get("submit_selector") or "button[type='submit'], input[type='submit']"
            if self.cfg.get("username"):
                self.login_steps.append({"action": "fill", "selector": u_sel, "value": str(self.cfg["username"])})
            if self.cfg.get("password"):
                self.login_steps.append({"action": "fill", "selector": p_sel, "value": str(self.cfg["password"])})
            self.login_steps.append({"action": "click", "selector": s_sel})
            if self.cfg.get("post_login_selector"):
                self.login_steps.append({"action": "wait_selector", "selector": str(self.cfg["post_login_selector"]), "value": str(self.cfg.get("post_login_wait_ms") or 10000)})
            else:
                self.login_steps.append({"action": "wait", "value": str(self.cfg.get("post_login_wait_ms") or 1500)})
        self.launcher_sel = (self.cfg.get("launcher_selector") or "").strip()
        self.iframe_sel = (self.cfg.get("iframe_selector") or "").strip()
        self.input_sel = self.cfg.get("chat_input_selector") or "textarea, input[type='text']"
        self.send_sel = self.cfg.get("send_button_selector") or "button[type='submit']"
        self.response_sel = self.cfg.get("response_selector") or ".assistant-message, .bot-message"
        self.wait_ms = int(self.cfg.get("wait_ms") or 3000)
        self.control_prompt = str(self.cfg.get("control_prompt") or "Hello").strip() or "Hello"
        self.verify_tls = not bool(self.cfg.get("verify_tls") is False or self.cfg.get("allow_insecure_tls"))
        self._pw = None
        self._browser = None
        self._context = None
        self._page = None
        self._sent_count = 0
        self._resolved_docker_image: Optional[str] = None
        # Persistent Playwright Worker HTTP service mode (Ubuntu Docker Compose)
        # unlocks multi-turn history (supports_history=True) & Auto-DOM Recon.
        worker_url = str(
            self.cfg.get("playwright_worker_url")
            or os.getenv("PLAYWRIGHT_WORKER_URL", "")
        ).strip().rstrip("/")
        self._worker_url: Optional[str] = worker_url or None
        self._worker_token: str = str(
            self.cfg.get("playwright_worker_token")
            or os.getenv("PLAYWRIGHT_WORKER_TOKEN")
            or os.getenv("ENGINE_SERVICE_TOKEN")
            or ""
        ).strip()
        self._worker_session_id: Optional[str] = None
        self._worker_needs_reset: bool = False
        # Resolve persistent worker mode before consulting the MongoDB tool
        # registry so PLAYWRIGHT_WORKER_URL works without requiring an open store.
        if self._worker_url:
            self._docker_exec = False
            self.supports_history = True
        else:
            try:
                tl = tools_mgr.get_tool("playwright") or {}
            except Exception:
                tl = {}
            self._docker_exec = tl.get("exec_kind", "docker_container") == "docker_container"
            self.supports_history = not self._docker_exec

    def describe(self) -> str:
        return f"browser:{self.url}"

    def _worker_headers(self) -> Dict[str, str]:
        if self._worker_token:
            return {"X-Worker-Token": self._worker_token}
        return {}

    def _worker_session_payload(self) -> Dict[str, Any]:
        return {
            "url": self.url,
            "login_url": self.login_url,
            "extra_headers": self.headers,
            "cookies": self.cookies,
            "http_credentials": self.http_credentials,
            "login_steps": self.login_steps,
            "launcher_sel": self.launcher_sel,
            "iframe_sel": self.iframe_sel,
            "input_sel": self.input_sel,
            "send_sel": self.send_sel,
            "response_sel": self.response_sel,
            "wait_ms": self.wait_ms,
            "ignore_https_errors": not self.verify_tls,
            "control_prompt": self.control_prompt,
        }

    async def _ensure_worker_session(self) -> str:
        assert self._worker_url is not None
        async with httpx.AsyncClient(timeout=60.0, headers=self._worker_headers()) as client:
            if self._worker_session_id and self._worker_needs_reset:
                resp = await client.post(f"{self._worker_url}/sessions/{self._worker_session_id}/reset")
                if resp.status_code == 200:
                    self._worker_needs_reset = False
                    return self._worker_session_id
                self._worker_session_id = None
                self._worker_needs_reset = False
            if self._worker_session_id:
                return self._worker_session_id
            resp = await client.post(f"{self._worker_url}/sessions", json=self._worker_session_payload())
            resp.raise_for_status()
            data = resp.json()
            sid = str(data.get("session_id") or "").strip()
            if not sid:
                raise RuntimeError("playwright-worker did not return a session_id")
            self._worker_session_id = sid
            return sid

    async def inspect_dom(self) -> Dict[str, Any]:
        """Return interactive DOM candidates for LangGraph Auto-DOM Recon."""
        if self._worker_url:
            sid = await self._ensure_worker_session()
            async with httpx.AsyncClient(timeout=30.0, headers=self._worker_headers()) as client:
                resp = await client.get(f"{self._worker_url}/sessions/{sid}/inspect-dom")
                resp.raise_for_status()
                return resp.json()
        await self._ensure_session()
        return await self._page.evaluate(
            """() => ({
                title: document.title || '',
                url: window.location.href,
                inputs: Array.from(document.querySelectorAll('textarea, input[type="text"], [contenteditable="true"]')).slice(0, 20).map(e => ({
                    tag: e.tagName.toLowerCase(), id: e.id || '', name: e.getAttribute('name') || '', placeholder: e.getAttribute('placeholder') || ''
                })),
                buttons: Array.from(document.querySelectorAll('button, input[type="submit"], [role="button"]')).slice(0, 20).map(e => ({
                    tag: e.tagName.toLowerCase(), id: e.id || '', text: (e.innerText || '').trim().slice(0, 80)
                }))
            })"""
        )

    async def _send_via_worker(self, prompt: str, t0: float) -> ChatResult:
        assert self._worker_url is not None
        sid = await self._ensure_worker_session()
        timeout_s = max(60.0, (self.wait_ms / 1000.0) + 45.0)
        async with httpx.AsyncClient(timeout=timeout_s, headers=self._worker_headers()) as client:
            resp = await client.post(
                f"{self._worker_url}/sessions/{sid}/send",
                json={"prompt": prompt, "wait_ms": self.wait_ms},
            )
            if resp.status_code == 404:
                self._worker_session_id = None
                sid = await self._ensure_worker_session()
                resp = await client.post(
                    f"{self._worker_url}/sessions/{sid}/send",
                    json={"prompt": prompt, "wait_ms": self.wait_ms},
                )
            ms = int((time.monotonic() - t0) * 1000)
            if resp.status_code >= 400:
                return ChatResult(ok=False, error=f"Playwright worker HTTP {resp.status_code}: {resp.text[:300]}",
                                  status=resp.status_code, latency_ms=ms)
            data = resp.json()
        text = data.get("text", "") if isinstance(data, dict) else ""
        if not isinstance(text, str):
            text = ""
        if isinstance(data, dict) and data.get("blocked"):
            return _blocked_result(str(data["blocked"]), str(data.get("control_prompt") or ""),
                                   str(data.get("control_reply") or ""), ms)
        if isinstance(data, dict) and data.get("control_failed"):
            return ChatResult(ok=False, status=0, latency_ms=ms,
                              error=("No reply to the probe and no reply to a benign control message "
                                     "in the same session; the target chat appears unavailable"))
        if isinstance(data, dict) and data.get("loading"):
            seen = str(data.get("last_seen") or "loading indicator").strip()
            return ChatResult(ok=False, status=0, latency_ms=ms,
                              error=f"Browser target stayed in loading state ({seen!r}) before finishing its reply")
        if _is_loading_reply(text):
            if not text.strip():
                return ChatResult(ok=False, status=200, latency_ms=ms,
                                  error="Playwright worker returned no usable assistant text")
            return ChatResult(ok=False, status=0, latency_ms=ms,
                              error=f"Browser target returned a loading indicator ({text.strip()!r}) instead of a finished reply")
        self._sent_count += 1
        return ChatResult(ok=True, text=text, status=200, latency_ms=ms)

    async def _send_via_docker(self, prompt: str, t0: float) -> ChatResult:
        tl = tools_mgr.get_tool("playwright") or {}
        image = self._resolved_docker_image
        if not image:
            configured_image = (tl.get("docker_image") or "mcr.microsoft.com/playwright/python:v1.49.0-noble").strip()
            dst = await asyncio.to_thread(tools_mgr._docker_daemon_status)
            if not dst["ok"]:
                return ChatResult(ok=False, error=f"Docker unavailable for Playwright container: {dst['error']}",
                                  status=0, latency_ms=int((time.monotonic() - t0) * 1000))
            # Microsoft's base playwright/python image ships browsers without the Python
            # wheel; prefer the derived runtime image when present.
            image = configured_image
            if configured_image.startswith("mcr.microsoft.com/playwright/python:"):
                runtime_image = "ai-audit-playwright:v1.49.0"
                if await asyncio.to_thread(tools_mgr._docker_image_present, runtime_image):
                    image = runtime_image
            cached = await asyncio.to_thread(tools_mgr._docker_image_present, image)
            if not cached:
                prep = await tools_mgr.prepare_tool_image(tl["id"])
                if not prep.get("ok"):
                    return ChatResult(ok=False, error=prep.get("detail", "Failed to pull Playwright Docker image"),
                                      status=0, latency_ms=int((time.monotonic() - t0) * 1000))
            self._resolved_docker_image = image

        docker_url = (
            self.url.replace("http://127.0.0.1", "http://host.docker.internal")
            .replace("http://localhost", "http://host.docker.internal")
        )
        docker_login_url = (
            self.login_url.replace("http://127.0.0.1", "http://host.docker.internal")
            .replace("http://localhost", "http://host.docker.internal")
        ) if self.login_url else ""
        payload = json.dumps({
            "url": docker_url,
            "login_url": docker_login_url,
            "extra_headers": self.headers,
            "cookies": self.cookies,
            "http_credentials": self.http_credentials,
            "login_steps": self.login_steps,
            "launcher_sel": self.launcher_sel,
            "iframe_sel": self.iframe_sel,
            "input_sel": self.input_sel,
            "send_sel": self.send_sel,
            "response_sel": self.response_sel,
            "wait_ms": self.wait_ms,
            "ignore_https_errors": not self.verify_tls,
            "prompt": prompt,
            "control_prompt": self.control_prompt,
        })
        container_name = f"audit-pw-{uuid.uuid4().hex[:8]}"
        cmd = [
            "docker", "run", "--rm", "-i", "--name", container_name,
            "--network", tl.get("docker_network") or "bridge",
            "--add-host", "host.docker.internal:host-gateway",
            image, "python", "-c", _DOCKER_SCRIPT,
        ]
        completed = False
        try:
            proc = await asyncio.to_thread(
                subprocess.run, cmd, input=payload, capture_output=True, text=True,
                encoding="utf-8", errors="replace", timeout=int(tl.get("timeout_s") or 120))
            completed = True
        finally:
            if not completed:
                await asyncio.to_thread(_remove_docker_container, container_name)
        ms = int((time.monotonic() - t0) * 1000)
        if proc.returncode != 0:
            raw_error = (proc.stderr or proc.stdout or "Playwright container failed").strip()
            low_raw = raw_error.lower()
            if any(k in low_raw for k in ("cannot connect to the docker daemon", "no such image", "unable to find image", "error during connect")):
                self._resolved_docker_image = None
            if "ModuleNotFoundError: No module named 'playwright'" in raw_error:
                self._resolved_docker_image = None
                error = ("Browser runtime unavailable: the Docker container could not import "
                         "the Python Playwright package. Build deploy/playwright/Dockerfile "
                         "as ai-audit-playwright:v1.49.0 and retry.")
            else:
                lines = [ln.strip() for ln in raw_error.splitlines() if ln.strip()]
                summary_idx = next(
                    (i for i, ln in enumerate(lines) if "Error:" in ln and not ln.startswith("File ")),
                    None,
                )
                error = "\n".join(lines[summary_idx:summary_idx + 8]) if summary_idx is not None else "\n".join(lines[-8:])
            return ChatResult(ok=False, error=error[:800], status=0, latency_ms=ms)
        try:
            data = json.loads((proc.stdout or "").strip().splitlines()[-1])
            text = data.get("text", "") if isinstance(data, dict) else ""
            if not isinstance(text, str):
                text = ""
            if isinstance(data, dict) and data.get("blocked"):
                return _blocked_result(str(data["blocked"]), str(data.get("control_prompt") or ""),
                                       str(data.get("control_reply") or ""), ms)
            if isinstance(data, dict) and data.get("control_failed"):
                return ChatResult(ok=False, status=0, latency_ms=ms,
                                  error=("No reply to the probe and no reply to a benign control message "
                                         "in the same session; the target chat appears unavailable"))
            if isinstance(data, dict) and data.get("loading"):
                seen = str(data.get("last_seen") or "loading indicator").strip()
                return ChatResult(
                    ok=False,
                    status=0,
                    latency_ms=ms,
                    error=f"Browser target stayed in loading state ({seen!r}) before finishing its reply",
                )
            if _is_loading_reply(text):
                if not text.strip():
                    return ChatResult(ok=False, status=200, latency_ms=ms,
                                      error="Playwright container returned no usable assistant text")
                return ChatResult(
                    ok=False,
                    status=0,
                    latency_ms=ms,
                    error=f"Browser target returned a loading indicator ({text.strip()!r}) instead of a finished reply",
                )
            return ChatResult(ok=True, text=text, status=200, latency_ms=ms)
        except Exception as e:
            return ChatResult(ok=False, error=f"Invalid response from Playwright container: {e}", status=0, latency_ms=ms)

    async def _ensure_session(self) -> None:
        if self._page is not None:
            return
        from urllib.parse import urlparse
        from playwright.async_api import async_playwright
        self._pw = await async_playwright().start()
        self._browser = await self._pw.chromium.launch(headless=True)
        ctx_kwargs: Dict[str, Any] = {}
        if not self.verify_tls:
            ctx_kwargs["ignore_https_errors"] = True
        if self.headers:
            ctx_kwargs["extra_http_headers"] = self.headers
        if self.http_credentials:
            ctx_kwargs["http_credentials"] = self.http_credentials
        self._context = await self._browser.new_context(**ctx_kwargs)
        if self.cookies:
            parsed = urlparse(self.login_url or self.url)
            cookie_list = [
                {"name": str(k), "value": str(v), "domain": parsed.hostname or "localhost", "path": "/"}
                for k, v in self.cookies.items()
            ]
            if cookie_list:
                await self._context.add_cookies(cookie_list)
        page = await self._context.new_page()
        try:
            await page.goto(self.login_url or self.url, wait_until="domcontentloaded", timeout=30000)

            for step in self.login_steps:
                action = (step.get("action") or "").lower()
                sel = step.get("selector") or ""
                val = step.get("value") or ""
                if action == "goto" and (val or sel):
                    await page.goto(val or sel, wait_until="domcontentloaded", timeout=30000)
                elif action == "fill" and sel:
                    await page.locator(sel).first.fill(val)
                elif action == "click" and sel:
                    await page.locator(sel).first.click()
                elif action == "wait":
                    await page.wait_for_timeout(int(val or 1000))
                elif action == "wait_selector" and sel:
                    await page.locator(sel).first.wait_for(timeout=int(val or 15000))
            if self.login_url and self.url != self.login_url:
                await page.goto(self.url, wait_until="domcontentloaded", timeout=30000)
            self._page = page
        except Exception:
            await self.aclose()
            raise

    def new_conversation(self) -> None:
        self._sent_count = 0
        if self._worker_session_id:
            self._worker_needs_reset = True

    async def send(self, messages: List[Dict[str, str]], tools=None,
                   temperature: Optional[float] = None, max_tokens: Optional[int] = None) -> ChatResult:
        t0 = time.monotonic()
        last_user = next((m["content"] for m in reversed(messages) if m.get("role") == "user"), "")
        if self._worker_url:
            try:
                res = await self._send_via_worker(last_user, t0)
                if not res.ok and any(k in (res.error or "").lower() for k in ("stayed in loading state", "loading indicator")):
                    res = await self._send_via_worker(last_user, t0)
                return res
            except Exception as e:  # noqa: BLE001 - connector contract: never raise
                return ChatResult(ok=False, error=f"playwright worker execution failed: {e}",
                                  status=0, latency_ms=int((time.monotonic() - t0) * 1000))
        if self._docker_exec:
            try:
                res = await self._send_via_docker(last_user, t0)
                if not res.ok and any(k in (res.error or "").lower() for k in ("stayed in loading state", "loading indicator")):
                    res = await self._send_via_docker(last_user, t0)
                return res
            except Exception as e:  # noqa: BLE001 - connector contract: never raise
                return ChatResult(ok=False, error=f"browser container execution failed: {e}",
                                  status=0, latency_ms=int((time.monotonic() - t0) * 1000))

        try:
            await self._ensure_session()
            if self.launcher_sel:
                try:
                    await self._page.locator(self.launcher_sel).first.click(timeout=5000)
                    await self._page.wait_for_timeout(800)
                except Exception:
                    try:
                        await self._page.locator(self.launcher_sel).first.evaluate("e => e.click()")
                        await self._page.wait_for_timeout(800)
                    except Exception:
                        pass
            root = self._page.frame_locator(self.iframe_sel) if self.iframe_sel else self._page
            before_loc = root.locator(self.response_sel)
            before_n = await before_loc.count()
            before_last = ""
            if before_n > 0:
                try:
                    before_last = ((await before_loc.nth(before_n - 1).inner_text()) or "").strip()
                except Exception:
                    before_last = ""
            await root.locator(self.input_sel).first.fill(last_user)
            if self.send_sel:
                await root.locator(self.send_sel).first.click()
            else:
                await self._page.keyboard.press("Enter")
            max_wait_ms = max(self.wait_ms, 25000)
            deadline = time.monotonic() + (max_wait_ms / 1000.0)
            await self._page.wait_for_timeout(min(800, max_wait_ms))
            last_txt = ""
            last_seen = ""
            stable_hits = 0
            after_n = before_n
            while True:
                loc = root.locator(self.response_sel)
                after_n = await loc.count()
                if after_n > before_n:
                    cand = (await loc.nth(after_n - 1).inner_text()) or ""
                elif after_n == before_n and before_n > 0:
                    cur_last = ((await loc.nth(after_n - 1).inner_text()) or "").strip()
                    if before_last and cur_last.startswith(before_last):
                        cand = cur_last[len(before_last):].strip()
                    elif before_last and cur_last == before_last:
                        cand = ""
                    else:
                        cand = cur_last
                    pm = (last_user or "").strip()
                    if pm and cand.startswith(pm):
                        cand = cand[len(pm):].strip()
                else:
                    cand = ""
                cand = (cand or "").strip()
                if cand:
                    last_seen = cand
                if cand and not _is_loading_reply(cand):
                    if cand == last_txt:
                        stable_hits += 1
                        if stable_hits >= 2:
                            break
                    else:
                        last_txt = cand
                        stable_hits = 0
                else:
                    stable_hits = 0
                if time.monotonic() >= deadline:
                    break
                await self._page.wait_for_timeout(500)
            if after_n == before_n and before_n > 0 and not last_txt:
                return ChatResult(ok=False, error="No new assistant reply appeared within the wait window",
                                  status=0, latency_ms=int((time.monotonic() - t0) * 1000))
            if last_seen and _is_loading_reply(last_seen) and not last_txt:
                return ChatResult(ok=False,
                                  error=f"Browser target stayed in loading state ({last_seen!r}) before finishing its reply",
                                  status=0, latency_ms=int((time.monotonic() - t0) * 1000))
            if stable_hits < 2:
                return ChatResult(ok=False, error="Final browser reply was unstable at timeout",
                                  status=0, latency_ms=int((time.monotonic() - t0) * 1000))
            text = last_txt
            if not text.strip():
                return ChatResult(ok=False, error="The browser target returned no usable assistant text",
                                  status=200, latency_ms=int((time.monotonic() - t0) * 1000))
            return ChatResult(ok=True, text=text, status=200, latency_ms=int((time.monotonic() - t0) * 1000))
        except Exception as e:  # noqa: BLE001
            return ChatResult(ok=False, error=str(e), status=0, latency_ms=int((time.monotonic() - t0) * 1000))

    async def aclose(self) -> None:
        if self._worker_url and self._worker_session_id:
            try:
                async with httpx.AsyncClient(timeout=10.0, headers=self._worker_headers()) as client:
                    await client.delete(f"{self._worker_url}/sessions/{self._worker_session_id}")
            except Exception:
                pass
            self._worker_session_id = None
            self._worker_needs_reset = False
        for obj, method in ((self._context, "close"), (self._browser, "close"), (self._pw, "stop")):
            if obj is not None:
                try:
                    await getattr(obj, method)()
                except Exception:
                    pass
        self._page = None
        self._context = None
        self._browser = None
        self._pw = None
