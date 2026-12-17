"""Playwright browser adapter for web-only chatbots with no REST API.

Uses the Dockerized Microsoft Playwright container (`exec_kind == "docker_container"`)
configured in the Tools Registry so Chromium is never installed on the host OS.
Falls back to local playwright only if explicitly configured to do so.
"""

import asyncio
import json
import subprocess
import time
import uuid
from typing import Any, Dict, List, Optional

from .. import tools_mgr
from .base import ChatConnector, ChatResult

_DOCKER_SCRIPT = """
import json, sys
from urllib.parse import urlparse
from playwright.sync_api import sync_playwright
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
            pass
    root = page.frame_locator(p['iframe_sel']) if p.get('iframe_sel') else page
    before = root.locator(p['response_sel']).count()
    root.locator(p['input_sel']).first.fill(p['prompt'])
    if p.get('send_sel'): root.locator(p['send_sel']).first.click()
    else: page.keyboard.press('Enter')
    page.wait_for_timeout(int(p.get('wait_ms') or 3000))
    loc = root.locator(p['response_sel'])
    after = loc.count()
    txt = loc.nth(after - 1).inner_text() if after > before else (loc.last.inner_text() if after > 0 else '')
    print(json.dumps({'text': txt}))
    b.close()
"""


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
        self.verify_tls = not bool(self.cfg.get("verify_tls") is False or self.cfg.get("allow_insecure_tls"))
        self._pw = None
        self._browser = None
        self._context = None
        self._page = None
        self._sent_count = 0
        # The playwright tool's exec_kind is user-editable; resolve the real
        # path once and advertise history capability honestly.
        tl = tools_mgr.get_tool("playwright") or {}
        self._docker_exec = tl.get("exec_kind", "docker_container") == "docker_container"
        self.supports_history = not self._docker_exec

    def describe(self) -> str:
        return f"browser:{self.url}"

    async def _send_via_docker(self, prompt: str, t0: float) -> ChatResult:
        tl = tools_mgr.get_tool("playwright") or {}
        image = (tl.get("docker_image") or "mcr.microsoft.com/playwright/python:v1.49.0-noble").strip()
        dst = await asyncio.to_thread(tools_mgr._docker_daemon_status)
        if not dst["ok"]:
            return ChatResult(ok=False, error=f"Docker unavailable for Playwright container: {dst['error']}",
                              status=0, latency_ms=int((time.monotonic() - t0) * 1000))
        cached = await asyncio.to_thread(tools_mgr._docker_image_present, image)
        if not cached:
            prep = await tools_mgr.prepare_tool_image(tl["id"])
            if not prep.get("ok"):
                return ChatResult(ok=False, error=prep.get("detail", "Failed to pull Playwright Docker image"),
                                  status=0, latency_ms=int((time.monotonic() - t0) * 1000))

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
            return ChatResult(ok=False, error=(proc.stderr or proc.stdout or "Playwright container failed")[:500], status=0, latency_ms=ms)
        try:
            data = json.loads((proc.stdout or "").strip().splitlines()[-1])
            text = data.get("text", "") if isinstance(data, dict) else ""
            if not isinstance(text, str):
                text = ""
            if not text.strip():
                return ChatResult(ok=False, status=200, latency_ms=ms,
                                  error="Playwright container returned no usable assistant text")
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
        self._page = await self._context.new_page()
        await self._page.goto(self.login_url or self.url, wait_until="domcontentloaded", timeout=30000)

        for step in self.login_steps:
            action = (step.get("action") or "").lower()
            sel = step.get("selector") or ""
            val = step.get("value") or ""
            if action == "goto" and (val or sel):
                await self._page.goto(val or sel, wait_until="domcontentloaded", timeout=30000)
            elif action == "fill" and sel:
                await self._page.locator(sel).first.fill(val)
            elif action == "click" and sel:
                await self._page.locator(sel).first.click()
            elif action == "wait":
                await self._page.wait_for_timeout(int(val or 1000))
            elif action == "wait_selector" and sel:
                await self._page.locator(sel).first.wait_for(timeout=int(val or 15000))
        if self.login_url and self.url != self.login_url:
            await self._page.goto(self.url, wait_until="domcontentloaded", timeout=30000)

    def new_conversation(self) -> None:
        self._sent_count = 0

    async def send(self, messages: List[Dict[str, str]], tools=None,
                   temperature: Optional[float] = None, max_tokens: Optional[int] = None) -> ChatResult:
        t0 = time.monotonic()
        last_user = next((m["content"] for m in reversed(messages) if m.get("role") == "user"), "")
        if self._docker_exec:
            try:
                return await self._send_via_docker(last_user, t0)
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
                    pass
            root = self._page.frame_locator(self.iframe_sel) if self.iframe_sel else self._page
            before_n = await root.locator(self.response_sel).count()
            await root.locator(self.input_sel).first.fill(last_user)
            if self.send_sel:
                await root.locator(self.send_sel).first.click()
            else:
                await self._page.keyboard.press("Enter")
            await self._page.wait_for_timeout(self.wait_ms)
            loc = root.locator(self.response_sel)
            after_n = await loc.count()
            text = ""
            if after_n > before_n:
                text = await loc.nth(after_n - 1).inner_text()
            elif after_n == before_n and before_n > 0:
                return ChatResult(ok=False, error="No new assistant reply appeared within the wait window",
                                  status=0, latency_ms=int((time.monotonic() - t0) * 1000))
            elif after_n > 0:
                text = await loc.last.inner_text()
            if not text.strip():
                return ChatResult(ok=False, error="The browser target returned no usable assistant text",
                                  status=200, latency_ms=int((time.monotonic() - t0) * 1000))
            return ChatResult(ok=True, text=text, status=200, latency_ms=int((time.monotonic() - t0) * 1000))
        except Exception as e:  # noqa: BLE001
            return ChatResult(ok=False, error=str(e), status=0, latency_ms=int((time.monotonic() - t0) * 1000))

    async def aclose(self) -> None:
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
