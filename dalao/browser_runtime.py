"""浏览器运行时：把「静态 DOM 分析」升级为「真实渲染」。

Playwright 是可选依赖；没装就返回 None，由 browser 工具明确落「未执行」。
本模块不自己下载浏览器，也不绕过 Egress：渲染的页面由调用方传入，
外部请求由 Chromium 自己发出，所以只允许在 scope 允许的目标上启用。
"""

from __future__ import annotations

import asyncio
import importlib.util
from dataclasses import dataclass, field
from typing import Any


class BrowserUnavailable(RuntimeError):
    pass


@dataclass(slots=True)
class BrowserSnapshot:
    url: str
    final_url: str
    title: str
    html: str
    console: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    requests: list[str] = field(default_factory=list)
    cookies: list[dict] = field(default_factory=list)
    local_storage: dict[str, str] = field(default_factory=dict)
    elapsed: float = 0.0

    def as_dict(self) -> dict:
        return {
            "url": self.url,
            "final_url": self.final_url,
            "title": self.title,
            "html_length": len(self.html),
            "console": self.console[:20],
            "errors": self.errors[:20],
            "requests": self.requests[:50],
            "cookies": [item.get("name") for item in self.cookies],
            "local_storage_keys": sorted(self.local_storage)[:30],
            "elapsed": round(self.elapsed, 3),
        }


def playwright_available() -> bool:
    return importlib.util.find_spec("playwright") is not None


class PlaywrightEngine:
    """惰性启动的 Chromium。一个引擎可渲染多个页面；每个页面独立 context。"""

    def __init__(self, headless: bool = True, timeout: float = 15.0) -> None:
        self.headless = headless
        self.timeout = timeout
        self._driver: Any = None
        self._browser: Any = None
        self._lock = asyncio.Lock()

    async def start(self) -> None:
        async with self._lock:
            if self._browser is not None:
                return
            try:
                from playwright.async_api import async_playwright
            except ImportError as exc:  # pragma: no cover - 依赖缺失
                raise BrowserUnavailable("未安装 playwright") from exc
            self._driver = await async_playwright().start()
            try:
                self._browser = await self._driver.chromium.launch(
                    headless=self.headless
                )
            except Exception as exc:  # noqa: BLE001
                await self._driver.stop()
                self._driver = None
                raise BrowserUnavailable(f"Chromium 启动失败: {exc}") from exc

    async def render(self, url: str) -> BrowserSnapshot:
        await self.start()
        assert self._browser is not None
        context = await self._browser.new_context()
        page = await context.new_page()
        console: list[str] = []
        errors: list[str] = []
        requests: list[str] = []
        page.on(
            "console",
            lambda message: console.append(message.text)
            if getattr(message, "type", "") == "error"
            else None,
        )
        page.on("pageerror", lambda exc: errors.append(str(exc)))
        page.on("request", lambda request: requests.append(request.url))
        started = asyncio.get_running_loop().time()
        try:
            await page.goto(url, timeout=int(self.timeout * 1000), wait_until="domcontentloaded")
            await page.wait_for_timeout(300)
            html = await page.content()
            title = await page.title()
            final_url = page.url
            cookies = await context.cookies()
            try:
                local_storage = await page.evaluate(
                    "() => Object.fromEntries(Object.entries(localStorage))"
                )
            except Exception:  # noqa: BLE001
                local_storage = {}
        finally:
            await context.close()
        elapsed = asyncio.get_running_loop().time() - started
        return BrowserSnapshot(
            url=url,
            final_url=final_url,
            title=title,
            html=html,
            console=console,
            errors=errors,
            requests=requests,
            cookies=cookies if isinstance(cookies, list) else [],
            local_storage=local_storage if isinstance(local_storage, dict) else {},
            elapsed=elapsed,
        )

    async def close(self) -> None:
        if self._browser is not None:
            await self._browser.close()
            self._browser = None
        if self._driver is not None:
            await self._driver.stop()
            self._driver = None


def build_engine(scope) -> PlaywrightEngine | None:
    if not getattr(scope, "browser_enabled", False):
        return None
    if not playwright_available():
        return None
    return PlaywrightEngine()
