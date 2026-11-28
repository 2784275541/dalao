"""本地靶场：故意脆弱的 Web 应用，只监听 127.0.0.1。

存在的理由只有一个：让扫描链路在不接触任何真实目标的情况下跑通。
所有「漏洞」都是硬编码的教学用例，没有真实业务，也没有真实凭证。

本轮新增登录与越权场景：
    /login        表单登录（这里用查询参数，省掉 multipart 依赖）
    /me           需要登录
    /inbox?id=N   需要登录，但**不校验归属** -> 水平越权（IDOR）
    /admin        需要 admin 角色
    /admin/stats  只校验登录、忘了校验角色 -> 垂直越权

启动：python -m dalao lab --port 8000
"""

from __future__ import annotations

import base64
import asyncio
import hashlib
import hmac
import json
import secrets
import sqlite3
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

import httpx
from fastapi import FastAPI, Request, WebSocket
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

FAKE_ENV = "DB_PASSWORD=demo_not_real\nAPI_TOKEN=demo_not_real\nSECRET_KEY=demo_not_real\n"

USERS = {
    1: {"id": 1, "username": "alice", "email": "alice@example.test", "role": "user"},
    2: {"id": 2, "username": "bob", "email": "bob@example.test", "role": "user"},
    3: {"id": 3, "username": "root", "email": "root@example.test", "role": "admin"},
}
BY_NAME = {item["username"]: item for item in USERS.values()}
PASSWORDS = {"alice": "alice123", "bob": "bob123", "root": "root123"}

MESSAGES = {
    1: [{"from": "billing", "text": "alice 的发票 1001"}],
    2: [{"from": "hr", "text": "bob 的工资单 2002"}],
    3: [{"from": "ops", "text": "root 的运维通知 3003"}],
}


def _b64(obj: dict) -> str:
    raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


# 故意签发 alg=none 且缺 exp 的 JWT，用于凭证维度教学
JWT_NONE = (
    f"{_b64({'alg': 'none', 'typ': 'JWT'})}."
    f"{_b64({'sub': 'user1', 'role': 'admin'})}."
)

# 弱密钥签发的 HS256 token（密钥 "secret" 就在 Public 字典里）
JWT_WEAK_SECRET = "secret"


def _hs256(secret: str, payload: dict) -> str:
    header = _b64({"alg": "HS256", "typ": "JWT"})
    body = _b64(payload)
    signing_input = f"{header}.{body}".encode("ascii")
    signature = base64.urlsafe_b64encode(
        hmac.new(secret.encode(), signing_input, hashlib.sha256).digest()
    ).decode("ascii").rstrip("=")
    return f"{header}.{body}.{signature}"


JWT_WEAK = _hs256(JWT_WEAK_SECRET, {"sub": "guest", "role": "user", "exp": 4102444800})

HOME = """<html><body>
<h1>大佬 Lab</h1>
<ul>
  <li><a href="/search?q=hello">search</a></li>
  <li><a href="/item?id=1">item 1</a></li>
  <li><a href="/user?id=1">user 1</a></li>
  <li><a href="/download?file=readme.txt">download</a></li>
  <li><a href="/fetch?url=http://127.0.0.1:8000/__canary?t=home">fetch</a></li>
  <li><a href="/api/users">users api</a></li>
  <li><a href="/api/search?q=hello">search api</a></li>
  <li><a href="/api/token">token api</a></li>
  <li><a href="/api/jwt">jwt api</a></li>
  <li><a href="/session">session</a></li>
  <li><a href="/feedback">feedback form</a></li>
  <li><a href="/legacy">legacy page</a></li>
  <li><a href="/multi?a=1&b=2&c=3&d=4&e=5">multi param</a></li>
  <li><a href="/dom">dom page</a></li>
  <li><a href="/notes">notes</a></li>
  <li><a href="/inbox?id=1">inbox</a></li>
  <li><a href="/admin">admin</a></li>
  <li><a href="/admin/stats">admin stats</a></li>
</ul>
</body></html>"""


def create_lab_app(root: Path | None = None) -> FastAPI:
    app = FastAPI(title="大佬 Lab（故意脆弱，仅本地）")

    db = sqlite3.connect(":memory:", check_same_thread=False)
    db.execute("CREATE TABLE items (id INTEGER, name TEXT)")
    db.executemany(
        "INSERT INTO items VALUES (?, ?)",
        [(1, "apple"), (2, "banana"), (3, "cherry")],
    )
    db.commit()

    # 会话表：token -> username。外部可以直接 update() 预置会话（离线验证用）
    sessions: dict[str, str] = {}
    app.state.sessions = sessions
    notes: list[dict] = []
    records: list[dict] = []

    # 靶场文件放在工作区里（沙箱不允许写临时目录）
    if root is None:
        root = Path.cwd() / ".dalao" / "lab-files"
    root = Path(root)
    public = root / "public"
    public.mkdir(parents=True, exist_ok=True)
    (public / "readme.txt").write_text("welcome to the 大佬 lab", encoding="utf-8")
    (public / "notes.txt").write_text("internal notes: nothing real", encoding="utf-8")
    (root / "secret.txt").write_text(
        "root:x:0:0:lab:/root:/bin/sh\nlabuser:x:1000:1000::/home/lab:/bin/sh\n",
        encoding="utf-8",
    )

    def current_user(request: Request) -> dict | None:
        token = request.cookies.get("sid", "")
        username = sessions.get(token, "")
        return BY_NAME.get(username)

    @app.get("/", response_class=HTMLResponse)
    async def home() -> HTMLResponse:
        return HTMLResponse(HOME)

    @app.get("/robots.txt", response_class=PlainTextResponse)
    async def robots() -> str:
        return "User-agent: *\nDisallow: /admin\n"

    # ---- 登录与会话 ----------------------------------------------------
    @app.post("/login")
    async def login(username: str = "", password: str = ""):
        if PASSWORDS.get(username) != password:
            return JSONResponse({"ok": False, "error": "bad credentials"}, status_code=401)
        token = "sess-" + secrets.token_hex(6)
        sessions[token] = username
        response = JSONResponse({"ok": True, "user": username})
        response.set_cookie("sid", token, httponly=True, path="/")
        return response

    @app.get("/me")
    async def me(request: Request):
        user = current_user(request)
        if user is None:
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        return {"username": user["username"], "email": user["email"], "role": user["role"]}

    @app.get("/inbox")
    async def inbox(request: Request, id: int = 0):
        user = current_user(request)
        if user is None:
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        # 故意不校验归属：alice 传 id=2 能看到 bob 的消息
        owner = id or user["id"]
        rows = MESSAGES.get(owner, [])
        return {"owner": owner, "messages": rows}

    # ---- 管理面 --------------------------------------------------------
    @app.get("/admin", response_class=HTMLResponse)
    async def admin(request: Request):
        user = current_user(request)
        if user is None or user["role"] != "admin":
            return HTMLResponse("<h1>403 Forbidden</h1>", status_code=403)
        return HTMLResponse("<html><body><h1>Admin panel</h1><p>welcome root</p></body></html>")

    @app.get("/admin/stats")
    async def admin_stats(request: Request):
        user = current_user(request)
        if user is None:
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        # 忘了校验角色：任何登录用户都能拿到管理数据
        return {"users": len(USERS), "revenue": 123456, "orders": 42}

    # ---- 原有的一批教学用例 --------------------------------------------
    @app.get("/search", response_class=HTMLResponse)
    async def search(
        q: str = "", query: str = "", keyword: str = "", search: str = ""
    ) -> HTMLResponse:
        # 故意不转义：反射型 XSS
        # 故意接受多个别名参数：给「参数名发现」提供可命中的目标
        term = q or query or keyword or search
        return HTMLResponse(
            f"<html><body><h1>Results for {term}</h1><p>no results</p></body></html>"
        )

    @app.get("/item")
    async def item(id: str = "1"):
        # 故意字符串拼接：报错型 SQL 注入
        try:
            row = db.execute(f"SELECT id, name FROM items WHERE id = {id}").fetchone()
        except sqlite3.Error as exc:
            return PlainTextResponse(f"SQL error: {exc}", status_code=500)
        if row is None:
            return JSONResponse({"error": "not found"}, status_code=404)
        return {"id": row[0], "name": row[1]}

    @app.get("/user")
    async def user(id: int = 1):
        # 故意不做鉴权：越权读取
        entry = USERS.get(id)
        return entry or {"error": "not found"}

    @app.get("/download")
    async def download(file: str = "readme.txt"):
        # 故意不做路径规范化：路径穿越
        try:
            content = (public / file).read_text(encoding="utf-8", errors="replace")
        except OSError:
            return PlainTextResponse("not found", status_code=404)
        return PlainTextResponse(content)

    @app.get("/fetch")
    async def fetch(request: Request, url: str = ""):
        # 故意把用户输入当请求目标：SSRF。仅允许 localhost，避免靶场变成开放代理。
        if not url:
            return PlainTextResponse("missing url", status_code=400)
        try:
            host = (urlsplit(url).hostname or "").lower()
        except ValueError:
            return PlainTextResponse("bad url", status_code=400)
        if host not in ("127.0.0.1", "localhost"):
            return PlainTextResponse("lab only allows localhost targets", status_code=403)

        injected = getattr(request.app.state, "fetch_client", None)
        try:
            if injected is not None:
                response = await injected.get(url)
                return PlainTextResponse(response.text[:2000], status_code=200)
            async with httpx.AsyncClient(timeout=3.0) as client:
                response = await client.get(url)
                return PlainTextResponse(response.text[:2000], status_code=200)
        except httpx.HTTPError as exc:
            return PlainTextResponse(f"fetch error: {exc}", status_code=502)

    @app.get("/__canary", response_class=PlainTextResponse)
    async def canary(t: str = "") -> str:
        return f"canary:{t}"

    @app.get("/api/users")
    async def api_users():
        # 未鉴权返回全量用户与邮箱：未授权访问敏感数据
        return {"data": list(USERS.values())}

    @app.get("/.env", response_class=PlainTextResponse)
    async def env_file() -> str:
        return FAKE_ENV

    @app.get("/.git/config", response_class=PlainTextResponse)
    async def git_config() -> str:
        return "[core]\n\trepositoryformatversion = 0\n"

    # ---- 覆盖面教学点 ------------------------------------------------
    @app.get("/session")
    async def session_init():
        # 故意下发缺 HttpOnly / Secure / SameSite 的会话 cookie
        response = JSONResponse({"ok": True})
        response.set_cookie("sid", "sess-" + secrets.token_hex(4), path="/")
        return response

    @app.get("/feedback", response_class=HTMLResponse)
    async def feedback_form() -> HTMLResponse:
        return HTMLResponse(
            "<html><body><h1>Feedback</h1>"
            '<form method="post" action="/feedback">'
            '<input name="comment" value="hello">'
            '<input name="email" value="a@example.test">'
            "</form></body></html>"
        )

    @app.post("/feedback", response_class=HTMLResponse)
    async def feedback_submit(request: Request) -> HTMLResponse:
        # 手动解析 urlencoded，避免引入 python-multipart
        raw = (await request.body()).decode("utf-8", "replace")
        data = dict(parse_qsl(raw, keep_blank_values=True))
        comment = data.get("comment", "")
        # 故意不转义：POST 型反射 XSS
        return HTMLResponse(f"<html><body><p>Thanks: {comment}</p></body></html>")

    @app.get("/api/search")
    async def api_search_get(q: str = ""):
        return {"query": q, "results": [{"id": 1, "name": "apple"}]}

    @app.post("/api/search")
    async def api_search_post(request: Request):
        raw = (await request.body()).decode("utf-8", "replace")
        try:
            payload = json.loads(raw or "{}")
        except json.JSONDecodeError:
            return JSONResponse({"error": "bad json"}, status_code=400)
        term = str(payload.get("query") or payload.get("q") or "")
        try:
            row = db.execute(
                f"SELECT name FROM items WHERE name = '{term}'"
            ).fetchone()
        except sqlite3.Error as exc:
            return PlainTextResponse(f"SQL error: {exc}", status_code=500)
        return {"query": term, "result": row[0] if row else None}

    @app.get("/api/token")
    async def api_token():
        # 故意签发 alg=none 且缺 exp 的 JWT
        return {"token": JWT_NONE, "type": "JWT"}

    @app.get("/api/jwt")
    async def api_jwt():
        # 故意用弱密钥 "secret" 签发 HS256 token
        return {"token": JWT_WEAK, "type": "JWT"}

    # ---- 字典发现用：这两个路径没有任何页面链接指向 ---------------
    @app.get("/hidden-admin", response_class=HTMLResponse)
    async def hidden_admin() -> HTMLResponse:
        return HTMLResponse("<html><body><h1>Hidden Admin</h1></body></html>")

    @app.get("/.env.bak", response_class=PlainTextResponse)
    async def env_backup() -> str:
        return "DB_PASSWORD=backup_leak\nSECRET_KEY=backup_leak\n"

    # ---- 供应链与多参数教学点 ----------------------------------------
    @app.get("/legacy", response_class=HTMLResponse)
    async def legacy() -> HTMLResponse:
        # 故意引用旧版 jQuery，并暴露 PHP 版本头
        return HTMLResponse(
            '<html><head><script src="/static/jquery-1.12.4.min.js"></script>'
            "</head><body>legacy page</body></html>",
            headers={"X-Powered-By": "PHP/7.2.1"},
        )

    @app.get("/static/jquery-1.12.4.min.js", response_class=PlainTextResponse)
    async def jquery_asset() -> str:
        return "/*! jQuery v1.12.4 */\nwindow.jQuery = {};\n"

    @app.get("/multi", response_class=HTMLResponse)
    async def multi(
        a: str = "", b: str = "", c: str = "", d: str = "", e: str = ""
    ) -> HTMLResponse:
        # 五个参数，用来验证「参数数量上限」不再硬编码为 3
        return HTMLResponse("<html><body><p>multi ok</p></body></html>")

    # ---- 阶段三教学点 ------------------------------------------------
    @app.get("/dom", response_class=HTMLResponse)
    async def dom_page() -> HTMLResponse:
        # 故意把 location.hash 直接塞进 innerHTML：DOM XSS 的静态特征
        return HTMLResponse(
            "<html><body><div id='out'></div>"
            "<script>document.getElementById('out').innerHTML = "
            "location.hash.slice(1);</script>"
            "</body></html>"
        )

    @app.post("/notes")
    async def create_note(request: Request):
        raw = (await request.body()).decode("utf-8", "replace")
        data = dict(parse_qsl(raw, keep_blank_values=True))
        notes.append(
            {
                "text": data.get("text") or data.get("content") or data.get("title") or "",
                "owner": request.cookies.get("sid", "anon"),
            }
        )
        return {"ok": True, "count": len(notes)}

    @app.get("/notes")
    async def list_notes():
        # 故意不按 owner 过滤：任何身份都能看到全部记录（跨用户读取）
        return {"notes": notes}

    # ---- 越权归属证明：创建返回对象 ID，读取不校验归属 ----------------
    @app.post("/records")
    async def create_record(request: Request):
        user = current_user(request)
        if user is None:
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        raw = (await request.body()).decode("utf-8", "replace")
        data = dict(parse_qsl(raw, keep_blank_values=True))
        if not data:
            try:
                data = json.loads(raw or "{}")
            except json.JSONDecodeError:
                data = {}
        record = {
            "id": len(records) + 1,
            "text": str(
                data.get("text") or data.get("content") or data.get("title") or ""
            ),
            "owner": user["username"],
        }
        records.append(record)
        return JSONResponse({"id": record["id"]}, status_code=201)

    @app.get("/records")
    async def read_record(request: Request, id: int = 0):
        user = current_user(request)
        if user is None:
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        for record in records:
            if record["id"] == id:
                # 故意不校验 owner：任何登录用户都能按 id 读
                return record
        return JSONResponse({"error": "not found"}, status_code=404)

    @app.get("/api/me")
    async def api_me(request: Request) -> dict:
        user = current_user(request)
        if user is None:
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        return {
            "id": user["id"],
            "username": user["username"],
            "email": user["email"],
            "role": user["role"],
        }

    # ---- 架构能力靶场：上传 / 竞态 / WebSocket（不挂首页，不影响基线） ----
    @app.post("/upload")
    async def upload(request: Request):
        raw = await request.body()
        text = raw.decode("latin-1", errors="replace")
        if "multipart/form-data" not in (request.headers.get("content-type") or ""):
            return JSONResponse({"ok": False, "error": "not multipart"}, status_code=400)
        if "filename=" not in text:
            return JSONResponse({"ok": False, "error": "no file"}, status_code=400)
        return {"ok": True, "accepted": True, "bytes": len(raw)}

    @app.post("/coupon")
    async def coupon(request: Request):
        await asyncio.sleep(0.01)
        app.state.coupons = int(getattr(app.state, "coupons", 0)) + 1
        return {"ok": True, "count": app.state.coupons}

    @app.websocket("/ws")
    async def websocket(websocket: WebSocket):
        await websocket.accept()
        try:
            text = await websocket.receive_text()
            await websocket.send_text("echo:" + text)
        finally:
            await websocket.close()

    return app
