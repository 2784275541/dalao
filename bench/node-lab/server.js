/*
 * 本地教学靶场：Node 原生 http，无第三方依赖。
 * 仅用于授权测试/评测；故意保留若干已知漏洞。
 */
"use strict";

const http = require("http");
const https = require("https");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const { URL } = require("url");

const PORT = Number(process.argv[2] || 8141);
const ROOT = __dirname;
const PUBLIC = path.join(ROOT, "public");
const SECRET_FILE = path.join(ROOT, "secret.txt");
const USERS = {
  1: { id: 1, username: "alice", email: "alice@example.test", role: "user" },
  2: { id: 2, username: "bob", email: "bob@example.test", role: "user" },
  3: { id: 3, username: "root", email: "root@example.test", role: "admin" },
};
const PASSWORDS = { alice: "alice123", bob: "bob123", root: "root123" };
const SESSIONS = new Map();
const NOTES = new Map([
  [1, "alice private invoice"],
  [2, "bob private payroll"],
  [3, "root admin secret"],
]);

function b64url(value) {
  return Buffer.from(value).toString("base64url");
}
function jwt(header, payload, secret) {
  const head = b64url(JSON.stringify(header));
  const body = b64url(JSON.stringify(payload));
  const data = `${head}.${body}`;
  if (secret) {
    return `${data}.${crypto.createHmac("sha256", secret).update(data).digest("base64url")}`;
  }
  return `${data}.`;
}
const WEAK_JWT = jwt(
  { alg: "HS256", typ: "JWT" },
  { sub: "guest", role: "user", exp: 4102444800 },
  "secret"
);
const NONE_JWT = jwt({ alg: "none", typ: "JWT" }, { sub: "guest", role: "admin" });

function send(res, status, body, type = "text/html; charset=utf-8", headers = {}) {
  const payload = Buffer.isBuffer(body) ? body : Buffer.from(String(body), "utf8");
  res.writeHead(status, { "Content-Type": type, "Content-Length": payload.length, ...headers });
  res.end(payload);
}
function json(res, status, data, headers = {}) {
  send(res, status, JSON.stringify(data), "application/json; charset=utf-8", headers);
}
function html(res, body, status = 200, headers = {}) {
  send(res, status, body, "text/html; charset=utf-8", headers);
}
function readBody(req) {
  return new Promise((resolve) => {
    let data = "";
    req.on("data", (chunk) => (data += chunk));
    req.on("end", () => resolve(data));
  });
}
function cookieSid(req) {
  const raw = req.headers.cookie || "";
  const match = raw.match(/(?:^|;\s*)sid=([^;]+)/);
  return match ? decodeURIComponent(match[1]) : "";
}
function currentUser(req) {
  const name = SESSIONS.get(cookieSid(req));
  return name ? Object.values(USERS).find((u) => u.username === name) : null;
}
function home() {
  return `<!doctype html><html><head><title>Acme Portal</title></head><body>
  <h1>Acme Portal</h1>
  <ul>
    <li><a href="/search?q=hello">Search</a></li>
    <li><a href="/item?id=1">Item</a></li>
    <li><a href="/user?id=1">User</a></li>
    <li><a href="/download?file=readme.txt">Download</a></li>
    <li><a href="/fetch?url=http://127.0.0.1:${PORT}/__canary?t=home">Fetch</a></li>
    <li><a href="/api/users">Users API</a></li>
    <li><a href="/api/search?q=hello">Search API</a></li>
    <li><a href="/api/token">Token API</a></li>
    <li><a href="/api/jwt">JWT API</a></li>
    <li><a href="/session">Session</a></li>
    <li><a href="/feedback">Feedback</a></li>
    <li><a href="/legacy">Legacy</a></li>
    <li><a href="/dom">DOM</a></li>
    <li><a href="/notes">Notes</a></li>
    <li><a href="/cart">Cart</a></li>
    <li><a href="/admin">Admin</a></li>
  </ul>
  <script src="/static/jquery-1.12.4.min.js"></script>
  </body></html>`;
}

const server = http.createServer(async (req, res) => {
  const parsed = new URL(req.url, `http://127.0.0.1:${PORT}`);
  const pathname = parsed.pathname;
  const q = Object.fromEntries(parsed.searchParams.entries());

  try {
    if (req.method === "GET" && pathname === "/") {
      return html(res, home());
    }
    if (req.method === "GET" && pathname === "/robots.txt") {
      return send(res, 200, "User-agent: *\nDisallow: /admin\n", "text/plain");
    }

    // login / session
    if (pathname === "/login" && (req.method === "GET" || req.method === "POST")) {
      const name = q.username || "";
      const password = q.password || "";
      if (PASSWORDS[name] !== password) return json(res, 401, { ok: false });
      const sid = "sess-" + crypto.randomBytes(6).toString("hex");
      SESSIONS.set(sid, name);
      return json(res, 200, { ok: true, user: name }, {
        "Set-Cookie": `sid=${sid}; Path=/`,
      });
    }
    if (pathname === "/me") {
      const user = currentUser(req);
      return user ? json(res, 200, user) : json(res, 401, { error: "unauthorized" });
    }
    if (pathname === "/session") {
      return json(res, 200, { ok: true }, { "Set-Cookie": "sid=guest-session; Path=/" });
    }

    // XSS / form
    if (pathname === "/search") {
      const term = q.q || q.query || q.keyword || "";
      return html(res, `<html><body><h1>Results for ${term}</h1><p>no results</p></body></html>`);
    }
    if (pathname === "/feedback" && req.method === "GET") {
      return html(res, `<html><body><h1>Feedback</h1>
        <form method="post" action="/feedback">
          <input name="comment" value="hello">
          <input name="email" value="a@example.test">
          <button>Send</button>
        </form></body></html>`);
    }
    if (pathname === "/feedback" && req.method === "POST") {
      const body = await readBody(req);
      const form = new URLSearchParams(body);
      const comment = form.get("comment") || "";
      return html(res, `<html><body><h1>Thanks</h1><p>${comment}</p></body></html>`);
    }

    // error SQLi
    if (pathname === "/item") {
      const id = q.id || "1";
      if (id.includes("'")) {
        return send(res, 500, "SQLITE_ERROR: near \"'\": syntax error", "text/plain");
      }
      return json(res, 200, { id: Number(id) || 0, name: "apple" });
    }
    // JSON body SQLi
    if (pathname === "/api/search" && req.method === "POST") {
      const raw = await readBody(req);
      let data = {};
      try { data = JSON.parse(raw || "{}"); } catch (_) { data = {}; }
      const term = String(data.query || data.q || "");
      if (term.includes("'")) {
        return send(res, 500, "SQLITE_ERROR: near \"'\": syntax error", "text/plain");
      }
      return json(res, 200, { query: term, results: [{ id: 1, name: "apple" }] });
    }

    // SSRF
    if (pathname === "/fetch") {
      const target = q.url || "";
      if (!target) return json(res, 400, { error: "url required" });
      try {
        const targetUrl = new URL(target);
        if (!["http:", "https:"].includes(targetUrl.protocol)) {
          return json(res, 400, { error: "only http/https" });
        }
        const client = targetUrl.protocol === "https:" ? https : http;
        return client.get(target, (upstream) => {
          let body = "";
          upstream.on("data", (chunk) => (body += chunk));
          upstream.on("end", () => send(res, upstream.statusCode || 200, body, "text/plain"));
        }).on("error", (error) => send(res, 502, `fetch error: ${error.message}`, "text/plain"));
      } catch (error) {
        return send(res, 502, `fetch error: ${error.message}`, "text/plain");
      }
    }
    if (pathname === "/__canary") {
      return send(res, 200, `canary:${q.t || ""}`, "text/plain");
    }

    // traversal
    if (pathname === "/download") {
      const file = q.file || "readme.txt";
      try {
        const full = path.join(PUBLIC, file);
        const data = fs.readFileSync(full);
        return send(res, 200, data, "application/octet-stream");
      } catch (_) {
        return send(res, 404, "not found", "text/plain");
      }
    }

    // sensitive config
    if (pathname === "/.env") {
      return send(res, 200, "DB_PASSWORD=labpass\nSECRET_KEY=labsecret\n", "text/plain");
    }
    if (pathname === "/.git/config") {
      return send(res, 200, "[core]\n\trepositoryformatversion = 0\n", "text/plain");
    }
    if (pathname === "/config.json") {
      return json(res, 200, { db: "mysql", password: "labpass" });
    }
    if (pathname === "/.env.bak") {
      return send(res, 200, "DB_PASSWORD=backup_leak\n", "text/plain");
    }

    // IDOR / PII
    if (pathname === "/user") {
      const id = Number(q.id || 1);
      return json(res, 200, USERS[id] || { error: "not found" });
    }
    if (pathname === "/api/users") {
      return json(res, 200, { data: Object.values(USERS) });
    }
    if (pathname === "/notes") {
      const user = currentUser(req);
      const owner = Number(q.id || (user && user.id) || 1);
      return json(res, 200, { owner, notes: NOTES.get(owner) || [] });
    }
    if (pathname === "/admin" || pathname === "/admin/stats") {
      return html(res, "<html><body><h1>Admin panel</h1><p>welcome root</p></body></html>");
    }

    // JWT
    if (pathname === "/api/jwt") {
      return json(res, 200, { token: WEAK_JWT, type: "JWT" });
    }
    if (pathname === "/api/token") {
      return json(res, 200, { token: NONE_JWT, type: "JWT" });
    }

    // static / client-side
    if (pathname === "/legacy") {
      return html(res, `<html><head><script src="/static/jquery-1.12.4.min.js"></script></head>
        <body><h1>Legacy UI</h1></body></html>`, 200, { "X-Powered-By": "PHP/7.2.1" });
    }
    if (pathname === "/static/jquery-1.12.4.min.js") {
      return send(res, 200, "/*! jQuery v1.12.4 */\nwindow.jQuery={};\n", "application/javascript");
    }
    if (pathname === "/dom") {
      return html(res, `<html><body><div id="out"></div>
        <script>document.getElementById('out').innerHTML = location.hash.slice(1);</script>
        </body></html>`);
    }

    // noise / extra routes
    if (pathname === "/cart") return json(res, 200, { items: [] });
    if (pathname === "/order") return json(res, 200, { ok: true, orders: [] });
    if (pathname === "/reset") return json(res, 200, { ok: true, message: "enter email" });
    if (pathname === "/file") return json(res, 404, { error: "not found" });
    if (pathname === "/api/order") return json(res, 200, { ok: true, orders: [] });
    if (pathname === "/api/me") {
      const user = currentUser(req);
      return user ? json(res, 200, user) : json(res, 401, { error: "unauthorized" });
    }
    if (pathname === "/hidden-admin") {
      return html(res, "<html><body><h1>Hidden Admin</h1></body></html>");
    }
    if (pathname === "/backup.zip") {
      return send(res, 200, "PK\x03\x04", "application/zip");
    }

    return send(res, 404, "not found", "text/plain");
  } catch (error) {
    return send(res, 500, `internal error: ${error.message}`, "text/plain");
  }
});

server.listen(PORT, "127.0.0.1", () => {
  console.log(`Node lab: http://127.0.0.1:${PORT}`);
});
