const $ = (id) => document.getElementById(id);
let activeTab = "results";
let lastState = null;

const phaseLabels = {
  idle: "待机", starting: "启动中", running: "运行中", workers: "Worker 执行中",
  working: "执行中", waiting: "等待方向", reason: "Reason 规划中",
  metacog: "Metacog 发散中", analyst: "Analyst 观察中", done: "已完成",
  stopped: "已停止", error: "错误",
};

function esc(value) {
  return String(value ?? "")
    .replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;").replaceAll("'", "&#39;");
}

function fmtTime(seconds) {
  const s = Math.max(0, Math.floor(seconds || 0));
  if (s < 60) return `${s}s`;
  if (s < 3600) return `${Math.floor(s / 60)}m ${s % 60}s`;
  return `${Math.floor(s / 3600)}h ${Math.floor((s % 3600) / 60)}m`;
}

function text(value, fallback = "") {
  return value === undefined || value === null || value === "" ? fallback : String(value);
}

async function api(path, options = {}) {
  const response = await fetch(path, {
    headers: { "Content-Type": "application/json" },
    ...options,
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    throw new Error(data.detail || `${response.status} ${response.statusText}`);
  }
  return data;
}

async function refresh() {
  try {
    const state = await api("/api/state");
    lastState = state;
    render(state);
  } catch (error) {
    $("form-error").textContent = error.message;
  }
}

function render(state) {
  syncForm(state.request);
  const phase = state.phase || "idle";
  $("phase").textContent = phaseLabels[phase] || phase;
  $("phase").className = `phase ${["done"].includes(phase) ? "done" : phase === "error" ? "error" : state.running ? "running" : "idle"}`;
  $("elapsed").textContent = fmtTime(state.elapsed);
  $("kpi-phase").textContent = phaseLabels[phase] || phase;
  $("kpi-elapsed").textContent = fmtTime(state.elapsed);

  const requests = state.progress?.requests ?? 0;
  const maxRequests = state.progress?.max_requests ?? 0;
  $("kpi-requests").textContent = `${requests} / ${maxRequests || "-"}`;
  const tokens = state.tokens || {};
  $("kpi-tokens").textContent = (tokens.total_tokens || 0).toLocaleString();
  $("kpi-findings").textContent = `${(state.vulnerabilities || []).length} / ${(state.phenomena || []).length}`;

  $("token-total").textContent = (tokens.total_tokens || 0).toLocaleString();
  $("num-prompt").textContent = (tokens.prompt_tokens || 0).toLocaleString();
  $("num-completion").textContent = (tokens.completion_tokens || 0).toLocaleString();
  $("num-budget").textContent = `${requests} / ${maxRequests || 0}`;
  const total = Math.max(1, (tokens.prompt_tokens || 0) + (tokens.completion_tokens || 0));
  $("bar-prompt").style.width = `${Math.min(100, ((tokens.prompt_tokens || 0) / total) * 100)}%`;
  $("bar-completion").style.width = `${Math.min(100, ((tokens.completion_tokens || 0) / total) * 100)}%`;
  $("bar-budget").style.width = `${maxRequests ? Math.min(100, (requests / maxRequests) * 100) : 0}%`;
  $("token-hint").textContent = tokens.calls
    ? `模型调用 ${tokens.calls} 次；token 来自接口返回的 usage。`
    : "heuristic 规划不消耗 LLM token；请求预算仍受 scope 控制。";

  $("start").disabled = state.running;
  $("stop").disabled = !state.running;

  renderAgents(state.agents || []);
  renderWorkers(state.workers || []);
  renderTab(state);
}

function syncForm(request) {
  if (!request) return;
  const fields = [
    ["target", request.target],
    ["scope", request.scope_path],
    ["gear", request.gear],
    ["workers", request.workers],
    ["rounds", request.rounds],
    ["planner", request.planner],
    ["identities", request.identities_path],
  ];
  for (const [id, value] of fields) {
    const element = $(id);
    if (!element || document.activeElement === element) continue;
    if (value !== undefined && value !== null && String(element.value) !== String(value)) {
      element.value = value;
    }
  }
}

function renderAgents(agents) {
  const root = $("agents");
  if (!agents.length) {
    root.innerHTML = '<div class="empty">暂无 Agent 状态</div>';
    return;
  }
  root.innerHTML = agents.map((agent) => {
    const cls = ["working", "waiting"].includes(agent.state) ? agent.state : "";
    return `<div class="agent">
      <span class="name"><span class="dot ${cls}"></span>${esc(agent.name)}</span>
      <span class="state">${esc(phaseLabels[agent.state] || agent.state)}</span>
      <span class="detail">${esc(agent.detail || agent.role || "")}</span>
    </div>`;
  }).join("");
}

function renderWorkers(workers) {
  const root = $("workers");
  if (!workers.length) {
    root.innerHTML = '<div class="empty">当前没有 Worker 持有方向；可能在规划、等待或已收敛。</div>';
    return;
  }
  root.innerHTML = workers.map((worker) => `<div class="worker">
    <span class="owner">${esc(worker.owner)}</span>
    <span class="verb">${esc(worker.verb)}</span>
    <span class="target" title="${esc(worker.target)}">${esc(worker.target)}</span>
  </div>`).join("");
}

function renderTab(state) {
  const root = $("tab-content");
  if (activeTab === "results") {
    const vulnerabilities = state.vulnerabilities || [];
    const phenomena = (state.phenomena || []).slice(-40).reverse();
    root.innerHTML = `
      <h3>确认漏洞（${vulnerabilities.length}）</h3>
      ${vulnerabilities.length ? vulnerabilities.map((item) => findingHtml(item, false)).join("") : '<div class="empty">还没有确认漏洞。现象会保留在下面。</div>'}
      <h3 style="margin-top:18px">现象（最近 ${phenomena.length}）</h3>
      ${phenomena.length ? phenomena.map((item) => findingHtml(item, true)).join("") : '<div class="empty">还没有现象。</div>'}
    `;
  } else if (activeTab === "facts") {
    const facts = (state.facts || []).slice().reverse();
    root.innerHTML = facts.length ? `<div class="scroll"><table><thead><tr><th>状态</th><th>类别</th><th>标题</th><th>目标</th></tr></thead><tbody>
      ${facts.map((fact) => `<tr>
        <td><span class="sev ${esc(fact.status)}">${esc(fact.status)}</span></td>
        <td class="mono">${esc(fact.category)}</td>
        <td>${esc(fact.title)}</td>
        <td class="mono">${esc(fact.target || "-")}</td>
      </tr>`).join("")}
    </tbody></table></div>` : '<div class="empty">黑板还没有事实。</div>';
  } else if (activeTab === "intents") {
    const intents = (state.intents || []).slice().reverse();
    root.innerHTML = intents.length ? `<div class="scroll"><table><thead><tr><th>状态</th><th>维度</th><th>动作</th><th>Owner</th></tr></thead><tbody>
      ${intents.map((intent) => `<tr>
        <td class="mono">${esc(intent.status)}</td>
        <td class="mono">${esc(intent.dimension)}</td>
        <td class="mono">${esc(intent.verb)} ${esc(intent.target)}</td>
        <td class="mono">${esc(intent.owner || "-")}</td>
      </tr>`).join("")}
    </tbody></table></div>` : '<div class="empty">还没有方向。</div>';
  } else if (activeTab === "coverage") {
    const data = state.by_category || {};
    const entries = Object.entries(data).sort((a, b) => b[1] - a[1]);
    const max = Math.max(1, ...entries.map(([, value]) => value));
    root.innerHTML = entries.length ? entries.map(([key, value]) => `<div class="cov-row">
      <span class="mono">${esc(key)}</span>
      <div class="bar"><i style="width:${(value / max) * 100}%"></i></div>
      <b class="mono">${value}</b>
    </div>`).join("") : '<div class="empty">还没有覆盖数据。</div>';
  } else if (activeTab === "report") {
    const path = state.report_path;
    if (!path) {
      root.innerHTML = '<div class="empty">扫描完成后可以在这里查看/下载报告。</div>';
    } else {
      root.innerHTML = `<div class="actions" style="margin-top:0">
        <a class="button" href="/api/report" target="_blank" rel="noreferrer">打开 JSON 报告</a>
        <button id="load-markdown">加载 Markdown</button>
      </div><pre class="report" id="report-preview">报告路径：${esc(path)}</pre>`;
      $("load-markdown").onclick = async () => {
        try {
          const data = await api("/api/report/markdown");
          $("report-preview").textContent = data.markdown || "(空)";
        } catch (error) {
          $("report-preview").textContent = error.message;
        }
      };
    }
  }
}

function findingHtml(item, phenomenon) {
  const severity = item.severity || "info";
  const target = item.target || (item.evidence && item.evidence[0]?.target) || "";
  const detail = item.detail || "";
  return `<div class="finding ${phenomenon ? "phenomenon" : ""}">
    <div class="title"><span class="sev ${esc(severity)}">${esc(severity)}</span>${esc(item.title || "")}</div>
    <div class="meta">${esc(item.category || "")} · ${esc(target || "-")}</div>
    <div class="detail">${esc(detail)}</div>
  </div>`;
}

function splitList(value) {
  return String(value || "")
    .split(/[\s,;]+/)
    .map((item) => item.trim())
    .filter(Boolean);
}

function splitLines(value) {
  return String(value || "")
    .split(/\r?\n/)
    .map((item) => item.trim())
    .filter(Boolean);
}

function parsePorts(value) {
  const ports = [];
  for (const token of splitList(value)) {
    const range = token.match(/^(\d+)\s*-\s*(\d+)$/);
    if (range) {
      const start = Number(range[1]);
      const end = Number(range[2]);
      if (start <= end && end - start <= 1000) {
        for (let port = start; port <= end; port += 1) ports.push(port);
      }
      continue;
    }
    if (/^\d+$/.test(token)) {
      const port = Number(token);
      if (port > 0 && port <= 65535) ports.push(port);
    }
  }
  return [...new Set(ports)];
}

function parseHosts(value) {
  const hosts = [];
  for (const token of splitList(value)) {
    let host = token.toLowerCase().replace(/^[a-z]+:\/\//, "");
    host = host.split("/")[0];
    host = host.replace(/:\d+$/, "").replace(/^\[|\]$/g, "");
    if (host && !hosts.includes(host)) hosts.push(host);
  }
  return hosts;
}

function parseScopeJsonOptional() {
  const raw = $("scope-json").value.trim();
  if (!raw) return {};
  const scope = JSON.parse(raw);
  if (!scope || typeof scope !== "object" || Array.isArray(scope)) {
    throw new Error("高级 JSON 必须是对象");
  }
  return scope;
}

function scopeFromForm() {
  const base = parseScopeJsonOptional();
  const hosts = parseHosts($("scope-hosts").value);
  const ports = parsePorts($("scope-ports").value);
  if (!hosts.length) throw new Error("允许主机不能为空");
  if (!ports.length) throw new Error("允许端口不能为空");
  const schemes = splitList($("scope-schemes").value).map((item) => item.toLowerCase());
  const methods = splitList($("scope-methods").value).map((item) => item.toUpperCase());
  const maxRequests = Number($("scope-max-requests").value);
  const rate = Number($("scope-rate").value);
  return {
    ...base,
    engagement: $("scope-engagement").value.trim() || base.engagement || "",
    authorized_by: $("scope-authorized").value.trim() || base.authorized_by || "",
    allow_hosts: hosts,
    allow_ports: ports,
    allow_schemes: schemes.length ? schemes : ["http", "https"],
    allow_private_ranges: $("scope-private").checked,
    scan_ports: parsePorts($("scope-scan-ports").value),
    max_requests: Number.isFinite(maxRequests) && maxRequests > 0 ? maxRequests : 800,
    rate_per_host_rps: Number.isFinite(rate) && rate > 0 ? rate : 5,
    methods: methods.length ? methods : ["GET", "HEAD", "POST", "OPTIONS"],
    deny_path_regex: splitLines($("scope-deny").value),
  };
}

function fillScopeFields(scope) {
  $("scope-authorized").value = scope.authorized_by || "";
  $("scope-engagement").value = scope.engagement || "";
  $("scope-hosts").value = (scope.allow_hosts || []).join(", ");
  $("scope-ports").value = (scope.allow_ports || []).join(", ");
  $("scope-schemes").value = (scope.allow_schemes || ["http", "https"]).join(", ");
  $("scope-methods").value = (scope.methods || []).join(", ");
  $("scope-max-requests").value = scope.max_requests ?? 800;
  $("scope-rate").value = scope.rate_per_host_rps ?? 5;
  $("scope-scan-ports").value = (scope.scan_ports || []).join(", ");
  $("scope-private").checked = scope.allow_private_ranges !== false;
  $("scope-deny").value = (scope.deny_path_regex || []).join("\n");
  $("scope-json").value = JSON.stringify(scope, null, 2);
}

async function loadScope() {
  $("scope-error").textContent = "";
  const path = $("scope").value.trim() || "config/scope.json";
  try {
    const data = await api(`/api/scope?path=${encodeURIComponent(path)}`);
    fillScopeFields(data.scope || {});
  } catch (error) {
    $("scope-error").textContent = error.message;
  }
}

function applyJson() {
  $("scope-error").textContent = "";
  try {
    fillScopeFields(parseScopeJsonOptional());
  } catch (error) {
    $("scope-error").textContent = error.message;
  }
}

function refreshJson() {
  $("scope-error").textContent = "";
  try {
    $("scope-json").value = JSON.stringify(scopeFromForm(), null, 2);
  } catch (error) {
    $("scope-error").textContent = error.message;
  }
}

function syncTarget() {
  $("scope-error").textContent = "";
  try {
    const url = new URL($("target").value.trim());
    const scheme = url.protocol.replace(":", "").toLowerCase();
    const host = url.hostname;
    const port = Number(url.port || (scheme === "https" ? 443 : 80));
    const hosts = parseHosts($("scope-hosts").value);
    const ports = parsePorts($("scope-ports").value);
    const schemes = splitList($("scope-schemes").value).map((item) => item.toLowerCase());
    if (host && !hosts.includes(host.toLowerCase())) hosts.push(host.toLowerCase());
    if (port && !ports.includes(port)) ports.push(port);
    if (scheme && !schemes.includes(scheme)) schemes.push(scheme);
    $("scope-hosts").value = hosts.join(", ");
    $("scope-ports").value = ports.join(", ");
    $("scope-schemes").value = schemes.join(", ");
    refreshJson();
  } catch (error) {
    $("scope-error").textContent = `目标 URL 解析失败：${error.message}`;
  }
}

async function startScan() {
  $("form-error").textContent = "";
  $("scope-error").textContent = "";
  let scopeConfig;
  try {
    scopeConfig = scopeFromForm();
  } catch (error) {
    $("scope-error").textContent = error.message;
    return;
  }
  let identityConfig = null;
  const identityRaw = $("identity-json").value.trim();
  if (identityRaw) {
    try {
      identityConfig = JSON.parse(identityRaw);
    } catch (error) {
      $("scope-error").textContent = `身份 JSON 不合法：${error.message}`;
      return;
    }
  }
  const payload = {
    target: $("target").value.trim(),
    scope_path: $("scope").value.trim(),
    scope_config: scopeConfig,
    identity_config: identityConfig,
    gear: $("gear").value,
    workers: Number($("workers").value || 1),
    rounds: Number($("rounds").value || 60),
    planner: $("planner").value,
    identities_path: $("identities").value.trim(),
  };
  try {
    const result = await api("/api/run", { method: "POST", body: JSON.stringify(payload) });
    if (result.state) render(result.state);
    await refresh();
  } catch (error) {
    $("form-error").textContent = error.message;
  }
}

async function stopScan() {
  try {
    await api("/api/stop", { method: "POST" });
    await refresh();
  } catch (error) {
    $("form-error").textContent = error.message;
  }
}

document.querySelectorAll(".tab").forEach((tab) => {
  tab.addEventListener("click", () => {
    activeTab = tab.dataset.tab;
    document.querySelectorAll(".tab").forEach((item) => item.classList.toggle("active", item === tab));
    if (lastState) renderTab(lastState);
  });
});
$("start").addEventListener("click", startScan);
$("stop").addEventListener("click", stopScan);
$("load-scope").addEventListener("click", loadScope);
$("sync-target").addEventListener("click", syncTarget);
$("apply-json").addEventListener("click", applyJson);
$("refresh-json").addEventListener("click", refreshJson);

refresh();
loadScope();
setInterval(refresh, 1500);
