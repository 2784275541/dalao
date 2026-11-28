# 大佬

面向 Web 黑盒的自动化漏洞挖掘 Agent。架构照着《框架说明》里的参考架构复刻：

> 黑板 + 单写者调度器 + 无状态 Worker + 八层确定性质量门 + Reason / Metacog 双 Agent 正交

## 命名约定

| 层 | 名称 |
|---|---|
| 项目展示名 / 文档 / Web / 报告 | 大佬 |
| Python 包 / import / CLI | `dalao` |
| 中文启动器（Windows） | `大佬.cmd` → `python -m dalao` |
| ASCII 启动器（Windows，源码目录） | `dalao.cmd` → `python -m dalao` |
| 运行时数据目录 | `.dalao/` |
| 环境变量前缀 | `DALAO_` |

这样品牌叫「大佬」，但包名、命令、CI、Docker 都保持 ASCII，避免中文标识符带来的兼容性问题。

与文档唯一的差异是把「客户端灰盒」换成「Web 黑盒」：攻击面维度、工具链、探测逻辑按 Web 场景重写，其余设计不改。

**使用前提**：只对 `config/scope.json` 里显式声明的目标运行。没有 scope 文件或目标越界，程序拒绝发出请求，并把这次拒绝写进审计日志。

> 从零到一的完整导读（架构、能力、优势与不足）：`docs/大佬-项目完整说明.md`

---

## 一、复刻对照表

| 文档里的设计 | 本项目落点 | 状态 |
| --- | --- | --- |
| Fact / Intent / Hint 三类原语 | `dalao/models.py` | ✅ |
| 租约 + 心跳 + 超时抢占 | `dalao/store.py` | ✅ |
| 只有调度器能写黑板 | `dalao/scheduler/api.py` | ✅ |
| 调度器不直接连数据库 | 业务层只调 `BlackboardStore` 方法 | ✅ |
| Guardian 八层质量门 | `dalao/guardian.py` | ✅ |
| 十维攻击面模型 | `dalao/surfaces.py`（已换成 Web 语义） | ✅ |
| Action 四元组 schema（缺字段即丢弃） | `dalao/models.py::Action` | ✅ |
| Metacog 与 Reason 共享租约锁 | 统一 `claim` / `heartbeat` / `release` | ✅ |
| 崩溃后重启恢复进度 | SQLite 落盘 + 无状态 Worker | ✅ |
| Worker 之间不直接通信 | Worker 只拿 HTTP 客户端（`dalao/worker/client.py`） | ✅ |
| Reason 收敛 / Metacog 发散 | `dalao/agents.py` | ✅ |
| Metacog 五种正交策略 | `dalao/agents.py`（实现假设 / 跨维度 / 单点变体 / 完整性质疑 / 业务价值） | ✅ |
| 降级不删除、可重新验证升级 | `/api/facts/{id}/reverify` | ✅ |
| 审计与授权边界 | `dalao/egress.py` | ✅ |

✅ = 已实现并有测试；🚧 = 下一阶段。

---

## 二、目录

```
.
├── dalao/
│   ├── models.py         # Fact / Intent / Hint / Action 四元组
│   ├── guardian.py       # 八层确定性质量门
│   ├── egress.py         # EgressGuard：scope / 限速 / 预算 / 审计 / 脱敏
│   ├── external.py       # 外部 CLI 适配（nmap / nuclei 的 argv 与解析）
│   ├── registry.py       # 工具注册表（插件自动发现）
│   ├── surfaces.py       # 十维攻击面（Web 版，seeds 可直接执行）
│   ├── store.py          # 黑板存储（SQLite，单写者）
│   ├── scheduler/api.py  # 黑板 HTTP API
│   ├── tools/            # 工具插件：web / js / authz / nmap / nuclei / dirb / params / chain / browser
│   ├── checks/           # 检查插件：reflect / sqli / traversal / ssrf / forms / jsonbody / dom_sinks / cookies / components / jwt / jwt_secret / sensitive_files / admin_panel / pii_exposure
│   ├── rules/            # manifest.json 规则索引 + README（统一清单/包/开关）
│   ├── rulebook.py       # 规则目录、校验、运行时策略
│   ├── gear.py           # 工作挡位：standard / strong / custom
│   ├── oob.py            # OOB HTTP 回连
│   ├── browser_runtime.py# Playwright 浏览器运行时
│   ├── rawhttp.py        # 原始 HTTP / 请求走私 / WebSocket
│   ├── authflow.py       # 多步登录流程
│   ├── probes.py         # 上传 / 竞态 harness
│   ├── jsanalysis.py     # JS 端点/taint/密钥/source map
│   ├── coverage_matrix.py# 30 类漏洞覆盖矩阵
│   ├── replay.py         # 证据回放
│   ├── remote_worker.py  # 远程 Worker（连接独立 Scheduler）
│   ├── webui.py          # Web 前端后端：RunManager / 状态 API
│   ├── web/              # 原生 HTML/CSS/JS（无构建步骤）
│   ├── worker/
│   │   ├── client.py     # 只走 HTTP 的黑板客户端
│   │   ├── tools.py      # 共享原语 + execute() 路由（不含具体工具实现）
│   │   └── runtime.py    # 无状态 OODA 循环 + 租约心跳
│   ├── agents.py         # Reason（收敛）+ Metacog（发散五策略）
│   ├── orchestrator.py   # 一次完整挖掘的编排
│   ├── report.py         # JSON / Markdown 报告
│   ├── lab.py            # 本地靶场（故意脆弱，仅 127.0.0.1）
│   ├── selftest.py       # 离线自检（28 项）
│   └── cli.py            # 十二个子命令，含 identity / tools / doctor / hint / model
├── scripts/
│   ├── verify.py         # 离线端到端验证（不占端口、不联网）
│   ├── verify_llm.py     # 用假模型端点验证模型规划链路
│   ├── verify_hints.py   # 验证 steer / deny / stop
│   ├── verify_nuclei.py  # 验证模板扫描接入
│   ├── verify_registry.py# 验证插件自动注册与隔离
│   ├── verify_identity.py# E1：整行粘贴 + 会话过期检测
│   ├── verify_meta.py    # E2：Fact.meta 白名单与快照信息量
│   ├── verify_authz.py   # 越权矩阵 + 归属证明链
│   ├── verify_analyst.py # 观察-反思 Agent（规则版 + 模型版）
│   ├── verify_rules.py   # 规则清单/包/开关/运行时禁用
│   ├── verify_workers.py # 多 Worker/挡位/tool_rps/并发预算
│   ├── verify_capabilities.py # OOB/浏览器/原始协议/登录/上传/竞态/JS/回放
│   ├── verify_web.py     # Web 首页/状态/启动/Scope 校验/报告/停止
│   └── build_docx.py     # Markdown → Word（零依赖）
├── docs/
│   ├── 项目全景说明.md    # 项目介绍 / 架构 / 不足 / 发展方向（同目录有 .docx 版本）
│   ├── 风险与合规.md      # 风险清单 / 边界规定 / 业务影响控制 / 审计与事故响应
│   └── cairn-review.md   # 与成熟项目 Cairn 的对照笔记
├── config/
│   ├── scope.example.json
│   └── settings.example.json
├── tests/                # pytest
├── bootstrap.bat         # Anaconda 环境一键引导（cmd）
└── requirements.txt
```

---

## 三、快速开始（Anaconda Prompt）

```bat
cd /d "C:\Users\lisa\Downloads\漏洞挖掘项目"

conda create -n dalao python=3.11 -y
conda activate dalao
pip install -r requirements.txt

python -m pytest -q          :: 单元测试
python -m dalao selftest    :: 内核自检（28 项）
```

也可以直接跑引导脚本（自动完成上面四步）：

```bat
bootstrap.bat
```

> Anaconda Prompt 本身就是 cmd 窗口，上面所有命令可以直接粘贴。
> 若在普通 cmd 里 `conda activate` 报 `CommandNotFoundError`，说明 conda 没初始化，
> 用开始菜单里的 Anaconda Prompt 打开即可。

启动调度器：

```bat
python -m dalao init
copy config\scope.example.json config\scope.json
python -m dalao serve --db .dalao\board.db
```

另开一个窗口验证接口：

```bat
curl http://127.0.0.1:8777/api/health
curl http://127.0.0.1:8777/api/schema
curl http://127.0.0.1:8777/api/state/coverage
```

注入一条「没有证据的漏洞声明」，看质量门是否把它降级成现象：

```bat
curl -X POST http://127.0.0.1:8777/api/facts ^
  -H "Content-Type: application/json" ^
  -d "{\"category\":\"entry\",\"title\":\"首页存在XSS\",\"detail\":\"访问首页观察到异常输出。\",\"severity\":\"high\",\"status\":\"vulnerability\"}"
```

预期：返回 `"status": "phenomenon"`、`"guardian_layer": 3`。

---

## 四、跑一次完整挖掘（本地靶场）

```bat
:: 窗口 A：启动靶场
conda activate dalao
cd /d "C:\Users\lisa\Downloads\漏洞挖掘项目"
python -m dalao lab --port 8000

:: 窗口 B：跑扫描
conda activate dalao
cd /d "C:\Users\lisa\Downloads\漏洞挖掘项目"
python -m dalao run --scope config\scope.json --target http://127.0.0.1:8000
```

预期输出：

```
== 结果 ==
  确认漏洞 : 10
  现象     : 100
  被质量门拒 : 0
  请求     : 165 次（越界拒绝 0）
  Markdown : .dalao\report.md
```

靶场里埋了十类问题：反射型 XSS、表单 POST XSS、报错型 SQL 注入、JSON body 注入、路径穿越、SSRF、`.env` / `.git/config` 泄露、未授权读用户、JWT 弱密钥。报告分「确认漏洞 / 现象 / 被拒」三块，每条漏洞都带原始请求与响应片段，并附 `meta`（Content-Type / 状态码 / 指纹头 / JSON 键）。

不联网也能验证整条链路（靶场与调度器都走 ASGI，不占端口）：

```bat
python scripts\verify.py
```

### 4.1 多身份（越权检测需要它）

没有身份就没有「A 能不能看 B 的东西」这个问题。凭证走独立文件，**不进 scope.json**。

**整行粘贴（推荐，E1）**：从 DevTools / Burp 直接复制一行，自动拆解写文件，不需要手编 JSON：

```bat
python -m dalao identity add --name userA --role low --value "Cookie: sid=sess-alice; theme=dark"
python -m dalao identity add --name admin --role high --value "Authorization: Bearer eyJ..."
python -m dalao identity list
```

也接受裸 cookie 串（`sid=abc; theme=dark`）、裸 JWT、`Set-Cookie:` 行（属性会被剔除）。值不会回显，文件已在 `.gitignore` 里。

**手工编辑（仍然支持）**：

```bat
copy examples\identities.example.json config\identities.json
```

```json
{
  "identities": [
    {"name": "userA", "role": "low",  "cookies": {"sid": "从浏览器复制的 sid"}},
    {"name": "userB", "role": "low",  "cookies": {"sid": "另一个账号的 sid"}},
    {"name": "admin", "role": "high", "headers": {"Authorization": "env:DALAO_ADMIN_TOKEN"}}
  ]
}
```

靶场里拿 cookie：

```bat
curl -i -X POST "http://127.0.0.1:8000/login?username=alice&password=alice123"
```

响应头里的 `Set-Cookie: sid=sess-...` 就是填进 `identities.json` 的值。

**会话过期检测（E1）**：任意响应返回 401、或 3xx 跳到登录页，该身份会被标成失效；报告顶部写「身份 userA 已失效」，越权检查落一条「鉴权对比未成立」而不是静默的「无差异」。开跑前也可以先验一次：

```bat
python -m dalao identity check --scope config\scope.json --target http://127.0.0.1:8000 --path /me
```

```
== 会话健康检查 http://127.0.0.1:8000/me ==
  userA        role=low   EXPIRED HTTP 401  会话已失效，请重新登录后更新身份文件
  userB        role=low   ALIVE   HTTP 200
```

配好之后跑 `run`，会多出三类判定：

| 判定 | 级别 | 条件 |
|---|---|---|
| 未授权访问敏感数据 | 漏洞 | 匿名拿到含 `email`/`phone` 等字段的结构化数据 |
| 两个低权身份返回相同内容 | 现象 | 匿名被拒，但 A、B 在同一资源上返回相同结构（IDOR） |
| 低权身份与高权身份内容一致 | 现象 | 特权路径匿名被拒，但低权能拿到和高权一样的内容 |

**边界**：身份只支持 `static`（人先登录，机器复用会话），不做自动登录；越权事件的常规判定到「现象」，要升级成漏洞走「A 创建 → A 回读 → B 读取」的归属链（`chain_enabled`，支持列表与对象 ID 两种模式）。会话过期已经能检测，但「过期前那一瞬间的对比」无法追溯。

**身份重复保护**：把 `scope.identity_probe_path` 配成目标「返回当前用户」的端点（如 `/api/me`），跑之前会先确认两个身份不是同一个会话；重复时只落一条「身份可能重复」，不会报假越权，`chain` 也会拒绝执行。

**归属证明长这样**：

```text
userA POST /records → 201 {"id":1}
userA GET  /records?id=1 → 200 {"id":1,"text":"dalao-xxxx","owner":"alice"}
userB GET  /records?id=1 → 200 {"id":1,"text":"dalao-xxxx","owner":"alice"}
```

三步证据 + 对象 ID + 匿名对照，报告里逐条可复核。

### 4.2 接模型（可选，默认关闭）

规划器默认是确定性的。换成模型只影响「提什么方向」，检查函数、Guardian、EgressGuard 全部不变。

```bat
set DALAO_LLM_BASE_URL=https://api.deepseek.com/v1
set DALAO_LLM_API_KEY=sk-...
set DALAO_LLM_MODEL=deepseek-chat

python -m dalao model
python -m dalao run --planner llm --scope config\scope.json --target http://127.0.0.1:8000
```

任何兼容 `POST /chat/completions` 的端点都行（DeepSeek / Qwen / vLLM / Ollama / 自建网关）。

模型输出必须满足四元组 + target 语法，缺字段或格式不对的方向会被**直接丢弃**；连续失败两次会自动降级回确定性规划器，报告里会标 `degraded: true`。

不配 key 也能验证接线：

```bat
python scripts\verify_llm.py
```

### 4.3 人工干预（运行中给方向 / 叫停 / 禁测）

`Hint` 是黑板上的人类通道。跑的时候直接在终端输入即可（终端下自动开启交互）：

```bat
python -m dalao run --scope config\scope.json --target http://127.0.0.1:8000

:: 运行时随时键入，回车生效：
::   看看 /admin/stats 有没有角色校验      ← 指引
::   deny:/upload                         ← 禁测
::   stop                                 ← 立即停
```

`serve` 模式下从另一个窗口投递：

```bat
python -m dalao hint --scheduler http://127.0.0.1:8777 "试试 /api/v2"
python -m dalao hint "deny:/upload"
python -m dalao hint "stop"
```

| 类型 | 语义 | 落地方式 |
|---|---|---|
| `steer` | 给方向 | 解析出路径就转成一条 `probe` 方向；解析不出就落一条事实留痕 |
| `deny` | 约束 | 加进运行时 denylist，工具层**发请求前**跳过，并记「人工禁测跳过」 |
| `stop` | 叫停 | 整个 run 收敛，报告标 `stopped: true` |

优先级：每轮开头先消化人工输入，**优先于 Reason / Metacog**。`deny` 的约束优先于任何规划器——包括模型。

限制：正在执行的那一条方向不会被打断，停止在下一轮生效（单条探测本身很短，通常几十毫秒到几秒）。

```bat
python scripts\verify_hints.py   :: 验证 steer / deny / stop 三种都生效
```

### 4.4 模板扫描（nuclei，默认关闭）

覆盖面的数量级只能靠生态，不靠自己写检查。nuclei 接进来是「广度」，我们负责「上下文和判定」。

```json
{
  "nuclei_enabled": true,
  "nuclei_severity": ["medium", "high", "critical"],
  "nuclei_tags": ["cve", "exposure"],
  "nuclei_exclude_tags": ["dos", "fuzz", "brute-force", "intrusive"],
  "nuclei_rate_limit": 50,
  "nuclei_budget": 300,
  "nuclei_verify": true,
  "nuclei_verify_limit": 10
}
```

开启后会自动排入一条 `nuclei:/` 方向，执行：

```
nuclei -u <target> -jsonl -silent -no-color -disable-update-check -no-interactsh \
       -rate-limit 50 -timeout 10 -severity medium,high,crl -tags cve,exposure
```

四条设计约束：

| 约束 | 原因 |
|---|---|
| **命中先复核，不直接采信** | 模板对上特征 ≠ 我们验证过。命中地址会交给本地检查器重打一遍：复现 → 升级为漏洞（用我们的标题和证据）；未复现 → 落现象并标注「本地检查未复现」 |
| `-no-interactsh` | 默认关闭带外回连，避免把流量打到第三方平台 |
| 按 `-tags` / `-severity` 裁剪 | 全量跑一个中等站点是数千到上万请求，会烧穿预算 |
| 块扣预算 | nuclei 自己的请求无法逐条审计，按 `nuclei_budget` 整块记账，审计里留一条 `EXTERNAL` |

二次验证的流程：

```
nuclei 报 "exposed .env" @ /.env
        ↓ scope 校验（越界就不复核）
inspect(ctx, "GET", "/.env")        ← 我们自己的检查器
        ↓
本地确认「敏感文件可未授权读取」      → 升级为漏洞，标题和证据都来自本地检查
本地没确认                            → 现象「模板命中: xxx（本地检查未复现）」
同一地址多个模板命中                  → 只复核一次，其余标「已复核过」
```

不装 nuclei 也能验证接线：

```bat
python scripts\verify_nuclei.py
```

**已知限制**：nuclei 是子进程，它跑起来之后的请求不经过 EgressGuard（和 nmap 一样），只能在启动前校验目标 URL 是否在 scope 内。

### 4.5.1 字典路径发现（默认关闭）

页面上没有链接的入口（`/hidden-admin`、`/.env.bak`）靠字典找。它**不是** ffuf 子进程，而是原生实现——每条请求都走 `ctx.request()`，scope / 限速 / 审计 / 身份全部生效。

```json
{
  "dirb_enabled": true,
  "dirb_dir": "wordlists",
  "dirb_lists": ["quickhits.txt", "common.txt"],
  "dirb_budget": 300
}
```

三个设计点：

| 点 | 做法 | 为什么 |
|---|---|---|
| **通配符基线** | 先请求随机路径记录指纹，命中和基线一致就丢弃 | 软 404 的站点会把整个字典判成「都存在」 |
| **游标分批** | 进度存 `.dalao/dirb-progress.json`，下次接着跑 | 7,600 条字典 vs 800 预算，一轮跑不完 |
| **按内容判定** | 命中后看 body 里的标记（`DB_PASSWORD`、`[core]`、`root:x:0`），不看状态码 | 200 不代表是敏感文件 |

```bat
python scripts\verify_discovery.py   :: 基线过滤 / 隐藏路径 / 敏感文件 / 游标
```

### 4.5.2 参数名发现（默认关闭）

给已发现的接口追加字典里的参数名，响应有变化的才继续打注入检查。

```json
{
  "params_enabled": true,
  "params_lists": ["params.txt"],
  "params_budget": 100
}
```

```
GET /search            ← 基线
GET /search?query=1    ← 响应变了 → 记为「发现有效参数: query」
                       → 立刻交给 reflect / sqli 检查
```

`params_budget` 只算探测请求；命中后触发的检查另算。游标落在 `.dalao/params-progress.json`。

### 4.5.3 JWT 弱密钥（默认开启，离线）

拿到 HS256 token 后，用字典**离线**重算签名，不发任何请求。

```json
{
  "jwt_secret_enabled": true,
  "jwt_secret_list": "jwt-secrets.txt",
  "jwt_secret_limit": 50000
}
```

命中即判 `JWT 使用弱密钥: HS256`（高危）：持有密钥就能签发任意 claim 的 token。
只对 `HS256/384/512` 有效，`RS256` 用不上。

### 4.5.4 供应链指纹（⑦ 维，默认开启）

从响应头、HTML、脚本名里识别组件与版本，和一张小的已知修复版本表比对：

```
[现象] 组件指纹: jQuery 1.12.4
[现象] 组件指纹: PHP 7.2.1                 ← 来自 X-Powered-By
[现象] 组件版本低于修复版本: jQuery 1.12.4 < 3.5.0
```

**只给现象**：版本低不等于可利用（补丁回移、配置缓解、代码未触发都可能让该 CVE 不成立），所以结论写「需人工确认」，不进漏洞区。

```bat
python scripts\verify_supply.py
```

### 4.5.5 DOM XSS 静态判定 + 浏览器渲染（可选）

静态：扫描内联脚本里「`location.hash` / `location.search` → `innerHTML` / `eval`」的直连，命中记现象。

```json
{ "browser_enabled": true }
```

开了 `browser_enabled` 走 `browser:` 工具：装了 playwright 就渲染取 DOM，**没装就明确落一条「未安装 playwright」**，不假装跑过。

### 4.5.6 多步链：A 写入、B 读取

把「水平越权」从现象升级为漏洞的唯一办法——用 A 造带标记的记录，B 去读，读到了就有归属证明。

```json
{ "chain_enabled": true, "chain_paths": ["/notes"] }
```

```bat
python scripts\verify_stage3.py
```

### 4.5.7 出口代理

```json
{ "proxy_url": "http://127.0.0.1:8080" }
```

所有请求经代理出去。注意：只保证流量走代理，**不保证代理拦截**；nmap / nuclei 是子进程，不走这个代理。

### 4.5 加一个新工具（不改核心文件）

工具是插件，放在 `dalao/tools/`。**新建一个文件就完成注册**，不需要碰 `worker/tools.py`。

```python
# dalao/tools/ffuf.py
from ..registry import ToolSpec
from ..external import run_tool, tool_available


async def run(ctx, target: str, verb: str):
    path = target.split(":", 1)[1].strip() or "/"
    url = ctx.url(path)
    if not tool_available("ffuf"):
        return [], "ffuf 未安装"          # 落地由核心补一条「未执行」事实
    argv = ["ffuf", "-u", f"{url}/FUZZ", "-w", "dict.txt", "-mc", "200,301,403"]
    result = await run_tool(argv, timeout=120)
    facts = [...]                          # 你的解析结果
    return facts, f"ffuf 扫描 {url}"


TOOL = ToolSpec(
    name="ffuf",
    run=run,
    prefixes=("ffuf:",),
    tier="intrusive",
    requires="ffuf",
    description="目录/参数爆破",
)
```

然后：

```bat
python -m dalao tools
```

```
已注册工具: 6
  ffuf       tier=intrusive  路由=ffuf:          需 ffuf
             目录/参数爆破
  ...
```

三条约束：

| 约束 | 说明 |
|---|---|
| **发请求必须走 `ctx.request()`** | 这样 scope / 限速 / 审计 / 身份自动生效 |
| **起子进程必须自己校验边界** | 照 `nmap.py` / `nuclei.py` 抄：启动前 `scope.check()`，argv 由代码拼，不用 shell |
| **`tier` 要如实标** | `passive` / `safe` / `intrusive`；`scope.max_tier` 收紧到 `safe` 时 intrusive 工具整体禁用 |

坏插件只停用它自己：加载失败会记进 `registry.errors`，其它工具照常工作。

```bat
python scripts\verify_registry.py   :: 验证自动注册、坏插件隔离、强度档
```

### 4.6 加一个新检查（同样不改核心）

参数级检查放在 `dalao/checks/`，结构一样：新建文件即注册。

```python
# dalao/checks/ssti.py
from ..checks import CheckSpec
from ..models import FactCategory, FactStatus, Severity
from ..worker.tools import _fact, with_param


def applies(name: str) -> bool:          # 哪些参数值得测
    return name.lower() in ("q", "name", "template")


async def run(ctx, url: str, name: str):
    result = await ctx.request("GET", with_param(url, name, "{{7*7}}"))
    if "49" not in result.text:
        return []
    return [_fact(ctx, FactCategory.PARSER, f"SSTI: {name} 参数", "...",
                  Severity.HIGH, FactStatus.VULNERABILITY,
                  action=f"注入 {{{{7*7}}}} 到 {name}", target=url,
                  observed="表达式被求值，响应出现 49")]


CHECK = CheckSpec(name="ssti", run=run, applies=applies, order=50,
                  description="模板注入（表达式求值）")
```

`order` 决定同一参数上的执行顺序，现有四个是 10/20/30/40。

```bat
python -m dalao tools
:: 已注册工具: 5
:: 已注册检查: 15   ← 新检查出现
```

检查只发一次请求、只做一次判定，**不要把它做成工具**；只有需要起进程或发一批请求的，才放进 `dalao/tools/`。

---

## 五、核心设计

### 5.1 黑板三原语与闭环

```
Fact（观察到的事实） --衍生--> Intent（待验证方向）
        ^                              |
        |                              v
        +---- 执行产生新 Fact <---- Worker 认领 / 租约心跳
```

- **Fact**：带 `category / severity / evidence / guardian_*`，`status` 只有三种（现象 / 漏洞 / 被拒）。
- **Intent**：携带 `Action` 四元组，`claim` 后才有 `owner`，`lease_until` 到期自动回到 `open`。
- **Hint**：人类介入的唯一通道，`kind` 允许 `steer` / `deny` / `stop`。

### 5.2 Guardian 八层（代码卡质量，不靠 prompt）

| 层 | 检查 | 处理 |
| --- | --- | --- |
| ① | 垃圾洞关键词（34 条） | 降级 |
| ② | 自我声明未验证 / `requires_host` | 降级 |
| ③ | 缺少「我做了 X，观察到 Y」谓词 | 降级 |
| ④ | 投机措辞（可能 / 疑似 / might） | 拒绝 |
| ⑤ | 「任意 X 都能 Y」但前提未发生 | 降级 |
| ⑥ | 描述 < 30 字 | 拒绝 |
| ⑦ | 漏洞声明缺少证据路径 | 降级 |
| ⑧ | 全部通过 | 接受 |

只有 `status = vulnerability` 的提交才过门；纯现象如实记录。被降级的保留在黑板上，可通过 `/api/facts/{id}/reverify` 补证据后重新升级。

### 5.3 十维攻击面（Web 语义）

| # | 维度 | FactCategory |
| --- | --- | --- |
| ① | 入口与路由 | `entry` |
| ② | 暴露服务与端口 | `service` |
| ③ | 越权路径 | `authz` |
| ④ | 文件与路径 | `file_trust` |
| ⑤ | 前端与浏览器层 | `client_sink` |
| ⑥ | 协议与解析器 | `parser` |
| ⑦ | 供应链与组件 | `supply` |
| ⑧ | 凭证与会话 | `credential` |
| ⑨ | 数据暴露与隐私 | `data_exposure` |
| ⑩ | 业务逻辑与生命周期 | `lifecycle` |

覆盖率接口会告诉 Worker 还差哪几维没碰过——这是「负样本不可观测」问题的工程解。

### 5.4 EgressGuard（唯一的出站通道）

所有工具都不允许自己建 httpx client，必须走 `Egress`。它依次做：

1. **方法白名单** → 越界方法直接抛 `OutOfScope`
2. **scope 判定**：scheme / host（支持 `*.example.com`）/ port / `deny_path_regex` / 内网地址 / 云元数据地址
3. **全局预算**：`max_requests` 用完抛 `BudgetExhausted`
4. **按 host 限速**：默认 5 rps
5. **审计**：每条请求落 `audit.jsonl`，`token / cookie / password / jwt` 等字段打码

被拒绝的请求同样记审计（`"denied": true`），这样「Agent 试图越界」这件事本身是可观测的。

### 5.5 外部工具（nmap 等）的边界怎么补

nmap 是子进程，**不经过 EgressGuard** —— 它自己开 socket，httpx 那层管不到。
所以 `dalao/external.py` 在进程边界上重建同等的三条规则：

1. **argv 由代码拼装**：`create_subprocess_exec` 直接 exec，没有 `shell=True`，不接受任何拼接进来的字符串
2. **目标先过 `Scope.check_host_port()`**：host 在 `allow_hosts`、端口在 `scan_ports`、内网地址需 `allow_private_ranges`；任一条不满足就不启动进程
3. **`scan_ports` 默认空** —— 外部扫描能力默认关闭，必须在 scope 里显式开

```json
"scan_ports": [8000]
```

调用路径：

```
seed "scan:auto" → execute() 识别 scan: 前缀 → port_scan()
  → nmap_scan()（scope 校验）→ build_nmap_argv() → 子进程 → parse_nmap_xml()
```

输出用 `-oX -` 直接拿 XML，只取 `open` 状态端口，不抓文本。
nmap 没装时不会假装扫过，而是写一条「端口扫描未执行」的现象。

要加 nuclei / ffuf / whatweb，照抄这一份：一个 `build_xxx_argv()` + 一个 `parse_xxx_output()`，
边界校验复用 `check_host_port()`。

### 5.6 黑板信息量（`Fact.meta`）

一条事实不再只有「状态码 + 长度 + 一句话」。`_fact()` 在收口处补一层结构化摘要：

```json
{
  "status": 200,
  "length": 1240,
  "content_type": "application/json",
  "headers": {"Server": "nginx", "X-Powered-By": "PHP/7.2.1", "Set-Cookie": "sid"},
  "json_keys": ["data", "id", "email"]
}
```

四条约束：

| 约束 | 做法 |
|---|---|
| 只留白名单字段 | `dalao/meta.py::sanitize_meta()` 只保留 `status/length/content_type/headers/json_keys` |
| 头只留指纹 | `headers` 只收 `Server` / `X-Powered-By`；`Set-Cookie` 只留 cookie 名，值丢弃 |
| JSON 只给键 | 响应体原文永远不进黑板；键名用来判断接口结构 |
| 别乱挂 meta | 只有事实的 target 就是最近一次请求的 URL 时才自动填充，避免「未执行」的事实带上别人的状态码 |

模型快照里每条现象下面会多一行 `meta: 指纹 Server=nginx；JSON 键 id,email；ct=application/json`，报告里也有同样的一行（E2）。

```bat
python scripts\verify_meta.py
```

### 5.7 观察-反思 Agent（Analyst，默认关闭）

Reason 收敛、Metacog 发散，Analyst 负责**综合事实找缺口**：读负样本、覆盖、身份健康、参数发现，产出「观察: ...」现象和 1–2 条带来源的方向。

```json
{
  "analyst_enabled": true,
  "analyst_interval": 20
}
```

- 只读事实，不发请求、不写漏洞；方向必须过四元组 + target 语法
- 规则覆盖：无 authz、特权/PII 入口、chain 未覆盖、弱证据、JSON params 缺口、负样本聚集、预算
- 每 20 轮或完全空转时跑；最多 3 次、每次 2 条方向
- `--planner llm` 时自动用模型版，独立上下文，观察必须有来源 fact id；失败降级规则版
- 报告看 `run.analyst`：`calls / degraded / observations / intents`

```bat
python scripts\verify_analyst.py
```

### 5.8 规则库统一管理

检查仍然是 `dalao/checks/*.py` 插件，但所有规则在 `dalao/rules/manifest.json` 有唯一索引（ID / 默认开关 / 包）：

```bat
python -m dalao rules list
python -m dalao rules show xss_reflect
python -m dalao rules validate
python -m dalao rules disable sqli_error
```

`scope.json` 可按 ID 或包收窄：

```json
{
  "rules_enabled": ["injection", "auth"],
  "rules_disabled": ["components"]
}
```

- 加规则：新建 `checks/xxx.py` + manifest 一条 + pack 成员；
- 删/禁用：删文件与条目，或 `rules disable <id>`；
- `validate` 检查重复 ID、悬空清单、未登记实现、pack 不一致、缺 test；
- 报告 `rules.enabled/disabled` 记录本次实际启用的规则。

### 5.9 多 Worker 与工作挡位

```bat
python -m dalao run --scope config/scope.json --target http://127.0.0.1:8000 --gear strong
python -m dalao run --scope config/scope.json --target http://127.0.0.1:8000 --workers 3
```

| 挡位 | Worker | 速率/预算 | 说明 |
|---|---|---|---|
| `standard` | `scope.workers`（默认 1） | scope 原值 | 保守，基线不变 |
| `strong` | ≥3 | ≥10 rps / ≥2000 | 提高并发与预算，不放宽边界 |
| `custom` | 显式 | 显式 | 精确控制用 |

- 多 Worker 共享 Egress、deny 列表与预算锁；每个 Worker 独立 ToolContext；
- `scope.tool_rps` 按 Egress tag 限速（`inspect/xss/sqli/authz/dirb/params`）；
- 外部工具用 `nuclei_rate_limit` / `nmap_max_rate`；
- strong 不自动打开能力，也不改 `allow_hosts` / `deny_path_regex` / 方法白名单。

### 5.10 架构能力层

```bat
:: OOB 回连（盲 SSRF/XXE）
python -m dalao oob --host 0.0.0.0 --port 9999 --base-url http://10.0.0.5:9999

:: 登录流程 -> 身份文件
python -m dalao authflow --scope config/scope.json --flows config/auth-flows.json \
  --name alice --base-url http://127.0.0.1:8000 --out config/identities.json

:: 覆盖矩阵 / 证据回放 / 远程 Worker
python -m dalao coverage
python -m dalao replay --scope config/scope.json --report .dalao/report.json
python -m dalao worker --scheduler http://127.0.0.1:8777 \
  --target http://127.0.0.1:8000 --scope config/scope.json --owner remote-1
```

| 能力 | 用法 |
|---|---|
| 浏览器 | `browser:/path`（需 `browser_enabled=true` + Playwright） |
| 原始 HTTP | `raw:/path` / `smuggle:/path` / `ws:/path` |
| 上传/竞态 | `upload:/path` / `race:/path` |
| JS 分析 | `js:extract` + `js_analysis_enabled=true` |
| 自适应限速 | `adaptive_rate=true` |

- OOB 默认关闭；`oob_enabled=true` + `oob_base_url` 后 SSRF 优先走回连；
- 浏览器/原始协议/上传/竞态只落现象，确认仍需业务语义；
- 覆盖矩阵按 30 类漏洞统计，不把「检查数量」当覆盖；
- 新能力不改变默认基线：`verify.py` 仍是 10/100/165。

### 5.11 可视化 Web 前端

```bat
python -m dalao web --host 127.0.0.1 --port 8788
```

打开 `http://127.0.0.1:8788/`：

> 界面预览：`docs/web-ui.png`

- 表单：目标（必填）、挡位、Worker、轮数、planner；Scope 文件和身份路径收进“高级 / 文件路径（可选）”；
- **Scope 表单**：只有“允许主机”和“允许端口”必填；授权方、Engagement、协议、方法、预算、速率、端口扫描、deny 都是可选；
- 主机/端口支持逗号/空格/换行，端口支持 `8000-8005`；
- **从目标补全**：自动把目标 host/port/scheme 加进 Scope；
- **高级 JSON**：只放表单覆盖不到的字段；启动时写入生成文件，不回写 `config/scope.json`；
- **身份 JSON（可选）**：在页面里粘贴身份 JSON，启动时写入生成文件；
- KPI：阶段、请求/预算、LLM token、漏洞/现象、时长；
- Agent 状态：Reason / Metacog / Analyst；
- 当前工作：Worker 正在执行的 verb + target；
- 成果/现象、黑板事实、方向、覆盖、报告。

说明：

- 单实例运行，重复启动返回 409；
- 默认只监听 `127.0.0.1`，无鉴权，不要直接暴露公网；
- token 统计 LLM 的 prompt/completion/total；heuristic 为 0；
- Web 内 Scope 只写 `.dalao/web/scope.generated.json`，非法 Scope 会返回 400；
- 仍走 `run_scan`，scope/Egress/Guardian 全部生效。

---

## 六、当前状态

**第一轮（已完成）**：内核 —— 模型、存储、调度器、质量门、边界、CLI、单元测试。

**第二轮（已完成）**：Worker OODA、探测工具、Reason / Metacog、报告渲染、本地靶场、端到端验证、nmap 适配。

实测（离线靶场，连续两次结果一致）：165 次请求，十维覆盖 10/10，确认漏洞 10 条 / 现象 100 条，越界拒绝 0，第 60 轮收敛；自检 28 项全过。

**第三轮（已完成）**：阶段三 —— DOM XSS 静态判定、浏览器渲染分支（可选）、多步链 A 写 B 读、出口代理接线。

**第四轮（本轮完成）**：E 组易用性 —— 整行粘贴写身份 + 会话过期检测（E1）、`Fact.meta` 结构化摘要（E2）。

**第五轮（2026-11-24 完成）**：越权增强 —— 身份重复识别、对象 ID 证据、A 写→回读→B 读归属链、报告复核步骤。

**第六轮（2026-11-24 完成）**：观察-反思 Agent —— 规则版 + LLM 版，默认关闭；空转/周期触发，只补观察与方向。

**第七轮（2026-11-24 完成）**：规则库统一管理 —— manifest + 包 + 策略 + CLI；内联规则收口，检查 11 → 14。

**第八轮（2026-11-24 完成）**：多 Worker + 工作挡位 —— 默认 standard/1 Worker，strong 3 Worker/高预算；`tool_rps` 工具级限速。

**第九轮（2026-11-24 完成）**：架构能力层 —— OOB、浏览器、原始 HTTP/WS、登录流、上传/竞态、JS 分析、自适应、回放、覆盖矩阵、远程 Worker。

**第十轮（2026-11-24 完成）**：可视化 Web 前端 —— 挡位、Worker、planner、token、Agent/Worker 状态、成果与黑板可视化。

**下一步（未做）**：证据自动重放、跨维度组合的优先级排序、按成本-收益调度预算。

## 七、已知限制

- **不做 DNS 重绑定防护**：`scope` 按 URL 里的 host 判定，域名解析后指向内网仍可能绕过。生产使用需要加「解析后 IP 再校验 + 连接钉 IP」。
- **不执行页面 JS**：前端 sink 靠静态解析，不是真浏览器，DOM XSS 只能给现象。
- **XSS 只认 HTML 上下文**：回显在 JSON / 纯文本里的参数会被降级成现象。这是刻意保守：宁可漏报，不误报。
- **nmap 未安装时只记现象**：`scan_ports` 为空、或 nmap 不在 PATH，端口扫描不会执行，黑板上留一条「端口扫描未执行」，不会假装扫过。
- **无 LLM 依赖**：Reason / Metacog 目前是确定性实现，接真模型时替换决策函数即可，黑板协议不动。
- **调度器无鉴权**：默认只绑 `127.0.0.1`，不要暴露到公网。

---

## 八、授权声明

本项目的扫描能力只在 `config/scope.json` 声明的范围内生效，越界请求会被拒绝并记录。使用前请确认：

1. 你对该目标有书面授权；
2. `scope.json` 的 `authorized_by` 填的是真实授权凭据；
3. `deny_path_regex` 覆盖了会造成业务副作用的路径（注销、删除账户、关停）。

风险模型、边界实现、业务影响控制、残余风险与事故响应的完整说明见 [`docs/风险与合规.md`](docs/风险与合规.md)。
