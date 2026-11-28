# Cairn 对照笔记

读的是 `reference/Cairn-main`，即 大佬 那篇文章致谢里提到的参考项目（ChainReactors / 腾讯云黑客松 AI 渗透赛第二届第 3 名，54/54 全解）。

**许可证：AGPLv3 + 商业双授权。** 所以这份笔记只记**思路**，不拷代码。要复用它的实现，本项目也得按 AGPL 开源，或者去找作者拿商业授权。

---

## 一、它到底是什么

一句话：**它不定义任何角色和流程，只定义「起点 + 终点 + 一张可增长的图」，然后不停地在未知状态空间里找路。**

- `Project{origin, goal}` 是问题的两端
- `Fact` 是已确认的踏脚石，`Intent` 是下一步的方向，`Hint` 是人插话
- 三种任务：`bootstrap`（开局直接试一把）/ `reason`（看全图，判断到没到终点、下一步提什么）/ `explore`（认领一个 Intent 去执行）
- Worker = **外部 agent CLI**（claude code / codex / pi），跑在 Kali 容器里

一个关键自述（README 原文）：**"Zero MCP tools, zero RAG, zero predefined agent roles."** 能力不来自工具注册表，来自容器环境 + 两个提示词 + 模型本身。

## 二、架构对照

| 维度 | Cairn | 大佬（本项目） |
|---|---|---|
| 协调方式 | Server 存图 + Dispatcher 调度 + 容器 Worker | 调度器（HTTP）+ 无状态 Worker |
| 单写者 | Dispatcher 是协议唯一写者 | 调度器是黑板唯一写者 ✅ 一致 |
| Worker 是什么 | 外部 agent CLI，凭 shell 自由发挥 | Python 进程 + 固定检查集 |
| 能力来源 | 容器镜像 + AGENTS.md + skills | 代码里的检查函数 |
| 是否用模型 | 完全依赖（没有模型就跑不动） | 完全不依赖（模型可选） |
| 质量门 | 无（description 非空即可） | Guardian 八层 |
| 去重 | 无（靠提示词"avoid duplication"） | 代码去重（动作+维度） |
| 边界控制 | 无（容器 `network_mode: host`） | EgressGuard + scope + scan_ports |
| 意图与事实的关系 | Intent 必须 `from: [fact_id]`，显式边 | `parent_fact` 字段存在但**没填、没校验** |
| 超时处理 | 主超时 + `conclude_timeout` 收尾阶段 | 直接判失败，结果丢失 |
| 心跳 | 后台线程，403/409 立即失败并杀进程 | 只置标志位，不杀、不中止 |

## 三、它的数据模型很薄

```python
Fact(id, description)                       # 只有一段文字
Intent(id, from: [fact_id], to, description, creator, worker, ...)
Hint(id, content, creator, created_at)
Project(id, title, origin, goal, status, bootstrap_enabled)
```

对比本项目：`Fact` 有 category / severity / status / evidence / verification / guardian_*，`Intent` 有 Action 四元组和租约。

**薄有薄的好处**：模型不需要学 schema，输出自由度高，不受"维度必须属于这十类"的束缚——这也是它能在完全未知的 CTF 题目上跑到 54/54 的原因。
**薄的代价格外明显**：没有 severity、没有证据结构、没有状态机，报告和审计只能靠自然语言；任何一句话都能成为 Fact。

## 四、七个值得抄的机制

### 1. Conclude 阶段（超时前先收敛）

`tasks.explore.timeout: 300` + `conclude_timeout: 90`。主阶段超时或输出不可用后，**再给 90 秒**，让同一个会话里"停止探索、立刻返回结论 JSON"。

> 我这边完全没有对应物：Worker 执行超时就 `complete(failed)`，产出的 facts 全丢。这是纯亏。

### 2. Intent 必须挂到 Fact 上（`from` 边）

`Intent.from` 是必填的 fact id 列表，服务端 `validate_facts_exist` 校验；另外还有 `validate_goal_not_in_sources`（不能用"目标"当来源）。

> 这张图就是攻击链本身。本项目 `parent_fact` 字段空着，报告画不出链，也说不出"为什么做这一步"。

### 3. 输出契约：宽松提取 + 严格校验分离

`output_parser.extract_json_object()` 先容忍 LLM 输出噪声（整段 JSON、```json 围栏、或从第一个 `{` 开始 `raw_decode`），拿到 dict 之后再严格校验：键集合必须完全匹配、`accepted` 只能是 true/false、`intents` 超长截断、`open_intents` 为空时必须提新 intent。

> 两个关注点分离得很干净。本项目 pydantic 已经严格，但一旦接模型，缺这一层容错。

### 4. 心跳失败的处理是分级且致命的

```python
if result.status_code in (403, 409):   # 租约被抢/过期 → 立刻失败
    self._fail(...); return
elapsed = now - last_success
if elapsed >= 2 * interval:            # 网络抖动 → 给两倍宽限
    self._fail(...)
```
失败时 `process.kill()`。

> 本项目 `_keep_alive` 只 `lost.set()`，没人读这个标志，任务继续跑完——租约被别人抢了还在打同一个目标，白烧预算还可能重复产出。

### 5. 资源上限是分层的

`max_workers`（全局）/ `max_running_projects`（同时跑几个项目）/ `max_project_workers`（单项目并发）/ `worker.max_running`（单 worker 并发），外加 `priority` 与"不健康多久内不选它"（`worker_unhealthy_until`）。

> 单项目用不上，但"某 worker 刚失败过就先别选它"这个熔断思路可以直接搬。

### 6. Bootstrap：开局先直接试一把

项目刚建时先跑 `bootstrap`，试图一步到位；只有它没成，才进入 reason/explore 的常规循环。

> 对应到 Web：开扫前先打几发"金路径"（默认口令、`/admin`、已知 CVE 路径、robots 里藏的东西）。命中就省掉后面整轮铺开。

### 7. 认领策略：优先最新的 Intent

```python
newest = max(unclaimed_intents, key=lambda i: i.created_at)
```
新信息通常更接近目标。本项目按 `created_at ASC` 取最旧——正好相反，值得对照测试。

## 五、不建议照搬的三点

1. **无边界的 Worker**。`network_mode: host` + 容器里给 shell，等于把"打哪里"完全交给模型。它的安全性依赖比赛沙箱；放到真实授权环境里，EgressGuard 这类硬边界不能丢。
2. **无质量门**。Fact 只要求 description 非空，模型说"我拿到 shell 了"就能落板。这正是 大佬 八层门要解决的事，本项目已经有，不要为了"自由"退化掉。
3. **无去重**。靠提示词约束模型别重复提；模型不听话就重复烧钱。代码级去重更可靠。

## 六、如果两者叠加

Cairn 的 worker 形态（一个带完整工具链的 agent）本身可以当成本项目的一个「高层工具」用：

```
Reason 提出方向 → Worker 认领 → 调用 cairn 式 agent（在容器里）
                                    ↓ 但出口必须锁死
                              容器网络策略 / 强制代理 → EgressGuard
```

关键在最后一步：**如果让 agent 在容器里自由跑，又不在出口上锁 scope，前面做的边界就白做了。** 可行做法是容器只允许连一个本地代理，代理做 scope 校验和审计（相当于把 EgressGuard 下沉成网络层的 socks/http proxy）。

## 七、落地建议（按 ROI）

| 优先级 | 动作 | 成本 | 收益 |
|---|---|---|---|
| P0 | Intent 增加必填 `from`（引用已存在的 fact），报告画出攻击链 | ~1 天 | 可追溯性 + 报告质量 |
| P0 | 加 conclude 软超时：超时前先把已产出 facts 落板，再判失败 | ~半天 | 不再丢结果 |
| P1 | 心跳 403/409 立即中止执行并杀任务 | ~半天 | 省预算、防重复打 |
| P2 | bootstrap 阶段：开扫先打金路径 | ~1 天 | 命中即省一轮 |
| P3 | 认领改"最新优先"并做对照实验 | ~2 小时 | 待验证 |
| — | 接 Cairn 式 agent worker（容器 + 锁死出口） | 大 | 能力上限，但需要代理层先就位 |

前三条不需要模型、不需要新依赖，改完 `verify.py` 就能验证。
