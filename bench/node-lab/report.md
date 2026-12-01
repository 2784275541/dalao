# Node 30 路由靶场评测报告

> 日期：2026-12-01  
> 目标：`http://127.0.0.1:8141`（`bench/node-lab/server.js`）  
> 实现：Node 原生 `http`，无第三方依赖，内存数据；不是 BRPMS 真实部署  
> Ground truth：10 个标注漏洞  
> 环境：`tianti` / Python 3.11.18 / DeepSeek OpenAI 兼容端点

## 1. 为什么重搭

原来的 `dalao lab` 只有少量入口，容易被说成“玩具靶场”。  
这次换成 30+ 路由的 Node 应用，包含：

- HTML 页面、表单、JSON API；
- 登录/会话、用户/订单/备注；
- 敏感文件、JWT、SSRF、路径穿越、XSS、SQLi；
- 大量 404/噪声路径，增加爬取和去重压力。

> 仍然是本地教学靶场，不能写成“真实业务系统”。

## 2. Ground truth

| ID | 类型 | 路径 | 参数 |
|---|---|---|---|
| GT-01 | 反射型 XSS | `/search` | `q` |
| GT-02 | 表单反射 XSS | `/feedback` | `comment` |
| GT-03 | 报错 SQLi | `/item` | `id` |
| GT-04 | JSON body SQLi | `/api/search` | `query` |
| GT-05 | SSRF | `/fetch` | `url` |
| GT-06 | 路径穿越 | `/download` | `file` |
| GT-07 | 敏感文件 | `/.env` | - |
| GT-08 | 敏感文件 | `/.git/config` | - |
| GT-09 | JWT 弱密钥 | `/api/jwt` | `token` |
| GT-10 | 未授权数据 | `/user?id=1` | `id` |

## 3. 设置

```text
scope: bench/node-lab/scope.json
identities: alice / bob / root + anon
rounds: 60（LLM 另跑 100）
workers: 1
gear: standard
rate: 8 rps
dirb: 120
params: true
```

`nuclei` / `nmap` 仍未安装，基线组没有执行。

## 4. 结果

### Heuristic

| 指标 | 值 |
|---|---:|
| 报告漏洞 | 10 |
| 唯一 ground truth | 10/10 |
| 现象 | 101 |
| 请求 | 800（达到上限） |
| 耗时 | 101.5s |
| 误报 | 0 |
| tokens | 0 |

### LLM + 覆盖守卫（60 轮）

| 指标 | 值 |
|---|---:|
| 报告漏洞 | 9 |
| 唯一 ground truth | 9/10 |
| 现象 | 98 |
| 请求 | 530 |
| 耗时 | 83.4s |
| 模型调用 | 8 |
| total tokens | 23,867 |
| degraded | true（1 次 Metacog 非法） |
| 误报 | 0 |

### LLM 100 轮

| 指标 | 值 |
|---|---:|
| 报告漏洞 | 9 |
| 唯一命中 | 9/10 |
| 现象 | 119 |
| 请求 | 800（达到上限） |
| 耗时 | 130.0s |
| 模型调用 | 13 |
| total tokens | 38,806 |
| degraded | true（2 次 Metacog 非法） |

## 5. 对比

| 指标 | Heuristic | LLM 60 轮 |
|---|---:|---:|
| 唯一召回 | **10/10** | **9/10** |
| 漏检 | 0 | `/user?id=1` |
| 误报 | 0 | 0 |
| 请求数 | 800 | **530（-33.8%）** |
| 耗时 | 101.5s | **83.4s（-17.8%）** |
| tokens | 0 | 23,867 |

结论：

```text
LLM 在这套 30+ 路由靶场上少 1 个漏洞，
但请求数少 33.8%，耗时少 17.8%；
仍不能写成“全面超过 heuristic”。
```

## 6. 失败归因

### 漏检 `/user?id=1`

- heuristic 命中；
- LLM+守卫的 authz 方向没有稳定覆盖该入口；
- 需要把 `/user`、`/account`、`/profile` 做成确定性 authz 种子，而不是靠模型选择。

### Metacog 非法输出

- 60 轮 1 次；
- 100 轮 2 次；
- 单点降级生效，但浪费调用；
- 需要 prompt/输出规范化。

### 预算

- heuristic 与 LLM 100 轮都打到 800 请求上限；
- 说明字典 + 30 路由的噪声会吃预算；
- 需要更细的 dirb 预算/路径优先级。

## 7. 简历可用的真实表述

不写“超过 heuristic”，写：

```text
自研 Web 黑盒漏洞挖掘 Agent 在 30+ 路由的 Node 靶场上达到 10/10 召回、0 误报；
LLM 规划 + 确定性覆盖守卫达到 9/10 召回、0 误报，
请求数比 heuristic 少 33.8%，耗时少 17.8%。
```

这组数据比原 `dalao lab` 更像真实应用，且没有硬吹。

## 8. 产物

```text
bench/node-lab/server.js
bench/node-lab/ground_truth.json
bench/node-lab/scope.json
bench/node-lab/report.md
.dalao/node-heur/report.json
.dalao/node-llm/report.json
.dalao/node-llm2/report.json
```
