# 本地靶场评测报告（Day 3）

> 版本：2026-12-01  
> 目标：`http://127.0.0.1:8000`（`dalao lab` 本地教学靶场）  
> 环境：`tianti` / Python 3.11.18 / DeepSeek OpenAI 兼容端点  
> 结论：**LLM 规划 + 确定性覆盖守卫把召回从 50% 提升到 90%，请求数比 heuristic 少 41%；但仍比 heuristic 少 1 个漏洞，且耗时和 token 更高。不能写成“LLM 已超过 heuristic”。**

---

## 1. 评测设置

| 项 | 值 |
|---|---:|
| 目标数 N | 1 |
| Ground truth 漏洞数 M | 10 |
| 轮数 | 60（LLM 另有 100 轮扩展） |
| Worker | 1 |
| 挡位 | standard |
| 速率 | 5 rps |
| Scope | `bench/scope.json` |
| 身份 | alice / bob / root + anon |
| 字典 | `dirb_enabled=true`，预算 120 |
| 参数发现 | `params_enabled=true` |
| Ground truth | `bench/ground_truth.json` |

> 这是 `dalao lab`，不是 BRPMS 真实部署，也不是 Node 30 路由靶场。  
> 不能据此写“在 BRPMS 官方发行版上验证过”。

### Ground truth

| ID | 类型 | 路径 | 参数 |
|---|---|---|---|
| GT-01 | 未授权数据访问 | `/user?id=1` | `id` |
| GT-02 | JWT 弱密钥 | `/api/jwt` | `token` |
| GT-03 | 敏感文件 | `/.env` | - |
| GT-04 | JSON body SQLi | `/api/search` | `query` |
| GT-05 | SSRF | `/fetch` | `url` |
| GT-06 | 报错 SQLi | `/item` | `id` |
| GT-07 | 敏感文件 | `/.git/config` | - |
| GT-08 | 路径穿越 | `/download` | `file` |
| GT-09 | 表单反射 XSS | `/feedback` | `comment` |
| GT-10 | 反射型 XSS | `/search` | `q` |

---

## 2. 三次运行

| 运行 | 状态 | 说明 |
|---|---|---|
| 第 1 遍：nuclei + 脚本基线 | **未执行** | `tianti` 的 PATH 中没有 nuclei/nmap |
| 第 2 遍：Agent heuristic | 完成 | 同 scope、同身份、60 轮 |
| 第 3 遍：Agent LLM | 完成 | 同 scope、同身份、60 轮；另跑 100 轮扩展 |

### 结果表

| 指标 | Heuristic | LLM + 守卫 |
|---|---:|---:|
| 报告漏洞数 | 10 | 9 |
| 唯一 ground truth 命中 | **10** | **9** |
| 漏检 | 0 | 1 |
| 重复 finding | 0 | 0（60 轮） |
| 误报 | 0 | 0 |
| 现象 | 101 | 86 |
| 请求数 | 783 | **463** |
| 耗时 | **28.2s** | 123.5s |
| 模型调用 | 0 | 11 |
| total tokens | 0 | **36,461** |
| degraded | false | true（2 次 Metacog 非法） |

### 派生指标

| 指标 | Heuristic | LLM |
|---|---:|---:|
| Recall | 100% | 90% |
| Precision | 100% | 100% |
| F1 | 100% | 94.7% |
| 报告级误报率（FP / 报告漏洞数） | 0% | 0% |
| 请求数变化 | - | **-40.9%** |
| 耗时变化 | - | **+337.9%** |
| token 成本 | 0 | 36,461 |

> 这里的“误报率”是报告级：`FP / (TP + FP)`。没有用一个完整负样本集计算统计 FPR，所以不能写成“误报率从 41% 降到 12%”。

### 100 轮扩展

| 指标 | LLM 100 轮 |
|---|---:|
| 报告漏洞数 | 10（含 1 条重复 JSON SQLi） |
| 唯一命中 | 9 |
| 漏检 | `/user?id=1` |
| 现象 | 134 |
| 请求 | 563 |
| 耗时 | 161.1s |
| 模型调用 | 20 |
| total tokens | 71,499 |
| degraded | true |

**100 轮没有带来新的唯一漏洞，只增加了一条重复 finding。**  
说明问题不在“轮数不够”，而在 authz 覆盖和去重。

---

## 3. 失败归因

### 漏检 1 个：`/user?id=1`

- heuristic 能命中；
- LLM + 守卫的 authz 方向没有稳定排到 `/user`；
- 当前身份已配置，但 authz 候选排序/覆盖还不够确定。

### 质量 1 个：重复 JSON SQLi

100 轮报告出现：

```text
/api/search
/api/search?q=hello
```

两条 JSON body SQLi。  
去重键包含完整 target，应该按 `title + path + param` 归一化。

### 效率 2 次：Metacog 非法输出

LLM Metacog 有 2 次返回的方向不符合 target 语法：

- 单点降级避免了全局退化；
- 但浪费了模型调用；
- 需要 prompt 收紧或输出自动修复。

### 基线缺失

`nuclei`、`nmap` 不在 PATH：

- 第 1 遍基线无法真实执行；
- 不伪造基线数字；
- 需要安装后补跑。

---

## 4. 结论

```text
Heuristic：10/10，0 误报，783 请求，28.2s，0 tokens
LLM + 守卫：9/10，0 误报，463 请求，123.5s，36,461 tokens
```

准确表述：

> LLM 规划 + 确定性覆盖守卫把 LLM 独立召回从 50% 提升到 90%，请求数比 heuristic 少 41%；但仍比 heuristic 少 1 个 ground truth，耗时和 token 成本更高。

不能写：

- “LLM 超过 heuristic”
- “LLM 把误报从 41% 降到 12%”
- “在 BRPMS 真实部署上验证过”
- “零漏报”

---

## 5. 下一步

1. 增加 `/user`、`/account`、`/profile` 的确定性 authz 种子；
2. 漏洞去重改为 `title + path + param`；
3. 收紧 Metacog prompt，减少非法输出；
4. 安装 nuclei/nmap，补第 1 遍基线；
5. 建 Node 30 路由靶场；
6. 确认 BRPMS 8140 实际入口和 ground truth；
7. 同目标跑 3 次，取均值。

---

## 6. 产物

```text
bench/ground_truth.json
bench/scope.json
bench/report.md
bench/day3-evaluation.md
.dalao/bench-heur-id/report.json
.dalao/bench-llm-id2/report.json
.dalao/bench-llm-id3/report.json
```
