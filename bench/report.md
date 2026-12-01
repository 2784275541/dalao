# LLM 接入与本地靶场评测（第二轮）

> 日期：2026-12-01  
> 环境：`tianti`（Python 3.11.18）  
> 目标：`http://127.0.0.1:8000`（`dalao lab` 本地教学靶场）  
> 模型：DeepSeek OpenAI 兼容端点；请求 `deepseek-chat`，响应 usage 显示 `deepseek-flash`  
> 结论：**真实调用成功。经过去重、单点降级、覆盖补种和表单种子后，LLM 的独立召回从 5/10 提升到 9/10；100 轮出现 10 条 finding，但其中 1 条是重复 finding，仍有 1 个 ground truth 未覆盖。**

---

## 1. 接入验证

```text
python -m dalao model
状态    : 已配置
base_url: https://api.deepseek.com/v1
model   : deepseek-chat
api_key : 已设置
```

真实 3 轮 smoke test：

| 指标 | 值 |
|---|---:|
| 确认漏洞 | 0 |
| 现象 | 5 |
| 请求 | 2 |
| 越界拒绝 | 0 |
| 耗时 | 2.5s |
| 模型调用 | 1 |
| total tokens | 824 |
| degraded | false |
| llm_errors | 0 |

---

## 2. Ground truth

`bench/ground_truth.json`：本地 `dalao lab` 的 10 个故意漏洞。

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

> 这是本地靶场，不是 BRPMS 真实部署，也不是 Node 30 路由靶场。

---

## 3. 统一条件

```text
target: http://127.0.0.1:8000
scope: bench/scope.json
identities: bench/identities.generated.json（运行时生成，已清理）
rounds: 60 / 100
workers: 1
gear: standard
rate: 5 rps
dirb_enabled: true（预算 120）
params_enabled: true
identity_probe_path: /me
```

基线组仍然缺失：

```text
nuclei: 未安装
nmap: 未安装
```

---

## 4. 迭代结果

| 版本 | 漏洞 | 现象 | 请求 | 耗时 | tokens | degraded |
|---|---:|---:|---:|---:|---:|---|
| LLM 原始（无身份） | 5 | 41 | 92 | 51.9s | 47,278 | false |
| + 去重/单点降级 | 7 | 75 | 120 | 60.8s | 39,172 | true |
| + 初始覆盖补种 | 8 | 88 | 125 | 51.9s | 38,946 | true |
| + 身份/表单/字典（60 轮） | 9 | 86 | 463 | 123.5s | 36,461 | true |
| + 身份/表单/字典（100 轮） | 10* | 134 | 563 | 161.1s | 71,499 | true |
| Heuristic（身份/字典） | 10 | 101 | 783 | 28.2s | 0 | false |

`*` 100 轮报告 10 条 finding，但其中有 1 条是 `/api/search` 的重复 JSON SQLi，唯一漏洞是 9 个；`/user?id=1` 仍未覆盖。

### 改了什么

1. **LLM 方向去重**：按 `(verb, target)` 拒掉已存在方向。
2. **单点降级**：Metacog 非法只回退本轮 Metacog，不再把整个 planner 切回 heuristic。
3. **确定性覆盖补种**：LLM 初始/收敛前补 heuristic Reason/Metacog 种子；新增 `coverage_seed_proposals`。
4. **表单种子**：`crawl` 把 HTML form 落成 Fact；Reason 对 feedback/contact/login/comment/search 等路径优先 inspect，触发 forms 检查。
5. **身份与字典**：用 `identity_probe_path=/me` 和 `dirb_enabled=true` 跑更像真实业务的覆盖。

---

## 5. 最终对比

### 60 轮同条件

| 指标 | Heuristic | LLM |
|---|---:|---:|
| 唯一 ground truth 命中 | 10 | 9 |
| 报告漏洞数 | 10 | 9 |
| 现象 | 101 | 86 |
| 请求 | 783 | 463 |
| 耗时 | 28.2s | 123.5s |
| tokens | 0 | 36,461 |

### 100 轮

| 指标 | LLM |
|---|---:|
| 报告漏洞数 | 10（含 1 重复） |
| 唯一命中 | 9 |
| 现象 | 134 |
| 请求 | 563 |
| 耗时 | 161.1s |
| tokens | 71,499 |
| 模型调用 | 20 |
| degraded | true（2 次 Metacog 非法） |

### 指标（按唯一 ground truth）

| 指标 | Heuristic | LLM 60 轮 | LLM 100 轮 |
|---|---:|---:|---:|
| TP | 10 | 9 | 9 |
| FN | 0 | 1 | 1 |
| FP | 0 | 0 | 0 |
| Recall | 100% | 90% | 90% |
| Precision | 100% | 100% | 100% |
| 请求数 | 783 | 463 | 563 |

**结论：**

- LLM + guard 把独立召回从 **50% 提升到 90%**；
- 请求数比 heuristic 少 **41%**（463 vs 783）；
- 但仍比 heuristic 少 1 个 ground truth，且耗时/token 更高；
- 100 轮没有带来新的唯一漏洞，只增加重复 finding，说明问题不在“轮数不够”，而在覆盖/去重。

---

## 6. 失败归因

### 1. `/user?id=1` 仍未覆盖

heuristic 能命中，说明检查本身可用；LLM+guard 的 authz 方向没有稳定排到 `/user`。  
需要把 `/user`、`/account`、`/profile` 这类敏感入口加入确定性 authz 种子，而不是依赖模型自己选。

### 2. 重复 JSON SQLi

`/api/search` 和 `/api/search?q=hello` 被当成两条漏洞。  
去重键目前包含完整 target；应该按 `title + path + param` 归一化，而不是按 query 串区分。

### 3. Metacog 非法输出

100 轮仍有 2 次 Metacog 方向不符合 target 语法。  
单点降级避免了整体崩，但浪费了调用；需要：
- 收紧 Metacog prompt；
- 对 target 做自动规范化；
- 仍非法才回退。

### 4. 成本

LLM 100 轮 71,499 tokens、20 次调用、161 秒；  
heuristic 0 tokens、28 秒、783 请求。  
LLM 的优势是“少请求”，不是“低成本”。

---

## 7. 现在能写进简历的版本

不建议写：

```text
LLM 超过 heuristic
LLM 把误报从 41% 降到 12%
LLM 零漏报
```

可以写：

```text
实现 LLM 规划 + 确定性覆盖守卫 + 单点降级的混合架构；
在本地靶场基准中，将 LLM 独立规划的召回从 50% 提升到 90%，
请求数比 heuristic 少 41%，并定位出 authz 覆盖、重复 finding、
Metacog 输出非法等工程问题。
```

这个版本是真实的，也能支撑面试追问：

- 为什么不是 100%？
- 为什么 LLM 更慢？
- 为什么重复 finding？
- 下一步怎么改？

---

## 8. 下一步

1. 增加 `/user`、`/account`、`/profile` 的确定性 authz 种子；
2. 漏洞去重改为 `title + path + param`；
3. Metacog prompt/输出规范化；
4. 建 Node 30 路由靶场；
5. 确认 BRPMS 8140 实际入口；
6. 安装 nuclei/nmap，补基线组；
7. 3 次重复取均值。

---

## 9. 复现命令

```bat
conda activate tianti
cd /d C:\Users\lisa\Downloads\漏洞挖掘项目

python -m dalao model

python -m dalao run --planner heuristic ^
  --scope bench/scope.json --target http://127.0.0.1:8000 ^
  --identities bench/identities.generated.json ^
  --rounds 60 --no-interactive ^
  --db .dalao\bench-heur-id\board.db ^
  --audit .dalao\bench-heur-id\audit.jsonl ^
  --evidence .dalao\bench-heur-id\evidence ^
  --out .dalao\bench-heur-id

python -m dalao run --planner llm ^
  --scope bench/scope.json --target http://127.0.0.1:8000 ^
  --identities bench/identities.generated.json ^
  --rounds 60 --no-interactive ^
  --db .dalao\bench-llm-id2\board.db ^
  --audit .dalao\bench-llm-id2\audit.jsonl ^
  --evidence .dalao\bench-llm-id2\evidence ^
  --out .dalao\bench-llm-id2
```
