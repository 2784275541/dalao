# 项目说明（给接手的人 / 新会话）

大佬 —— 面向 Web 黑盒的自动化漏洞挖掘 agent。Python 3.11+，运行时依赖只有 `fastapi` `uvicorn` `httpx` `pydantic`。

## 开工前先读

1. `docs/交接说明.md` —— 当前进度、待办、环境坑（**先读这个**）
2. `docs/项目全景说明.md` —— 完整设计：架构、十维、质量门、每块解法
3. `docs/风险与合规.md` —— 风险清单、边界实现、业务影响控制、审计与事故响应（**跑真实目标前必读**）
4. `docs/大佬-项目完整说明.md` —— 从零到一的完整导读（架构、能力、优势与不足）
5. `README.md` —— 命令速查

## 五条铁律

1. **改完必须跑全量验证并对照基线**。数字变了要能解释；「跑过就行」不算。
2. **不许放宽授权边界**。`scope.json`（`allow_hosts` / `allow_ports` / `deny_path_regex`）、`EgressGuard`、`Guardian` 三者不因调试、赶进度而放宽。
3. **漏洞必须能复现**。拿不准就记 `phenomenon`——现象不丢人，假漏洞毁整份报告。
4. **凭证永远不进黑板 / 报告 / 审计**。`audit.jsonl` 只记身份名，不记 cookie、token。
5. **代码与文档同步**。加了能力就改 `docs/项目全景说明.md` 的对应章节、实测数字与更新记录；文档不同步视为没做完。

## 环境

- Python：`& "C:\Users\lisa\AppData\Local\Programs\Python\Python313\python.exe"`（PATH 上的 `python` 同为 3.13.7）
- 每个终端先设 `$env:PYTHONIOENCODING = "utf-8"`，否则中文输出乱码
- **不要用管道**：`|`、`2>&1`、`$out = & ...` 会触发 `\\.\pipe\... denied` 让命令直接失败；一条命令一个输出
- 没有 pytest、没有 conda、没有网络装包；验证靠 `scripts/verify_*.py` 里的 asyncio 脚本

## 验证（改完必跑，全部应返回 exit 0）

```bat
python -m dalao selftest           :: 28/28
python scripts\verify.py            :: 10 漏洞 / 100 现象 / 165 请求 / 0 越界
python scripts\verify_coverage.py
python scripts\verify_discovery.py
python scripts\verify_params_jwt.py
python scripts\verify_supply.py
python scripts\verify_stage3.py
python scripts\verify_hints.py
python scripts\verify_nuclei.py
python scripts\verify_llm.py
python scripts\verify_registry.py
python scripts\verify_phase1.py
python scripts\verify_identity.py   :: E1 整行粘贴 + 会话过期
python scripts\verify_meta.py       :: E2 Fact.meta 白名单 + 快照
python scripts\verify_authz.py      :: 越权矩阵 + 归属证明链
python scripts\verify_analyst.py    :: 观察-反思 Agent（规则版 + 模型版）
python scripts\verify_rules.py      :: 规则清单/包/开关/运行时禁用
python scripts\verify_workers.py    :: 多 Worker/挡位/tool_rps/并发预算
python scripts\verify_capabilities.py :: OOB/浏览器/原始协议/登录/上传/竞态/JS/回放
python scripts\verify_web.py        :: Web 首页/状态/启动/报告/停止
```

## 进度

- 阶段一（可信度）、阶段二（覆盖面）、阶段三（DOM / 多步链 / 代理）已完成
- E 组已完成：**E1** 整行凭证粘贴 + 会话过期检测、**E2** 黑板信息量（`Fact.meta`）
- 越权增强、观察-反思 Agent、规则库统一管理、多 Worker/挡位、架构能力层、可视化 Web 前端已完成；Analyst 默认关闭，`analyst_enabled=true` 启用
- 下一轮候选见 `docs/交接说明.md` 第四章末尾

## 交付时的自检

改完先跑 `python -m dalao doctor`，再跑上面全套，最后确认 `docs\项目全景说明.md` 的数据与代码一致。
