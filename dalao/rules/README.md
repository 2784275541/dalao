# 规则清单

`manifest.json` 是规则库的唯一索引：

- 规则实现：`dalao/checks/*.py`，每个文件导出 `CHECK = CheckSpec(...)`；
- 清单：本目录 `manifest.json`，登记 `id` / 默认 `enabled` / `pack`；
- 规则包：`packs` 把规则按用途分组（injection / client / auth / supply / exposure）。

## 新增一条规则

1. 在 `dalao/checks/` 新建文件，导出 `CHECK`，设置 `rule_id`、`category`、`severity`、`pack`、`test`；
2. 在 `manifest.json` 的 `rules` 加一条 `{ "id": ..., "enabled": true, "pack": ... }`；
3. 在 `packs` 对应包中加入该 `id`；
4. 跑 `python -m dalao rules validate`，再跑 `python -m dalao tools` 确认注册；
5. 补验证脚本。

## 删除 / 禁用

- 删除：移除实现文件 + manifest 条目 + pack 成员；
- 临时禁用：`python -m dalao rules disable <id>`（只改 manifest，不改代码）。

## 运行时策略

`scope.json` 可覆盖默认开关：

```json
{
  "rules_enabled": ["auth", "supply"],
  "rules_disabled": ["components"]
}
```

`rules_enabled` 为空表示使用 manifest 默认；条目可以是规则 ID 或包名。
