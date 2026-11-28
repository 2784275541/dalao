"""规则清单：统一索引、包、开关与一致性校验。

实现仍然在 dalao/checks/*.py（代码规则）；本模块只做三件事：

    1. 读 manifest.json（唯一索引：id / enabled / pack）
    2. 把 CheckSpec 元数据与清单合并成可展示的规则目录
    3. 按 scope 计算启用集合，并校验清单与实现是否一致

不把规则实现塞进清单：复杂规则需要多请求、状态与证据构造，
放在 Python 插件里更可控；清单只负责「有哪些、默认开不开、属于哪个包」。
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path

from .checks import CheckSpec, check_registry, effective_id
from .models import FactCategory, Severity

RULES_DIR = Path(__file__).parent / "rules"
MANIFEST_PATH = RULES_DIR / "manifest.json"

VALID_STATUS = ("stable", "experimental", "deprecated")


class RuleConfigError(RuntimeError):
    """规则清单或 scope 里的规则策略不可用。"""


@dataclass(frozen=True, slots=True)
class RuleInfo:
    id: str
    name: str
    pack: str
    enabled: bool
    order: int
    category: str
    severity: str
    status: str
    description: str
    tags: tuple[str, ...]
    docs: str
    test: str
    implemented: bool = True

    def as_dict(self) -> dict:
        return {
            "id": self.id,
            "name": self.name,
            "pack": self.pack,
            "enabled": self.enabled,
            "order": self.order,
            "category": self.category,
            "severity": self.severity,
            "status": self.status,
            "description": self.description,
            "tags": list(self.tags),
            "docs": self.docs,
            "test": self.test,
            "implemented": self.implemented,
        }


@dataclass(slots=True)
class RulePolicy:
    enabled: set[str] = field(default_factory=set)
    disabled: set[str] = field(default_factory=set)
    requested_enabled: list[str] = field(default_factory=list)
    requested_disabled: list[str] = field(default_factory=list)

    def as_dict(self) -> dict:
        return {
            "enabled": sorted(self.enabled),
            "disabled": sorted(self.disabled),
            "requested_enabled": list(self.requested_enabled),
            "requested_disabled": list(self.requested_disabled),
        }


# --------------------------------------------------------------------------
# manifest
# --------------------------------------------------------------------------

def manifest_path(path: str | Path | None = None) -> Path:
    return Path(path) if path else MANIFEST_PATH


def load_manifest(path: str | Path | None = None) -> dict:
    file = manifest_path(path)
    if not file.exists():
        raise RuleConfigError(f"规则清单不存在: {file}")
    try:
        raw = json.loads(file.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise RuleConfigError(f"规则清单不是合法 JSON: {exc}") from exc
    if not isinstance(raw, dict):
        raise RuleConfigError("规则清单必须是 JSON 对象")
    if not isinstance(raw.get("rules"), list):
        raise RuleConfigError("规则清单需要 rules 数组")
    if not isinstance(raw.get("packs"), dict):
        raise RuleConfigError("规则清单需要 packs 对象")
    return raw


def write_manifest(payload: dict, path: str | Path | None = None) -> Path:
    file = manifest_path(path)
    file.parent.mkdir(parents=True, exist_ok=True)
    temp = file.with_suffix(file.suffix + ".tmp")
    text = json.dumps(payload, ensure_ascii=False, indent=2) + "\n"
    temp.write_text(text, encoding="utf-8")
    try:
        os.chmod(temp, 0o600)
    except OSError:
        pass
    temp.replace(file)
    return file


def _rules_by_id(manifest: dict) -> dict[str, dict]:
    result: dict[str, dict] = {}
    for entry in manifest.get("rules") or []:
        if isinstance(entry, dict) and entry.get("id"):
            result[str(entry["id"])] = entry
    return result


def _packs(manifest: dict) -> dict[str, list[str]]:
    packs: dict[str, list[str]] = {}
    for name, members in (manifest.get("packs") or {}).items():
        if isinstance(members, list):
            packs[str(name)] = [str(item) for item in members]
    return packs


# --------------------------------------------------------------------------
# 目录与校验
# --------------------------------------------------------------------------

def catalog(
    specs: list[CheckSpec] | None = None,
    manifest: dict | None = None,
) -> list[RuleInfo]:
    specs = check_registry.all() if specs is None else specs
    manifest = load_manifest() if manifest is None else manifest
    entries = _rules_by_id(manifest)
    by_id = {effective_id(spec): spec for spec in specs}
    infos: list[RuleInfo] = []
    for rule_id, entry in entries.items():
        spec = by_id.get(rule_id)
        if spec is None:
            infos.append(
                RuleInfo(
                    id=rule_id,
                    name="",
                    pack=str(entry.get("pack") or ""),
                    enabled=bool(entry.get("enabled", True)),
                    order=9999,
                    category="",
                    severity="",
                    status="missing",
                    description="（清单有、实现缺失）",
                    tags=(),
                    docs="",
                    test="",
                    implemented=False,
                )
            )
            continue
        infos.append(
            RuleInfo(
                id=rule_id,
                name=spec.name,
                pack=str(entry.get("pack") or spec.pack),
                enabled=bool(entry.get("enabled", True)),
                order=spec.order,
                category=spec.category,
                severity=spec.severity,
                status=spec.status,
                description=spec.description,
                tags=tuple(spec.tags),
                docs=spec.docs,
                test=spec.test,
            )
        )
    # 清单没登记的实现也标出来（validate 会报错）
    for rule_id, spec in by_id.items():
        if rule_id not in entries:
            infos.append(
                RuleInfo(
                    id=rule_id,
                    name=spec.name,
                    pack=spec.pack,
                    enabled=False,
                    order=spec.order,
                    category=spec.category,
                    severity=spec.severity,
                    status=spec.status,
                    description=spec.description,
                    tags=tuple(spec.tags),
                    docs=spec.docs,
                    test=spec.test,
                    implemented=True,
                )
            )
    infos.sort(key=lambda item: (item.order, item.id))
    return infos


def validate_catalog(
    specs: list[CheckSpec] | None = None,
    manifest: dict | None = None,
) -> list[str]:
    """返回 ERROR/WARN 字符串列表；空列表表示完全一致。"""
    specs = check_registry.all() if specs is None else specs
    manifest = load_manifest() if manifest is None else manifest
    messages: list[str] = []

    ids: list[str] = []
    for spec in specs:
        rule_id = effective_id(spec)
        if not rule_id:
            messages.append("ERROR: 存在没有 rule_id/name 的检查")
            continue
        ids.append(rule_id)
        if not spec.category:
            messages.append(f"WARN: {rule_id} 缺少 category")
        elif spec.category not in {item.value for item in FactCategory}:
            messages.append(f"ERROR: {rule_id} 的 category 非法: {spec.category}")
        if spec.severity not in {item.value for item in Severity}:
            messages.append(f"ERROR: {rule_id} 的 severity 非法: {spec.severity}")
        if spec.status not in VALID_STATUS:
            messages.append(f"ERROR: {rule_id} 的 status 非法: {spec.status}")
        if not spec.test:
            messages.append(f"WARN: {rule_id} 没有关联验证脚本")
        if spec.target not in ("param", "url"):
            messages.append(f"ERROR: {rule_id} 的 target 非法: {spec.target}")

    duplicates = sorted({item for item in ids if ids.count(item) > 1})
    if duplicates:
        messages.append(f"ERROR: 重复的 rule_id: {', '.join(duplicates)}")

    orders = [spec.order for spec in specs]
    order_dups = sorted({item for item in orders if orders.count(item) > 1})
    if order_dups:
        messages.append(f"WARN: 重复的 order（会影响同参数上的执行顺序）: {order_dups}")

    entries = _rules_by_id(manifest)
    entry_ids = [str(entry.get("id")) for entry in manifest.get("rules") or []]
    entry_dups = sorted({item for item in entry_ids if entry_ids.count(item) > 1})
    if entry_dups:
        messages.append(f"ERROR: 清单里重复的 id: {', '.join(entry_dups)}")

    spec_ids = set(ids)
    for rule_id in entry_ids:
        if rule_id not in spec_ids:
            messages.append(f"ERROR: 清单指向不存在的实现: {rule_id}")
    for rule_id in spec_ids:
        if rule_id not in set(entry_ids):
            messages.append(f"ERROR: 实现没有登记到清单: {rule_id}")

    packs = _packs(manifest)
    for pack, members in packs.items():
        for member in members:
            if member not in spec_ids:
                messages.append(f"ERROR: 包 {pack} 指向不存在的规则: {member}")
        for member in members:
            entry = entries.get(member)
            if entry and str(entry.get("pack") or "") != pack:
                messages.append(
                    f"ERROR: {member} 的 pack 与包成员关系不一致 "
                    f"（规则: {entry.get('pack')}，包: {pack}）"
                )
    for rule_id, entry in entries.items():
        pack = str(entry.get("pack") or "")
        if pack and pack not in packs:
            messages.append(f"ERROR: {rule_id} 的 pack 未定义: {pack}")

    return messages


def has_errors(messages: list[str]) -> bool:
    return any(item.startswith("ERROR:") for item in messages)


# --------------------------------------------------------------------------
# 运行时策略
# --------------------------------------------------------------------------

def resolve_policy(
    scope,
    specs: list[CheckSpec] | None = None,
    manifest: dict | None = None,
) -> RulePolicy:
    specs = check_registry.all() if specs is None else specs
    manifest = load_manifest() if manifest is None else manifest
    entries = _rules_by_id(manifest)
    packs = _packs(manifest)
    all_ids = {effective_id(spec) for spec in specs}

    # 清单默认
    enabled = {
        rule_id for rule_id, entry in entries.items()
        if bool(entry.get("enabled", True)) and rule_id in all_ids
    }

    requested_enabled = list(getattr(scope, "rules_enabled", []) or [])
    requested_disabled = list(getattr(scope, "rules_disabled", []) or [])

    if requested_enabled:
        selected: set[str] = set()
        for item in requested_enabled:
            if item in packs:
                selected |= {member for member in packs[item] if member in all_ids}
            elif item in all_ids:
                selected.add(item)
            else:
                raise RuleConfigError(
                    f"scope.rules_enabled 里有未知规则/包: {item}"
                )
        enabled = selected

    for item in requested_disabled:
        if item in packs:
            enabled -= {member for member in packs[item] if member in all_ids}
        elif item in all_ids:
            enabled.discard(item)
        else:
            raise RuleConfigError(
                f"scope.rules_disabled 里有未知规则/包: {item}"
            )

    return RulePolicy(
        enabled=enabled,
        disabled=all_ids - enabled,
        requested_enabled=requested_enabled,
        requested_disabled=requested_disabled,
    )


def apply_scope(scope) -> dict:
    """按 scope 计算策略并应用到全局检查注册表；返回报告用摘要。"""
    policy = resolve_policy(scope)
    check_registry.set_enabled(policy.enabled)
    return policy.as_dict()


def set_rule_enabled(rule_id: str, enabled: bool, path: str | Path | None = None) -> dict:
    manifest = load_manifest(path)
    found = None
    for entry in manifest.get("rules") or []:
        if isinstance(entry, dict) and str(entry.get("id")) == rule_id:
            entry["enabled"] = bool(enabled)
            found = entry
            break
    if found is None:
        raise RuleConfigError(f"清单里没有规则: {rule_id}")
    write_manifest(manifest, path)
    return found
