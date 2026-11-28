"""字典加载：清洗、分批、游标。

三条设计约束：

    1. 清洗在加载时做一次：去空白、跳注释、跳超长与含空格的条目
    2. 分批读，不整表进内存（大表 2.6 万行，没必要全读）
    3. 游标落盘：一轮跑不完，下一轮接着跑，报告里写清进度
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Iterable

DEFAULT_DIR = "wordlists"

# 没配字典时的兜底：只放最高价值的几条，保证功能可用
BUILTIN_PATHS = (
    "admin",
    "login",
    "backup",
    "config",
    "api",
    "robots.txt",
    "sitemap.xml",
    "swagger-ui.html",
    "actuator",
    ".git/HEAD",
    ".env",
)


def normalize(entries: Iterable[str]) -> list[str]:
    """清洗：去空白、跳注释与非法条目、去重保序。"""
    seen: set[str] = set()
    out: list[str] = []
    for raw in entries:
        line = (raw or "").strip().strip("/")
        if not line or line.startswith("#"):
            continue
        if len(line) > 120 or any(ch in line for ch in (" ", "\t", "\x00")):
            continue
        if line in seen:
            continue
        seen.add(line)
        out.append(line)
    return out


def count_lines(path: Path) -> int:
    try:
        with path.open("r", encoding="utf-8", errors="replace") as handle:
            return sum(1 for _ in handle)
    except OSError:
        return 0


def take_batch(
    directory: Path,
    name: str,
    *,
    start: int,
    size: int,
) -> tuple[list[str], int]:
    """从第 start 行起取 size 条（清洗后计数）。返回 (条目, 总数)。"""
    path = directory / name
    if not path.exists():
        return [], 0

    total = 0
    batch: list[str] = []
    with path.open("r", encoding="utf-8", errors="replace") as handle:
        for raw in handle:
            line = (raw or "").strip().strip("/")
            if not line or line.startswith("#"):
                continue
            if len(line) > 120 or any(ch in line for ch in (" ", "\t", "\x00")):
                continue
            if start <= total < start + size:
                batch.append(line)
            total += 1
    return batch, total


def load_dir(
    directory: Path, name: str, *, start: int = 0, size: int = 200
) -> tuple[list[str], int]:
    """take_batch 的别名，语义更贴近调用点。"""
    return take_batch(directory, name, start=start, size=size)


class Progress:
    """游标落盘：键是「目标|列表名」。"""

    def __init__(self, path: Path) -> None:
        self.path = path
        self._data: dict[str, int] = {}
        if path.exists():
            try:
                raw = json.loads(path.read_text(encoding="utf-8"))
                if isinstance(raw, dict):
                    self._data = {str(k): int(v) for k, v in raw.items()}
            except (json.JSONDecodeError, ValueError, TypeError):
                self._data = {}

    @staticmethod
    def key(target: str, name: str) -> str:
        return f"{target}|{name}"

    def get(self, key: str) -> int:
        return self._data.get(key, 0)

    def set(self, key: str, value: int) -> None:
        self._data[key] = value

    def save(self) -> None:
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self.path.write_text(
                json.dumps(self._data, ensure_ascii=False, indent=2),
                encoding="utf-8",
            )
        except OSError:
            pass
