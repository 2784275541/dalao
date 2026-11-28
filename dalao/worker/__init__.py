"""Worker 包：无状态执行单元。"""

from .client import BlackboardClient, BlackboardError

__all__ = ["BlackboardClient", "BlackboardError"]
