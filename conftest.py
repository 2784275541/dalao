"""pytest 根配置：确保仓库根目录在 sys.path 上，可直接 import dalao。"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
