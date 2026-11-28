"""JWT 解码检查：alg=none、缺 exp、已过期。

只解码、不伪造——判定「配置可疑」而不是「服务端一定接受」。
"""

from __future__ import annotations

import base64
import json
import re
import time

from ..checks import CheckSpec
from ..models import FactCategory, FactStatus, Severity
from ..worker.tools import _fact

JWT_RE = re.compile(
    r"\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*"
)
CLAIM_HINTS = ("sub", "role", "roles", "admin", "scope", "uid", "user")


def _decode(segment: str) -> dict:
    padded = segment + "=" * (-len(segment) % 4)
    raw = base64.urlsafe_b64decode(padded.encode("ascii"))
    data = json.loads(raw.decode("utf-8", "replace"))
    return data if isinstance(data, dict) else {}


async def run(ctx, url: str, result):
    blobs = [result.text or ""]
    blobs.extend(getattr(result, "set_cookies", []) or [])
    blobs.extend(f"{k}: {v}" for k, v in (result.headers or {}).items())

    tokens: list[str] = []
    for blob in blobs:
        for token in JWT_RE.findall(blob or ""):
            if token not in tokens:
                tokens.append(token)

    facts = []
    for token in tokens[:3]:
        parts = token.split(".")
        try:
            header = _decode(parts[0])
            payload = _decode(parts[1])
        except Exception:  # noqa: BLE001 - 不是 JWT 就跳过
            continue

        alg = str(header.get("alg", "")) or "未声明"
        issues: list[str] = []
        if alg.lower() == "none":
            issues.append("alg=none（签名可被绕过）")

        exp = payload.get("exp")
        if isinstance(exp, (int, float)):
            if exp < time.time():
                issues.append("已过期")
        else:
            issues.append("缺少 exp")

        if not issues:
            continue

        claims = sorted(k for k in payload if k.lower() in CLAIM_HINTS)
        facts.append(
            _fact(
                ctx,
                FactCategory.CREDENTIAL,
                f"JWT 配置可疑: alg={alg}",
                f"在 {url} 的响应里发现 JWT，alg={alg}，问题："
                f"{'；'.join(issues)}。这里只做解码检查，没有尝试伪造签名。",
                Severity.LOW,
                FactStatus.PHENOMENON,
                action=f"GET {url} 并解码响应中的 JWT",
                target=url,
                observed=f"alg={alg}；{'；'.join(issues)}；声明字段={claims}",
            )
        )
    return facts


CHECK = CheckSpec(
    name="jwt",
    run=run,
    target="url",
    order=60,
    description="JWT 解码（alg / exp），不伪造",
    rule_id="jwt_decode",
    category="credential",
    severity="low",
    pack="auth",
    tags=("jwt", "decode"),
    docs="解码 alg/exp，alg=none 或缺 exp 记现象",
    test="verify_coverage.py",
)
