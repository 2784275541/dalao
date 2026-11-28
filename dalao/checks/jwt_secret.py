"""JWT 弱密钥：用字典离线重算 HS* 签名。

纯本地计算，一个请求都不发。命中说明签名密钥可被字典猜出——
持有密钥就能签发任意 claim 的 token。
"""

from __future__ import annotations

import base64
import hashlib
import hmac
from pathlib import Path

from ..checks import CheckSpec
from ..models import FactCategory, FactStatus, Severity
from ..worker.tools import _fact

from .jwt import JWT_RE, _decode

ALGS = {
    "HS256": hashlib.sha256,
    "HS384": hashlib.sha384,
    "HS512": hashlib.sha512,
}

_CACHE: dict[str, list[str]] = {}


def _load_secrets(directory: Path, name: str, limit: int) -> list[str]:
    key = f"{directory}|{name}|{limit}"
    if key in _CACHE:
        return _CACHE[key]
    path = directory / name
    secrets: list[str] = []
    if path.exists():
        with path.open("r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                value = line.strip()
                if not value or value.startswith("#"):
                    continue
                secrets.append(value)
                if len(secrets) >= limit:
                    break
    _CACHE[key] = secrets
    return secrets


def _b64decode(segment: str) -> bytes:
    return base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))


async def run(ctx, url: str, result):
    scope = ctx.egress.scope
    if not scope.jwt_secret_enabled:
        return []

    blobs = [result.text or ""]
    blobs.extend(getattr(result, "set_cookies", []) or [])
    tokens: list[str] = []
    for blob in blobs:
        for token in JWT_RE.findall(blob or ""):
            if token not in tokens:
                tokens.append(token)
    if not tokens:
        return []

    directory = Path(scope.jwt_secret_dir or scope.dirb_dir)
    secrets = _load_secrets(directory, scope.jwt_secret_list, scope.jwt_secret_limit)
    if not secrets:
        return []

    facts = []
    for token in tokens[:2]:
        parts = token.split(".")
        if len(parts) != 3:
            continue
        try:
            header = _decode(parts[0])
        except Exception:  # noqa: BLE001
            continue
        alg = str(header.get("alg", ""))
        if alg not in ALGS:
            continue

        signing_input = f"{parts[0]}.{parts[1]}".encode("ascii", "replace")
        try:
            signature = _b64decode(parts[2])
        except Exception:  # noqa: BLE001
            continue

        for index, secret in enumerate(secrets, start=1):
            digest = hmac.new(
                secret.encode("utf-8", "replace"),
                signing_input,
                ALGS[alg],
            ).digest()
            if not hmac.compare_digest(digest, signature):
                continue
            facts.append(
                _fact(
                    ctx,
                    FactCategory.CREDENTIAL,
                    f"JWT 使用弱密钥: {alg}",
                    f"在 {url} 的响应里发现 {alg} 签名的 JWT，用字典重算后命中第 "
                    f"{index} 个候选密钥，说明签名密钥强度不足；持有该密钥即可签发"
                    f"任意 claim 的 token。",
                    Severity.HIGH,
                    FactStatus.VULNERABILITY,
                    action=f"构造 {alg} 签名并与 token 比对",
                    target=url,
                    observed=f"签名与 token 第三段一致，命中第 {index} 个候选密钥",
                )
            )
            break
    return facts


CHECK = CheckSpec(
    name="jwt_secret",
    run=run,
    target="url",
    order=65,
    description="JWT 弱密钥（字典离线重算签名）",
    rule_id="jwt_weak_secret",
    category="credential",
    severity="high",
    pack="auth",
    tags=("jwt", "secret"),
    docs="对 HS256/384/512 token 用字典重算签名，离线判定",
    test="verify_params_jwt.py",
)
