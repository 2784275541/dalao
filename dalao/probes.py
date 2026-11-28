"""上传与竞态 harness：给文件上传、业务逻辑、并发类测试一个统一入口。

两者都不直接判漏洞：上传只返回「服务端接受了什么」，竞态只返回
「并发下的响应分布」；是否构成漏洞由检查/人工按业务语义确认。
"""

from __future__ import annotations

import asyncio
import secrets
from dataclasses import dataclass, field


@dataclass(slots=True)
class UploadCase:
    name: str
    filename: str
    content: bytes
    content_type: str = "application/octet-stream"
    field_name: str = "file"
    extra_fields: dict[str, str] = field(default_factory=dict)


@dataclass(slots=True)
class UploadResult:
    case: str
    status: int
    length: int
    body: str

    def as_dict(self) -> dict:
        return {
            "case": self.case,
            "status": self.status,
            "length": self.length,
            "body": self.body[:300],
        }


def multipart_body(case: UploadCase, boundary: str | None = None) -> tuple[bytes, str]:
    boundary = boundary or "----dalao" + secrets.token_hex(8)
    lines: list[bytes] = []
    for name, value in case.extra_fields.items():
        lines.append(f"--{boundary}\r\n".encode())
        lines.append(f'Content-Disposition: form-data; name="{name}"\r\n\r\n'.encode())
        lines.append(str(value).encode() + b"\r\n")
    lines.append(f"--{boundary}\r\n".encode())
    lines.append(
        f'Content-Disposition: form-data; name="{case.field_name}"; '
        f'filename="{case.filename}"\r\n'.encode()
    )
    lines.append(f"Content-Type: {case.content_type}\r\n\r\n".encode())
    lines.append(case.content + b"\r\n")
    lines.append(f"--{boundary}--\r\n".encode())
    return b"".join(lines), f"multipart/form-data; boundary={boundary}"


class UploadHarness:
    def __init__(self, egress, *, worker: str = "upload") -> None:
        self.egress = egress
        self.worker = worker

    async def run(self, url: str, cases: list[UploadCase]) -> list[UploadResult]:
        results: list[UploadResult] = []
        for case in cases:
            body, content_type = multipart_body(case)
            response = await self.egress.request(
                "POST",
                url,
                content=body,
                headers={"Content-Type": content_type},
                worker=self.worker,
                tag="upload",
            )
            results.append(
                UploadResult(
                    case=case.name,
                    status=response.status,
                    length=response.size,
                    body=response.snippet(300),
                )
            )
        return results


@dataclass(slots=True)
class RaceResult:
    index: int
    status: int
    text: str
    error: str = ""

    def as_dict(self) -> dict:
        return {
            "index": self.index,
            "status": self.status,
            "text": self.text[:200],
            "error": self.error,
        }


class RaceHarness:
    """用 barrier 让 N 个请求尽量同时发出；返回每个请求的结果。"""

    def __init__(self, egress, *, worker: str = "race") -> None:
        self.egress = egress
        self.worker = worker

    async def run(
        self,
        url: str,
        *,
        method: str = "POST",
        data: dict | None = None,
        json_body: dict | None = None,
        count: int = 8,
        timeout: float = 10.0,
    ) -> list[RaceResult]:
        count = max(2, min(32, int(count)))
        gate = asyncio.Event()
        results: list[RaceResult | None] = [None] * count

        async def one(index: int) -> None:
            await gate.wait()
            try:
                response = await self.egress.request(
                    method,
                    url,
                    data=data,
                    json_body=json_body,
                    worker=self.worker,
                    tag="race",
                )
                results[index] = RaceResult(
                    index=index, status=response.status, text=response.snippet(200)
                )
            except Exception as exc:  # noqa: BLE001
                results[index] = RaceResult(
                    index=index, status=0, text="", error=f"{type(exc).__name__}: {exc}"
                )

        tasks = [asyncio.create_task(one(index)) for index in range(count)]
        await asyncio.sleep(0)
        gate.set()
        await asyncio.wait_for(asyncio.gather(*tasks), timeout=timeout)
        return [item for item in results if item is not None]
