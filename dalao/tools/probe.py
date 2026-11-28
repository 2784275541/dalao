"""上传与竞态工具。"""

from __future__ import annotations

from ..models import FactCategory, FactStatus, Severity
from ..probes import RaceHarness, UploadCase, UploadHarness
from ..registry import ToolSpec
from ..worker.tools import _fact


UPLOAD_CASES = [
    UploadCase("txt", "dalao.txt", "大佬 upload probe".encode("utf-8"), "text/plain"),
    UploadCase("php", "dalao.php", b"<?php echo 1; ?>", "application/x-php"),
    UploadCase("jsp", "dalao.jsp", b"<%= 1 %>", "application/octet-stream"),
    UploadCase("svg", "dalao.svg", b"<svg onload=alert(1)>", "image/svg+xml"),
    UploadCase("zip", "dalao.zip", b"PK\x03\x04" + "dalao".encode("utf-8"), "application/zip"),
]


async def run(ctx, target: str, verb: str):
    if target.startswith("upload:"):
        path = target[7:].strip() or "/upload"
        url = ctx.url(path)
        results = await UploadHarness(ctx.egress, worker=ctx.worker_id).run(url, UPLOAD_CASES)
        facts = []
        accepted = [item for item in results if item.status in (200, 201, 202, 204)]
        for item in results:
            facts.append(
                _fact(
                    ctx,
                    FactCategory.ENTRY,
                    f"上传探测 {item.case}: {path} -> {item.status}",
                    f"以 {item.case} 文件名/类型上传，服务端返回 {item.status}，"
                    f"响应体 {item.length} 字节。接受上传不等于可执行，需要结合"
                    f"存储位置、解析配置与访问控制复核。",
                    action=f"POST multipart {item.case} 到 {url}",
                    target=url,
                    observed=f"status={item.status}，length={item.length}",
                )
            )
        facts.append(
            _fact(
                ctx,
                FactCategory.ENTRY,
                f"上传接受面: {path}",
                f"{len(accepted)}/{len(results)} 个用例返回 2xx；"
                f"接受的类型：{', '.join(item.case for item in accepted) or '无'}。",
                action=f"汇总上传响应 {url}",
                target=url,
                observed=f"accepted={len(accepted)}/{len(results)}",
            )
        )
        return facts, f"上传探测 {len(results)} 组，接受 {len(accepted)} 组"

    if target.startswith("race:"):
        path = target[5:].strip() or "/coupon"
        url = ctx.url(path)
        results = await RaceHarness(ctx.egress, worker=ctx.worker_id).run(
            url,
            method="POST",
            data={"coupon": "DALAO", "action": "redeem"},
            count=8,
        )
        statuses = {}
        for item in results:
            key = str(item.status)
            statuses[key] = statuses.get(key, 0) + 1
        facts = [
            _fact(
                ctx,
                FactCategory.ENTRY,
                f"竞态探测: {path}",
                f"同时发出 {len(results)} 个请求，状态分布 "
                f"{', '.join(f'{k}x{v}' for k, v in sorted(statuses.items()))}。"
                f"并发下出现多个成功响应、重复扣减或状态不一致时，才需要按业务语义确认。",
                action=f"并发 POST {len(results)} 次到 {url}",
                target=url,
                observed=f"statuses={statuses}",
                extra_evidence=[
                    {
                        "action": "并发结果",
                        "target": url,
                        "observed": "; ".join(
                            f"#{item.index}->{item.status}" for item in results[:8]
                        ),
                    }
                ],
            )
        ]
        return facts, f"竞态探测 {len(results)} 次"

    return [], "未知 probe target"


TOOL = ToolSpec(
    name="probe",
    run=run,
    prefixes=("upload:", "race:"),
    tier="intrusive",
    description="文件上传探测 / 并发竞态探测（只落现象）",
)
