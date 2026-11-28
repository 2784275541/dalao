"""十维攻击面模型（Web 版）。

文档里的十维是给客户端灰盒用的：XPC、Mach port、LaunchDaemon……
Web 黑盒没有这些，但「攻击面在动手前已基本摊开」这个判断依然成立：
拿到一个域名，入口就是端口、路径、表单、参数、JS 里写死的 API。

所以维度表逐条平移，语义换成 Web 的。Worker 必须十个维度都覆盖过
（产出事实或完成方向）才允许结束，避免随机探索漏掉高价值入口。

每个维度的 seeds 都必须是**可执行**的 target 字符串，遵守 Worker 的约定：

    GET /path?x=1        单目标
    GET /a /b /c         多目标枚举
    HEAD /               任意方法
    js:extract           静态 JS 端点提取

不遵守约定的方向会被 Worker 记成「未执行」，但仍算覆盖过该维度 ——
宁可留下可观测的空洞，也不假装做过。
"""

from __future__ import annotations

from dataclasses import dataclass

from .models import Action, FactCategory


def _seed(verb: str, target: str, success: str) -> Action:
    return Action(
        verb=verb,
        target=target,
        evidence_sink=f"evidence/{verb}",
        success_criteria=success,
    )


@dataclass(frozen=True, slots=True)
class Dimension:
    key: str
    label: str
    category: FactCategory
    goal: str
    seeds: tuple[Action, ...]
    exit_criteria: str


DIMENSIONS: tuple[Dimension, ...] = (
    Dimension(
        key="entry",
        label="① 入口与路由",
        category=FactCategory.ENTRY,
        goal="把目标所有可达入口摊开：页面、表单、API、JS 中写死的端点",
        seeds=(
            _seed("crawl", "GET /", "根路径可访问并产出至少一条入口事实"),
            _seed(
                "crawl",
                "GET /robots.txt /sitemap.xml /swagger-ui.html",
                "常见入口文件的响应状态码已记录",
            ),
            _seed("recon", "js:extract", "从首页 JS 中提取 ≥1 个后端端点或记录为空"),
        ),
        exit_criteria="入口清单已落板，且无未认领的 entry 方向",
    ),
    Dimension(
        key="service",
        label="② 暴露服务与端口",
        category=FactCategory.SERVICE,
        goal="识别服务端技术栈、版本、调试端点与隐藏方法",
        seeds=(
            _seed(
                "scan",
                "scan:auto",
                "记录开放端口；nmap 未安装或端口未授权时记为空",
            ),
            _seed("probe", "HEAD /", "记录 Server / X-Powered-By 等指纹"),
            _seed(
                "probe",
                "GET /actuator /actuator/env /debug /console",
                "调试类端点逐个记录状态码",
            ),
            _seed("probe", "OPTIONS /", "记录 Allow 头与支持的方法"),
        ),
        exit_criteria="技术栈指纹与调试端点结论已落板",
    ),
    Dimension(
        key="authz",
        label="③ 越权路径",
        category=FactCategory.AUTHZ,
        goal="验证水平/垂直越权：改 id、强制浏览、方法覆盖",
        seeds=(
            _seed("probe", "GET /admin /manage /api/admin", "未登录访问管理路径的响应"),
            _seed(
                "probe",
                "GET /user?id=1 /user?id=2 /user?id=3",
                "同一会话下取到不同用户对象",
            ),
            _seed("forge", "GET /admin?role=admin", "带越权参数访问管理路径的响应"),
        ),
        exit_criteria="越权方向已验证或确认不可达",
    ),
    Dimension(
        key="file_trust",
        label="④ 文件与路径",
        category=FactCategory.FILE_TRUST,
        goal="路径穿越、任意文件读取、上传与下载的可控性",
        seeds=(
            _seed("probe", "GET /download?file=readme.txt", "下载接口的行为基线"),
            _seed("probe", "GET /file?name=readme.txt /backup.zip", "同类文件参数的响应"),
            _seed("probe", "GET /.git/config", "敏感文件可读性"),
        ),
        exit_criteria="文件类方向已验证或确认不可达",
    ),
    Dimension(
        key="client_sink",
        label="⑤ 前端与浏览器层",
        category=FactCategory.CLIENT_SINK,
        goal="反射型/存储型 XSS、DOM sink、CORS 与 postMessage",
        seeds=(
            _seed("inject", "GET /search?q=hello", "标记串是否被原样回显且未编码"),
            _seed("inject", "GET /?q=hello", "根路径参数是否反射"),
            _seed("recon", "js:extract", "列出 JS 中 innerHTML / eval 等 sink"),
        ),
        exit_criteria="前端注入面已覆盖或确认无 sink",
    ),
    Dimension(
        key="parser",
        label="⑥ 协议与解析器",
        category=FactCategory.PARSER,
        goal="Content-Type 混淆、XML/JSON 解析、模板语法探测",
        seeds=(
            _seed("mutate", "POST /api/login", "换内容类型后的行为差异"),
            _seed("mutate", "GET /item?id=1", "参数类型篡改后的报错内容"),
            _seed("inject", "GET /api/users", "接口是否接受非预期格式"),
        ),
        exit_criteria="解析器方向已验证或确认不可达",
    ),
    Dimension(
        key="supply",
        label="⑦ 供应链与组件",
        category=FactCategory.SUPPLY,
        goal="前端库版本、服务端组件版本、source map 与已知 CVE",
        seeds=(
            _seed("probe", "GET /package.json /composer.lock /static/app.js", "依赖清单是否暴露"),
            _seed("recon", "js:extract", "识别 ≥1 个第三方库及其版本"),
            _seed("probe", "GET /", "响应头中的框架指纹"),
        ),
        exit_criteria="组件清单已落板或确认不可得",
    ),
    Dimension(
        key="credential",
        label="⑧ 凭证与会话",
        category=FactCategory.CREDENTIAL,
        goal="Cookie 属性、JWT 结构、登录接口、URL 中的 token",
        seeds=(
            _seed("probe", "GET /", "Cookie 的 HttpOnly/Secure/SameSite 已记录"),
            _seed("probe", "POST /api/login", "登录接口的响应与 Set-Cookie"),
            _seed("probe", "GET /login /api/auth /oauth/token", "登录入口状态码已记录"),
        ),
        exit_criteria="会话机制结论已落板",
    ),
    Dimension(
        key="data_exposure",
        label="⑨ 数据暴露与隐私",
        category=FactCategory.DATA_EXPOSURE,
        goal=".env/.git/备份文件、报错堆栈、目录列举、接口中的 PII",
        seeds=(
            _seed("probe", "GET /.env /.git/config /config.json", "敏感文件响应状态码"),
            _seed("probe", "GET /api/users", "响应中是否含手机号/邮箱等 PII"),
            _seed("inject", "GET /error?x=1", "响应是否泄露堆栈"),
        ),
        exit_criteria="数据暴露方向已覆盖",
    ),
    Dimension(
        key="lifecycle",
        label="⑩ 业务逻辑与生命周期",
        category=FactCategory.LIFECYCLE,
        goal="注册/找回/支付等状态流转、并发与参数篡改",
        seeds=(
            _seed("mutate", "GET /cart?qty=-1", "负数或超界值是否被接受"),
            _seed("mutate", "POST /api/order", "重复提交是否产生重复副作用"),
            _seed("probe", "GET /reset?token=abc", "找回 token 的可重放性"),
        ),
        exit_criteria="业务逻辑方向已覆盖或确认无入口",
    ),
)

DIMENSION_BY_KEY: dict[str, Dimension] = {d.key: d for d in DIMENSIONS}
CATEGORY_TO_DIMENSION: dict[FactCategory, str] = {
    d.category: d.key for d in DIMENSIONS
}


def dimension_for_category(category: FactCategory) -> str:
    return CATEGORY_TO_DIMENSION.get(category, "")


def seed_intents(dimension: Dimension) -> list[Action]:
    return list(dimension.seeds)
