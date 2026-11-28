"""工具插件目录。

每个模块导出一个 `TOOL = ToolSpec(...)` 和一个 `async def run(ctx, target, verb)`。
放进这个目录即自动注册，不需要改任何核心文件。

现有插件：
    http    内置 HTTP 探测 + 参数检查（兜底）
    js      首页 JS 端点提取
    authz   跨身份对比
    nmap    端口扫描
    nuclei  模板扫描
"""
