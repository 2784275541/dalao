"""大佬 —— 面向 Web 黑盒的漏洞挖掘 Agent 内核。

架构对标《框架说明》里描述的参考架构：

    * 黑板（Fact / Intent / Hint）+ 单写者调度器 + 无状态 Worker
    * Guardian 八层确定性质量门（现象与漏洞分离）
    * Reason（收敛）/ Metacog（发散）双 Agent 正交
    * 十维攻击面模型强制覆盖
    * 所有出站流量经过唯一的 EgressGuard（scope 白名单 / 限速 / 审计）

与文档的差异只有一处：把「客户端灰盒」换成「Web 黑盒」，
因此攻击面维度和工具链按 Web 场景重写，其余设计不改。
"""

__version__ = "0.1.0"
