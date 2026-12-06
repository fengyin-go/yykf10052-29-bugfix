"""证书管理领域服务：字段、状态和动作来自业务配置，数据处理骨架由基类复用。

证书停用事实由「证书吊销」模块的确认动作维护，并通过
``app.services.cert_link`` 按精确证书编号核对签名结果；
本模块只负责证书台账自身的状态流转，不按签名值文本做跨模块判定。
"""
from __future__ import annotations

from app.services.base import BaseModuleService


class CertificateService(BaseModuleService):
    MODULE = "certificate"
    ENTITY = "证书"
    OPERATION_TERM = "证书确认"
    ACTION_HOLD = None
    LIST_FIELDS = ["证书编号", "证书类型", "颁发机构", "有效期至", "负责人", "附注"]
    REQUIRED_FIELDS = ["证书编号", "证书类型", "颁发机构"]
    STATUS_ORDER = ["草稿", "待确认", "已确认", "已撤回"]
    ACTION_RULES = {"证书确认": "已确认", "提交确认": "待确认", "撤回记录": "已撤回"}
    NEGATIVE_ACTIONS = ["撤回记录"]
