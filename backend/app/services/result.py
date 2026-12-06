"""签名结果领域服务：字段、状态和动作来自业务配置，数据处理骨架由基类复用。

登记与「结果确认」受理都沿既有调用链核对证书吊销事实：

* 结果通过 ``证书编号`` 与已确认吊销精确关联（不看签名值文本）；
* 命中停用依据时，``验签状态`` 落为 ``已失效``、``复核状态`` 落为 ``待复核``，
  工作流回到 ``待确认`` 待复核清单，并挂接实际采用的吊销编号与首次吊销原因；
* 读路径（列表/详情）再做一次叠加核对，保证历史数据与既有查询同样能查到失效结论。
"""
from __future__ import annotations

from app.services import cert_link
from app.services.base import BaseModuleService
from app.store import store


class ResultService(BaseModuleService):
    MODULE = "result"
    ENTITY = "签名结果"
    OPERATION_TERM = "结果确认"
    ACTION_HOLD = None
    LIST_FIELDS = [
        "结果编号",
        "证书编号",
        "签名值",
        "签名时间",
        "验签状态",
        "复核状态",
        "吊销编号",
        "吊销原因",
        "负责人",
        "附注",
    ]
    REQUIRED_FIELDS = ["结果编号", "签名值", "签名时间"]
    STATUS_ORDER = ["草稿", "待确认", "已确认", "已撤回"]
    ACTION_RULES = {"结果确认": "已确认", "提交确认": "待确认", "撤回记录": "已撤回"}
    NEGATIVE_ACTIONS = ["撤回记录"]

    def _revoke_rows(self) -> list[dict]:
        return store.rows(cert_link.REVOKE_MODULE)

    def _apply_revocation_link(self, entry: dict) -> dict | None:
        """按精确证书号核对已确认吊销；命中则落失效结论与待复核清单。"""
        revoke = cert_link.effective_revocation(entry.get(cert_link.CERT_FIELD), self._revoke_rows())
        if revoke is None:
            return None
        cert_link.link_result(entry, revoke)
        cert_link.route_to_review(entry)
        return revoke

    def after_create(self, entry) -> None:
        # 停用生效后迟到的同证书结果，登记即被核对，不能再原样显示有效。
        self._apply_revocation_link(entry)

    def after_action(self, entry, action) -> str | None:
        if action != "结果确认":
            return None
        revoke = self._apply_revocation_link(entry)
        if revoke is None:
            return None
        cert = cert_link.norm_cert(entry.get(cert_link.CERT_FIELD))
        code = str(revoke.get("吊销编号") or revoke.get("id") or "")
        reason = str(revoke.get(cert_link.BASIS_REASON_FIELD) or "").strip()
        result_code = entry.get("结果编号") or entry.get("id")
        return (
            f"结果 {result_code} 受理核对：证书 {cert} 的吊销已确认"
            f"（停用依据 {code}：{reason}），验签结论为已失效，"
            f"已落入待复核清单，不能按有效签收"
        )

    def list_entries(
        self,
        *,
        filters: dict[str, str] | None = None,
        keyword: str | None = None,
        status: str | None = None,
        page: int = 1,
        size: int = 20,
    ) -> tuple[list[dict], int]:
        items, total = super().list_entries(
            filters=filters, keyword=keyword, status=status, page=page, size=size
        )
        revoke_rows = self._revoke_rows()
        for item in items:
            cert_link.overlay_result(item, revoke_rows)
        return items, total

    def get_entry(self, entry_id: int) -> dict | None:
        entry = super().get_entry(entry_id)
        if entry is None:
            return None
        cert_link.overlay_result(entry, self._revoke_rows())
        return entry
