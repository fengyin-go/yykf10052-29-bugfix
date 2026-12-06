"""证书吊销领域服务：吊销确认是证书停用事实的入口。

确认成功后沿既有调用链（路由 → ``run_action`` → 基类状态流转 → ``after_action``）
在同一个跨模块事务里核对签名结果：只按精确证书编号关联，把匹配结果落为
「已失效 + 待复核」并挂接实际采用的吊销依据；重复确认幂等，保留首次吊销原因。
"""
from __future__ import annotations

from app.services import cert_link
from app.services.base import BaseModuleService
from app.store import store


class RevokeService(BaseModuleService):
    MODULE = "revoke"
    ENTITY = "吊销"
    OPERATION_TERM = "吊销确认"
    ACTION_HOLD = None
    LIST_FIELDS = ["吊销编号", "证书编号", "吊销原因", "吊销日期", "失效结果清单", "负责人", "附注"]
    REQUIRED_FIELDS = ["吊销编号", "证书编号", "吊销原因"]
    STATUS_ORDER = ["草稿", "待确认", "已确认", "已撤回"]
    ACTION_RULES = {"吊销确认": "已确认", "提交确认": "待确认", "撤回记录": "已撤回"}
    NEGATIVE_ACTIONS = ["撤回记录"]

    def run_action(self, entry_id: int, action: str):
        # 吊销行与签名结果行在同一事务内更新，联动失败则一起回滚。
        with store.edit_many([self.MODULE, cert_link.RESULT_MODULE]):
            return self._run_action(entry_id, action)

    def after_action(self, entry, action) -> str | None:
        if action != "吊销确认":
            return None

        result_rows = store.rows(cert_link.RESULT_MODULE)
        affected = cert_link.sync_revocation(entry, result_rows)
        cert_link.attach_revoke_view(entry, result_rows)

        cert = cert_link.norm_cert(entry.get(cert_link.CERT_FIELD))
        code = str(entry.get("吊销编号") or entry.get("id") or "")
        reason = str(entry.get("吊销原因") or "").strip()
        first_time = entry.get(cert_link.BASIS_TIME_FIELD) or ""

        if affected:
            refs = "、".join(
                str(row.get("结果编号") or row.get("id")) for row in affected
            )
            return (
                f"吊销 {code} 已确认生效（证书 {cert}，首次生效时间 {first_time}，"
                f"原吊销原因：{reason}）；已按精确证书编号核对 {len(affected)} 条签名结果"
                f"（{refs}）为已失效并转入待复核清单，依据可在结果详情回查；"
                f"重复确认沿用同一吊销编号与首次原因，不产生重复失效记录"
            )
        return (
            f"吊销 {code} 已确认生效（证书 {cert}，原因：{reason}）；"
            f"当前没有证书编号精确匹配的签名结果，其他证书结果不受影响"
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
        result_rows = store.rows(cert_link.RESULT_MODULE)
        for item in items:
            cert_link.attach_revoke_view(item, result_rows)
        return items, total

    def get_entry(self, entry_id: int) -> dict | None:
        entry = super().get_entry(entry_id)
        if entry is None:
            return None
        cert_link.attach_revoke_view(entry, store.rows(cert_link.RESULT_MODULE))
        return entry
