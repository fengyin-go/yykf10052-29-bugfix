"""证书吊销 ↔ 签名结果 的精确核对链路。

证书吊销记录是「证书停用」事实的唯一来源：

* 只有 ``status == 已确认`` 的吊销记录参与核对，草稿/待确认吊销不产生任何影响；
* 关联键是签名结果上的 ``证书编号`` 与吊销记录上的 ``证书编号``，
  去首尾空白后**精确相等**——绝不使用签名值文本包含关系，
  因此「C52 的签名值里恰好出现 C51」不会误伤 C52；
* 核对结论幂等地落到签名结果的 ``验签状态=已失效``、``复核状态=待复核``
  以及实际采用的停用依据（吊销编号 + 首次吊销原因）上；
* 吊销单上的结果引用视图按结果 id 去重，重复确认/重查重投同一吊销编号
  不会产生重复失效记录，第一次生效的吊销原因始终保留在原吊销行上。

本模块只做纯数据核对与就地标注，不开启事务；事务边界由各领域服务通过
``store.edit`` / ``store.edit_many`` 控制，保证跨模块联动要么全部落库要么全部回滚。
"""
from __future__ import annotations

from datetime import datetime
from typing import Any

CERT_FIELD = "证书编号"

RESULT_MODULE = "result"
REVOKE_MODULE = "revoke"

STATUS_CONFIRMED = "已确认"
STATUS_INVALID = "已失效"
STATUS_REVIEW = "待复核"
STATUS_PENDING = "待确认"

# 签名结果行上承载的核对字段。
ORIGINAL_VERIFY_FIELD = "原始验签状态"
REVIEW_FIELD = "复核状态"
BASIS_CODE_FIELD = "吊销编号"
BASIS_REASON_FIELD = "吊销原因"
BASIS_TIME_FIELD = "吊销确认时间"
BASIS_TEXT_FIELD = "失效依据"

# 吊销行上承载的结果引用视图字段。
LINKED_RESULTS_FIELD = "关联结果"
INVALID_LIST_FIELD = "失效结果清单"

_HISTORY_SIGNOFF_FIELD = "历史签收状态"


def norm_cert(value: Any) -> str:
    """证书号归一化：仅去首尾空白，保留大小写与内部字符，保证精确区分 C51/C52。"""
    return str(value or "").strip()


def now_text() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def is_confirmed_revoke(row: dict[str, Any]) -> bool:
    return row.get("status") == STATUS_CONFIRMED and bool(norm_cert(row.get(CERT_FIELD)))


def confirmed_revocations(revoke_rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [row for row in revoke_rows if is_confirmed_revoke(row)]


def effective_revocation(
    cert_no: Any, revoke_rows: list[dict[str, Any]]
) -> dict[str, Any] | None:
    """返回某证书第一次生效（id 最小的已确认）的吊销依据；无匹配返回 None。"""
    cert = norm_cert(cert_no)
    if not cert:
        return None
    matches = [
        row
        for row in confirmed_revocations(revoke_rows)
        if norm_cert(row.get(CERT_FIELD)) == cert
    ]
    if not matches:
        return None
    return min(matches, key=lambda row: int(row.get("id", 0) or 0))


def basis_text(revoke: dict[str, Any]) -> str:
    """拼出可直接阅读的停用依据，让两个入口都能辨认实际采用的吊销原因。"""
    code = str(revoke.get(BASIS_CODE_FIELD) or revoke.get("id") or "").strip()
    reason = str(revoke.get(BASIS_REASON_FIELD) or "").strip()
    cert = norm_cert(revoke.get(CERT_FIELD))
    if reason:
        return f"证书 {cert} 已按吊销单 {code} 停用，吊销原因：{reason}"
    return f"证书 {cert} 已按吊销单 {code} 停用"


def link_result(row: dict[str, Any], revoke: dict[str, Any]) -> dict[str, Any]:
    """把一条签名结果关联到实际采用的吊销依据，并把验签结论落为已失效。

    幂等：多次调用结果相同；首次关联时保存登记时的原始验签结论（如「有效」），
    兼容历史签收状态，不覆盖第一次的吊销原因。
    """
    # 保留登记时的原始验签状态（例如原样登记的“有效”），供历史核对。
    if not row.get(ORIGINAL_VERIFY_FIELD):
        current = row.get("验签状态")
        if current not in (None, "", STATUS_INVALID):
            row[ORIGINAL_VERIFY_FIELD] = current

    row["验签状态"] = STATUS_INVALID
    row[REVIEW_FIELD] = STATUS_REVIEW
    row[BASIS_CODE_FIELD] = str(revoke.get(BASIS_CODE_FIELD) or revoke.get("id") or "").strip()
    row[BASIS_REASON_FIELD] = str(revoke.get(BASIS_REASON_FIELD) or "").strip()
    row[BASIS_TIME_FIELD] = revoke.get(BASIS_TIME_FIELD) or ""
    row[BASIS_TEXT_FIELD] = basis_text(revoke)
    row["abnormal"] = True
    return row


def route_to_review(row: dict[str, Any]) -> dict[str, Any]:
    """把结果移入待复核清单（工作流回到“待确认”，pending 计入待处理）。

    若该结果此前已签收（状态为已确认），先把历史签收状态留存到
    ``历史签收状态``，避免停用核对冲掉既有签收事实与既有查询。
    """
    if row.get("status") == STATUS_CONFIRMED and not row.get(_HISTORY_SIGNOFF_FIELD):
        row[_HISTORY_SIGNOFF_FIELD] = STATUS_CONFIRMED
    row["status"] = STATUS_PENDING
    row["pending"] = True
    row["abnormal"] = True
    return row


def overlay_result(
    row: dict[str, Any], revoke_rows: list[dict[str, Any]]
) -> dict[str, Any]:
    """读路径核对：按精确证书号叠加已确认吊销结论（不改变工作流状态）。"""
    revoke = effective_revocation(row.get(CERT_FIELD), revoke_rows)
    if revoke is None:
        return row
    return link_result(row, revoke)


def attach_revoke_view(
    revoke: dict[str, Any], result_rows: list[dict[str, Any]]
) -> dict[str, Any]:
    """在吊销行上挂接“已失效结果引用”视图与可读清单。

    仅已确认吊销产生引用；按结果 id/结果编号去重，重查、重投同一吊销编号
    都得到同一份引用，不会出现重复失效记录。
    """
    cert = norm_cert(revoke.get(CERT_FIELD))
    refs: list[dict[str, Any]] = []
    if revoke.get("status") == STATUS_CONFIRMED and cert:
        for row in result_rows:
            if norm_cert(row.get(CERT_FIELD)) != cert:
                continue
            verify_status = row.get("验签状态") or STATUS_INVALID
            if verify_status != STATUS_INVALID:
                # 吊销确认即停用事实，精确匹配的结果在核对视图中一律为已失效。
                verify_status = STATUS_INVALID
            refs.append(
                {
                    "id": row.get("id"),
                    "结果编号": row.get("结果编号", ""),
                    "证书编号": cert,
                    "验签状态": verify_status,
                }
            )

    deduped: list[dict[str, Any]] = []
    seen: set[Any] = set()
    for ref in refs:
        key = ref.get("id") if ref.get("id") is not None else ref.get("结果编号")
        if key in seen:
            continue
        seen.add(key)
        deduped.append(ref)

    revoke[LINKED_RESULTS_FIELD] = deduped
    revoke[INVALID_LIST_FIELD] = "、".join(
        f'{ref["结果编号"] or ref["id"]}（{ref["验签状态"]}）' for ref in deduped
    )
    return revoke


def sync_revocation(
    revoke: dict[str, Any], result_rows: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """吊销确认生效后的联动：标注全部精确匹配的结果并迁入待复核清单。

    返回受影响的结果行；同一吊销重复确认时幂等，不新增记录、不重复挂接。
    """
    if revoke.get("status") != STATUS_CONFIRMED:
        return []
    cert = norm_cert(revoke.get(CERT_FIELD))
    if not cert:
        return []

    # 第一次生效的确认时间只写一次；重试确认不覆盖，原吊销原因本就保存在行内。
    revoke.setdefault(BASIS_TIME_FIELD, now_text())

    affected: list[dict[str, Any]] = []
    for row in result_rows:
        if norm_cert(row.get(CERT_FIELD)) != cert:
            continue
        link_result(row, revoke)
        route_to_review(row)
        affected.append(row)

    attach_revoke_view(revoke, result_rows)
    return affected
