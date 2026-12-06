"""S11 回归：证书吊销确认与签名结果验签的精确衔接。

覆盖验收场景：
- C51 吊销确认后，证书编号精确匹配且原样登记为“有效”的 C51 结果必须可查为已失效，
  并关联实际采用的吊销编号/首次原因，落入待复核清单；
- C52 的签名值文本恰好包含 C51，但证书编号是 C52，不得被误伤；
- 待确认（未确认）的 C53 吊销不改变任何结果；
- 吊销确认回包中断后重试同一吊销编号：首次原因/生效时间保留、引用不重复；
- 停用后迟到的同证书新结果在登记与“结果确认”后都不能显示有效；
- 停用前已签收的历史结果被核对回待复核清单，但保留历史签收状态。
"""
from __future__ import annotations

import pytest

import app.services.base as base_module
import app.services.result as result_module
import app.services.revoke as revoke_module
import app.store as store_module
from app.services import SERVICES
from app.store import Store


@pytest.fixture
def services(tmp_path, monkeypatch):
    # 每个用例使用独立的临时 SQLite 仓库，避免污染默认 runtime 库。
    monkeypatch.setenv("WORKBENCH_DB", str(tmp_path / "s11-link.sqlite3"))
    fresh_store = Store()
    monkeypatch.setattr(store_module, "store", fresh_store)
    monkeypatch.setattr(base_module, "store", fresh_store)
    monkeypatch.setattr(revoke_module, "store", fresh_store)
    monkeypatch.setattr(result_module, "store", fresh_store)
    return SERVICES


def _result(svc, code: str, cert: str, signature: str, verify: str = "有效"):
    entry, missing = svc.create_entry(
        {
            "结果编号": code,
            "证书编号": cert,
            "签名值": signature,
            "签名时间": "2026-12-06 09:00:00",
            "验签状态": verify,
            "负责人": "签名员",
            "附注": "S11 回归",
        }
    )
    assert not missing, missing
    return entry


def _revoke(svc, code: str, cert: str, reason: str, status_action: str | None = None):
    entry, missing = svc.create_entry(
        {
            "吊销编号": code,
            "证书编号": cert,
            "吊销原因": reason,
            "吊销日期": "2026-12-06",
            "负责人": "验收员",
            "附注": "S11 回归",
        }
    )
    assert not missing, missing
    if status_action:
        entry, message = svc.run_action(entry["id"], status_action)
        assert entry is not None, message
    return entry


def test_confirmed_c51_revocation_invalidates_only_exact_cert_match(services):
    revoke_svc = services["revoke"]
    result_svc = services["result"]

    rev51 = _revoke(revoke_svc, "REVO-C51", "C51", "C51首次吊销原因")
    r51 = _result(result_svc, "RESU-C51", "C51", "SIG-C51")
    # C52 的签名值文本里恰好出现 C51，靠签名文本判定会误伤。
    r52 = _result(result_svc, "RESU-C52", "C52", "SIG-C52-TEXT-CONTAINS-C51")

    # 一条待确认吊销（C53）及其结果：任何东西都不应被改变。
    _revoke(revoke_svc, "REVO-C53-PEND", "C53", "C53待确认原因", "提交确认")
    r53 = _result(result_svc, "RESU-C53", "C53", "SIG-C53")

    confirmed, message = revoke_svc.run_action(rev51["id"], "吊销确认")
    assert confirmed["status"] == "已确认"
    assert "C51首次吊销原因" in message

    g51 = result_svc.get_entry(r51["id"])
    assert g51["验签状态"] == "已失效"
    assert g51["原始验签状态"] == "有效"
    assert g51["复核状态"] == "待复核"
    assert g51["status"] == "待确认"
    assert g51["pending"] is True
    assert g51["abnormal"] is True
    assert g51["吊销编号"] == "REVO-C51"
    assert g51["吊销原因"] == "C51首次吊销原因"
    assert "REVO-C51" in g51["失效依据"] and "C51首次吊销原因" in g51["失效依据"]

    g52 = result_svc.get_entry(r52["id"])
    assert g52["验签状态"] == "有效"
    assert not g52.get("吊销编号")
    assert not g52.get("复核状态")

    g53 = result_svc.get_entry(r53["id"])
    assert g53["验签状态"] == "有效"
    assert not g53.get("吊销编号")

    rv = revoke_svc.get_entry(rev51["id"])
    assert {ref["id"] for ref in rv["关联结果"]} == {r51["id"]}
    assert "RESU-C51（已失效）" in rv["失效结果清单"]
    assert "RESU-C52" not in rv["失效结果清单"]

    # 回包中断后重试同一吊销编号：幂等，首次原因/时间保留，引用不重复。
    retry, _ = revoke_svc.run_action(rev51["id"], "吊销确认")
    assert retry["吊销原因"] == "C51首次吊销原因"
    assert retry["吊销确认时间"] == confirmed["吊销确认时间"]
    assert len(retry["关联结果"]) == 1

    queried, total = revoke_svc.list_entries(keyword="REVO-C51")
    assert total == 1 and queried[0]["吊销原因"] == "C51首次吊销原因"
    assert len(queried[0]["关联结果"]) == 1

    # 既有查询通道：按精确证书号 / 失效状态 / 复核状态 / 工作流状态都能查到。
    by_cert, cert_total = result_svc.list_entries(filters={"证书编号": "C51"})
    assert cert_total == 1 and by_cert[0]["id"] == r51["id"]
    invalid, _ = result_svc.list_entries(filters={"验签状态": "已失效"})
    assert any(row["id"] == r51["id"] for row in invalid)
    review, _ = result_svc.list_entries(filters={"复核状态": "待复核"})
    assert any(row["id"] == r51["id"] for row in review)
    pending, _ = result_svc.list_entries(status="待确认")
    assert any(row["id"] == r51["id"] for row in pending)


def test_late_same_cert_result_after_revocation_never_shows_valid(services):
    revoke_svc = services["revoke"]
    result_svc = services["result"]
    rev51 = _revoke(revoke_svc, "REVO-C51-LATE", "C51", "迟到场景采用的吊销原因")
    revoke_svc.run_action(rev51["id"], "吊销确认")

    late = _result(result_svc, "RESU-C51-LATE", "C51", "SIG-C51-LATE")
    assert late["验签状态"] == "已失效"
    assert late["原始验签状态"] == "有效"
    assert late["吊销原因"] == "迟到场景采用的吊销原因"

    acted, message = result_svc.run_action(late["id"], "结果确认")
    assert acted["验签状态"] == "已失效"
    assert acted["复核状态"] == "待复核"
    assert acted["吊销编号"] == "REVO-C51-LATE"
    assert "待复核" in message and "迟到场景采用的吊销原因" in message

    detail = result_svc.get_entry(late["id"])
    assert detail["验签状态"] == "已失效"

    # 再次重投原吊销编号：新旧两条引用各一次，无重复失效记录。
    again, _ = revoke_svc.run_action(rev51["id"], "吊销确认")
    assert sorted(ref["id"] for ref in again["关联结果"]) == sorted([late["id"]])
    items, total = result_svc.list_entries(page=1, size=200)
    c51_rows = [row for row in items if row.get("证书编号") == "C51"]
    assert total >= 1 and len(c51_rows) == 1
    assert c51_rows[0]["验签状态"] == "已失效"


def test_historical_signed_result_is_reviewed_with_signoff_preserved(services):
    revoke_svc = services["revoke"]
    result_svc = services["result"]

    r54 = _result(result_svc, "RESU-C54-OLD", "C54", "SIG-C54-OLD")
    signed, _ = result_svc.run_action(r54["id"], "结果确认")
    assert signed["status"] == "已确认" and signed["验签状态"] == "有效"

    rev54 = _revoke(revoke_svc, "REVO-C54", "C54", "C54历史吊销原因")
    revoke_svc.run_action(rev54["id"], "吊销确认")

    g54 = result_svc.get_entry(r54["id"])
    assert g54["验签状态"] == "已失效"
    assert g54["status"] == "待确认"
    assert g54["历史签收状态"] == "已确认"
    assert g54["吊销原因"] == "C54历史吊销原因"

    rv = revoke_svc.get_entry(rev54["id"])
    assert [ref["id"] for ref in rv["关联结果"]] == [r54["id"]]


def test_other_cert_revocation_does_not_touch_c52(services):
    revoke_svc = services["revoke"]
    result_svc = services["result"]
    r52 = _result(result_svc, "RESU-C52-KEEP", "C52", "SIG-C52-KEEP")
    rev99 = _revoke(revoke_svc, "REVO-C99", "C99", "无关证书吊销")
    revoke_svc.run_action(rev99["id"], "吊销确认")
    g52 = result_svc.get_entry(r52["id"])
    assert g52["验签状态"] == "有效"
    assert not g52.get("吊销编号")
