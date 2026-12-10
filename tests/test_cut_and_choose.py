import copy
import hashlib
import json
from contextlib import contextmanager
from pathlib import Path

import pytest


SDK = "v0.6.0-rc5"
ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "fixtures"

RULE_DESC = (
    "If any asset specification explicitly declares a mandatory operational dependency on another listed estate asset, "
    "both assets must be placed in the same bundle. Splitting them across Bundle A and Bundle B is a VIOLATION. "
    "If any asset specification states dependencies are TBD or undetermined, return UNCLEAR."
)

T_OPEN = "2030-02-01T10:00:00Z"
T_CUT_SHORT = "2030-02-01T11:00:00Z"
T_CHOOSE_SHORT = "2030-02-01T11:30:00Z"
T_AFTER_CUT_SHORT = "2030-02-01T11:05:00Z"
T_AFTER_CHOOSE_SHORT = "2030-02-01T11:35:00Z"
T_CUT_DL = "2030-02-01T14:00:00Z"
T_CHOOSE = "2030-02-01T15:00:00Z"
T_CHOOSE_DL = "2030-02-01T18:00:00Z"
T_AFTER_CHOOSE = "2030-02-01T18:05:00Z"
T_TOO_FAR = "2030-02-02T12:00:00Z"


def addr(value) -> str:
    return "0x" + value.hex() if isinstance(value, bytes) else str(value).lower()


def sha256_bytes(raw: bytes) -> str:
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def fixture_bytes(name: str) -> bytes:
    return (FIXTURES / name).read_bytes()


def url_for(name: str) -> str:
    return f"https://raw.githubusercontent.com/JWattjr/semantic-cut-and-choose/main/fixtures/{name}"


def case1_assets():
    files = [
        ("api_server", "c1_api_server.txt"),
        ("auth_keys", "c1_auth_keys.txt"),
        ("analytics_dash", "c1_analytics_dash.txt"),
        ("public_docs", "c1_public_docs.txt"),
    ]
    return [
        {"asset_id": aid, "url": url_for(fname), "expected_sha256": sha256_bytes(fixture_bytes(fname)), "_bytes": fixture_bytes(fname)}
        for aid, fname in files
    ]


def case2_assets():
    files = [
        ("core_node", "c2_core_node.txt"),
        ("legacy_bridge", "c2_legacy_bridge_unclear.txt"),
    ]
    return [
        {"asset_id": aid, "url": url_for(fname), "expected_sha256": sha256_bytes(fixture_bytes(fname)), "_bytes": fixture_bytes(fname)}
        for aid, fname in files
    ]


def case3_clean_assets():
    files = [
        ("analytics_dash", "c1_analytics_dash.txt"),
        ("public_docs", "c1_public_docs.txt"),
    ]
    return [
        {"asset_id": aid, "url": url_for(fname), "expected_sha256": sha256_bytes(fixture_bytes(fname)), "_bytes": fixture_bytes(fname)}
        for aid, fname in files
    ]


def strip_bytes(assets):
    return [{k: v for k, v in item.items() if k != "_bytes"} for item in assets]


def default_rules():
    return [{"rule_id": "R1_NO_DEPENDENCY_SEVERANCE", "description": RULE_DESC}]


def deploy(vm, deployer, owner, max_active=2, max_per_addr=1, max_dur=43200):
    vm.sender = owner
    vm.warp(T_OPEN)
    return deployer("contracts/semantic_cut_and_choose.py", max_active, max_per_addr, max_dur, sdk_version=SDK)


def assert_conserved(contract):
    acct = contract.get_accounting()
    assert acct["synthetic_units_only"] is True
    assert acct["conserved"] is True
    assert acct["total_held"] == acct["total_bonds_in"] - acct["total_paid_out"]
    assert acct["outstanding_bond_liabilities"] == (
        acct["outstanding_divider_liabilities"] + acct["outstanding_chooser_liabilities"]
    )
    assert acct["outstanding_bond_liabilities"] == acct["total_held"]
    assert min(
        acct["total_bonds_in"],
        acct["total_paid_out"],
        acct["total_held"],
        acct["outstanding_divider_liabilities"],
        acct["outstanding_chooser_liabilities"],
    ) >= 0
    assert acct["active_case_count"] == len(contract.list_active_cases())
    return acct


@contextmanager
def assert_reverts_unchanged(vm, contract, case_id: str | None, match: str):
    before = (
        contract.get_case(case_id) if case_id else None,
        contract.list_active_cases(),
        assert_conserved(contract),
    )
    with vm.expect_revert(match):
        yield
    after = (
        contract.get_case(case_id) if case_id else None,
        contract.list_active_cases(),
        assert_conserved(contract),
    )
    assert after == before


def approve_and_open(
    contract,
    vm,
    divider,
    chooser,
    case_id="CASE-001",
    assets=None,
    bond=100,
    slash_bps=2500,
    cut_dl=T_CUT_DL,
    choose_dl=T_CHOOSE_DL,
    title="Joint Cloud Platform Dissolution",
):
    assets = assets if assets is not None else case1_assets()
    assets_json = json.dumps(strip_bytes(assets))
    rules_json = json.dumps(default_rules())
    digest = contract.get_estate_digest(
        case_id, addr(divider), addr(chooser), title, assets_json, rules_json, bond, slash_bps, cut_dl, choose_dl
    )
    with vm.prank(chooser):
        contract.approve_estate(digest)
    assert contract.is_estate_approved(addr(chooser), digest) is True
    assert_conserved(contract)
    with vm.prank(divider):
        contract.open_case(case_id, addr(chooser), title, assets_json, rules_json, bond, slash_bps, cut_dl, choose_dl)
    assert contract.is_estate_approved(addr(chooser), digest) is False
    assert_conserved(contract)
    return assets, digest


def mock_audit(vm, assets, per_rule=None, raw_llm=None, overrides=None):
    vm.clear_mocks()
    overrides = overrides or {}
    for item in assets:
        ov = overrides.get(item["asset_id"], {})
        status = ov.get("status", 200)
        body = ov.get("body", item["_bytes"])
        vm.mock_web(item["url"].replace(".", r"\."), {"status": status, "body": body})
    if raw_llm is not None:
        vm.mock_llm(r"SEMANTIC CUT-AND-CHOOSE PARTITION VIABILITY AUDIT", raw_llm)
    elif per_rule is not None:
        vm.mock_llm(
            r"SEMANTIC CUT-AND-CHOOSE PARTITION VIABILITY AUDIT",
            json.dumps(json.dumps({"per_rule": per_rule})),
        )


def test_unilateral_proposal_tamper_revoke_and_replay_consume_zero_capacity(
    direct_vm, direct_deploy, direct_owner, direct_alice, direct_bob
):
    c = deploy(direct_vm, direct_deploy, direct_owner, max_active=2, max_per_addr=1, max_dur=43200)
    assets = case1_assets()
    a_json = json.dumps(strip_bytes(assets))
    r_json = json.dumps(default_rules())

    # Unilateral open_case without Chooser approval reverts and consumes zero capacity
    with direct_vm.prank(direct_alice), assert_reverts_unchanged(direct_vm, c, None, "chooser has not approved"):
        c.open_case("CASE-UNILAT", addr(direct_bob), "Unilateral Estate", a_json, r_json, 100, 2500, T_CUT_DL, T_CHOOSE_DL)
    assert c.list_active_cases() == []
    assert assert_conserved(c)["total_case_count"] == 0

    # Chooser approves exact digest; Divider tampering with bond_units (101 vs 100) reverts
    digest = c.get_estate_digest("CASE-TAMP", addr(direct_alice), addr(direct_bob), "Tampered Estate", a_json, r_json, 100, 2500, T_CUT_DL, T_CHOOSE_DL)
    with direct_vm.prank(direct_bob):
        c.approve_estate(digest)
    with direct_vm.prank(direct_alice), assert_reverts_unchanged(direct_vm, c, None, "chooser has not approved"):
        c.open_case("CASE-TAMP", addr(direct_bob), "Tampered Estate", a_json, r_json, 101, 2500, T_CUT_DL, T_CHOOSE_DL)

    # Chooser revokes approval; Divider can no longer activate even with exact params
    with direct_vm.prank(direct_bob):
        c.revoke_estate_approval(digest)
    assert c.is_estate_approved(addr(direct_bob), digest) is False
    with direct_vm.prank(direct_alice), assert_reverts_unchanged(direct_vm, c, None, "chooser has not approved"):
        c.open_case("CASE-TAMP", addr(direct_bob), "Tampered Estate", a_json, r_json, 100, 2500, T_CUT_DL, T_CHOOSE_DL)

    # Duration exceeding max_case_duration_seconds rejected
    far_digest = c.get_estate_digest("CASE-FAR", addr(direct_alice), addr(direct_bob), "Long Estate", a_json, r_json, 100, 2500, T_CUT_DL, T_TOO_FAR)
    with direct_vm.prank(direct_bob):
        c.approve_estate(far_digest)
    with direct_vm.prank(direct_alice), assert_reverts_unchanged(direct_vm, c, None, "max_case_duration_seconds"):
        c.open_case("CASE-FAR", addr(direct_bob), "Long Estate", a_json, r_json, 100, 2500, T_CUT_DL, T_TOO_FAR)


def test_multi_pair_capacity_saturation_permissionless_reclaim_reuse_and_delayed_withdrawals(
    direct_vm, direct_deploy, direct_owner, direct_alice, direct_bob, direct_charlie
):
    # Global cap=2, per-address cap=1 (strictly below global cap)
    c = deploy(direct_vm, direct_deploy, direct_owner, max_active=2, max_per_addr=1, max_dur=43200)
    d1, c1 = direct_alice, direct_bob
    d2, c2 = bytes.fromhex("21" * 20), bytes.fromhex("22" * 20)
    d3, c3 = bytes.fromhex("31" * 20), bytes.fromhex("32" * 20)
    outsider = direct_charlie

    # Pair 1 admits CASE-001 (bond 100, slash 25%)
    a1, _ = approve_and_open(c, direct_vm, d1, c1, "CASE-001", assets=case1_assets(), bond=100, slash_bps=2500)
    assert c.list_active_cases() == ["CASE-001"]
    assert c.get_active_count_for(addr(d1)) == 1
    assert c.get_active_count_for(addr(c1)) == 1

    # Pair 1 blocked from occupying a 2nd concurrent slot (per-address cap = 1 < global cap = 2)
    a_dup = json.dumps(strip_bytes(case3_clean_assets()))
    r_json = json.dumps(default_rules())
    dup_dig = c.get_estate_digest("CASE-P1B", addr(d1), addr(c1), "Second Pair1 Estate", a_dup, r_json, 50, 2500, T_CUT_DL, T_CHOOSE_DL)
    with direct_vm.prank(c1):
        c.approve_estate(dup_dig)
    with direct_vm.prank(d1), assert_reverts_unchanged(direct_vm, c, None, "per-address active case cap"):
        c.open_case("CASE-P1B", addr(c1), "Second Pair1 Estate", a_dup, r_json, 50, 2500, T_CUT_DL, T_CHOOSE_DL)

    # Pair 2 fills slot 2 with CASE-002 (bond 60, short cut deadline) -> global capacity FULL (2/2)
    approve_and_open(
        c, direct_vm, d2, c2, "CASE-002", assets=case2_assets(), bond=60, slash_bps=2500,
        cut_dl=T_CUT_SHORT, choose_dl=T_CHOOSE_SHORT, title="Short Deadline Estate"
    )
    assert c.list_active_cases() == ["CASE-001", "CASE-002"]
    acct = assert_conserved(c)
    assert acct["active_case_count"] == 2
    assert acct["outstanding_divider_liabilities"] == 160
    assert acct["outstanding_chooser_liabilities"] == 0

    # Pair 3 approves CASE-003, but open_case reverts while 2/2 slots are occupied
    a3 = case3_clean_assets()
    a3_json = json.dumps(strip_bytes(a3))
    dig3 = c.get_estate_digest("CASE-003", addr(d3), addr(c3), "Third Pair Estate", a3_json, r_json, 40, 2500, T_CUT_DL, T_CHOOSE_DL)
    with direct_vm.prank(c3):
        c.approve_estate(dig3)
    with direct_vm.prank(d3), assert_reverts_unchanged(direct_vm, c, None, "active case capacity reached"):
        c.open_case("CASE-003", addr(c3), "Third Pair Estate", a3_json, r_json, 40, 2500, T_CUT_DL, T_CHOOSE_DL)
    # Failed open_case left Chooser 3's approval intact
    assert c.is_estate_approved(addr(c3), dig3) is True

    # Poisoned cut + slash 25 on CASE-001 -> verify O(1) divider/chooser liability shift!
    with direct_vm.prank(d1):
        c.propose_partition("CASE-001", json.dumps(["api_server", "public_docs"]), json.dumps(["auth_keys", "analytics_dash"]))
    mock_audit(direct_vm, a1, per_rule=[{"rule_id": "R1_NO_DEPENDENCY_SEVERANCE", "status": "VIOLATION", "severed_assets": ["api_server", "auth_keys"]}])
    with direct_vm.prank(outsider):
        c.audit_partition("CASE-001")
    assert direct_vm.run_validator() is True
    acct = assert_conserved(c)
    assert acct["outstanding_divider_liabilities"] == 135
    assert acct["outstanding_chooser_liabilities"] == 25

    # Advance past CASE-002's cut_deadline; outsider permissionlessly reclaims slot via expire_case
    direct_vm.warp(T_AFTER_CUT_SHORT)
    with direct_vm.prank(outsider):
        exp2 = c.expire_case("CASE-002")
    assert exp2["status"] == "EXPIRED_UNRESOLVED"
    assert exp2["slot_released"] is True
    assert c.list_active_cases() == ["CASE-001"]
    assert c.get_active_count_for(addr(d2)) == 0
    assert c.get_active_count_for(addr(c2)) == 0

    # Pair 3 NOW admits CASE-003 into the reclaimed slot while CASE-002's bond (60) is still unpaid!
    with direct_vm.prank(d3):
        c.open_case("CASE-003", addr(c3), "Third Pair Estate", a3_json, r_json, 40, 2500, T_CUT_DL, T_CHOOSE_DL)
    assert c.list_active_cases() == ["CASE-001", "CASE-003"]
    acct = assert_conserved(c)
    assert acct["total_bonds_in"] == 200
    assert acct["outstanding_divider_liabilities"] == 175
    assert acct["outstanding_chooser_liabilities"] == 25
    assert acct["reclaimed_case_count"] == 1

    # Complete CASE-001 cleanly -> slot released while 75/25 remain unpaid
    with direct_vm.prank(d1):
        c.propose_partition("CASE-001", json.dumps(["api_server", "auth_keys"]), json.dumps(["analytics_dash", "public_docs"]))
    mock_audit(direct_vm, a1, per_rule=[{"rule_id": "R1_NO_DEPENDENCY_SEVERANCE", "status": "VIABLE", "severed_assets": []}])
    c.audit_partition("CASE-001")
    assert direct_vm.run_validator() is True
    with direct_vm.prank(c1):
        settled1 = c.choose_bundle("CASE-001", "A")
    assert settled1["slot_released"] is True
    assert c.list_active_cases() == ["CASE-003"]

    # Complete CASE-003 via permissionless timeout default_assign -> slot released
    with direct_vm.prank(d3):
        c.propose_partition("CASE-003", json.dumps(["analytics_dash"]), json.dumps(["public_docs"]))
    mock_audit(direct_vm, a3, per_rule=[{"rule_id": "R1_NO_DEPENDENCY_SEVERANCE", "status": "VIABLE", "severed_assets": []}])
    c.audit_partition("CASE-003")
    assert direct_vm.run_validator() is True
    direct_vm.warp(T_AFTER_CHOOSE)
    with direct_vm.prank(outsider):
        def3 = c.default_assign("CASE-003")
    assert def3["status"] == "SETTLED_DEFAULT"
    assert def3["slot_released"] is True
    assert c.list_active_cases() == []

    # Historical audits, ownership receipts, and delayed withdrawals remain intact across ALL 3 reclaimed cases
    assert len(c.get_audits("CASE-001")) == 2
    assert c.get_ownership("CASE-001")["ownership"] == {
        "api_server": addr(c1),
        "auth_keys": addr(c1),
        "analytics_dash": addr(d1),
        "public_docs": addr(d1),
    }
    assert c.get_ownership("CASE-003")["ownership"] == {
        "analytics_dash": addr(c3),
        "public_docs": addr(d3),
    }
    assert c.get_case("CASE-002")["status"] == "EXPIRED_UNRESOLVED"

    # Delayed withdrawals by all parties across all 3 reclaimed cases
    with direct_vm.prank(d1):
        assert c.withdraw_bond("CASE-001") == 75
    assert_conserved(c)
    with direct_vm.prank(c1):
        assert c.withdraw_bond("CASE-001") == 25
    assert_conserved(c)
    with direct_vm.prank(d2):
        assert c.withdraw_bond("CASE-002") == 60
    assert_conserved(c)
    with direct_vm.prank(d3):
        assert c.withdraw_bond("CASE-003") == 40
    final_acct = assert_conserved(c)
    assert final_acct["total_bonds_in"] == 200
    assert final_acct["total_paid_out"] == 200
    assert final_acct["outstanding_bond_liabilities"] == 0
    assert final_acct["active_case_count"] == 0
    assert final_acct["total_case_count"] == 3
    assert final_acct["reclaimed_case_count"] == 3

    # Replay withdraw reverts
    with direct_vm.prank(d1), assert_reverts_unchanged(direct_vm, c, "CASE-001", "already been withdrawn"):
        c.withdraw_bond("CASE-001")
    # Historical case_id cannot be overwritten even after reclamation
    with direct_vm.prank(c1):
        c.approve_estate(c.get_estate_digest("CASE-001", addr(d1), addr(c1), "Overwrite", a_dup, r_json, 10, 1000, T_CUT_DL, T_CHOOSE_DL))
    with direct_vm.prank(d1), assert_reverts_unchanged(direct_vm, c, "CASE-001", "already exists"):
        c.open_case("CASE-001", addr(c1), "Overwrite", a_dup, r_json, 10, 1000, T_CUT_DL, T_CHOOSE_DL)


def test_double_violation_closes_failed_slashed_and_releases_slot(
    direct_vm, direct_deploy, direct_owner, direct_alice, direct_bob
):
    c = deploy(direct_vm, direct_deploy, direct_owner, max_active=2, max_per_addr=1)
    assets, _ = approve_and_open(c, direct_vm, direct_alice, direct_bob, "CASE-FAIL2", bond=100, slash_bps=3000)

    for _ in (1, 2):
        with direct_vm.prank(direct_alice):
            c.propose_partition("CASE-FAIL2", json.dumps(["api_server", "public_docs"]), json.dumps(["auth_keys", "analytics_dash"]))
        mock_audit(direct_vm, assets, per_rule=[{"rule_id": "R1_NO_DEPENDENCY_SEVERANCE", "status": "VIOLATION", "severed_assets": ["api_server", "auth_keys"]}])
        c.audit_partition("CASE-FAIL2")
        assert direct_vm.run_validator() is True

    state = c.get_case("CASE-FAIL2")
    assert state["status"] == "FAILED_SLASHED"
    assert state["slot_released"] is True
    assert c.list_active_cases() == []
    assert state["divider_bond_remaining"] == 40
    assert state["chooser_slash_award"] == 60
    assert state["ownership"] == {}
    assert assert_conserved(c)["outstanding_divider_liabilities"] == 40
    assert assert_conserved(c)["outstanding_chooser_liabilities"] == 60

    with direct_vm.prank(direct_alice):
        assert c.withdraw_bond("CASE-FAIL2") == 40
    with direct_vm.prank(direct_bob):
        assert c.withdraw_bond("CASE-FAIL2") == 60
    assert assert_conserved(c)["outstanding_bond_liabilities"] == 0


def test_unclear_fails_closed_without_slash_and_blocks_choice(
    direct_vm, direct_deploy, direct_owner, direct_alice, direct_bob
):
    c = deploy(direct_vm, direct_deploy, direct_owner, max_active=2, max_per_addr=1)
    assets, _ = approve_and_open(c, direct_vm, direct_alice, direct_bob, "CASE-002", assets=case2_assets(), bond=80, slash_bps=2500)

    with direct_vm.prank(direct_alice):
        c.propose_partition("CASE-002", json.dumps(["core_node"]), json.dumps(["legacy_bridge"]))
    mock_audit(direct_vm, assets, per_rule=[{"rule_id": "R1_NO_DEPENDENCY_SEVERANCE", "status": "UNCLEAR", "severed_assets": []}])
    res = c.audit_partition("CASE-002")
    assert res["overall_status"] == "UNCLEAR"
    assert direct_vm.run_validator() is True

    state = c.get_case("CASE-002")
    assert state["status"] == "OPEN"
    assert state["divider_bond_remaining"] == 80
    assert state["chooser_slash_award"] == 0
    with direct_vm.prank(direct_bob), assert_reverts_unchanged(direct_vm, c, "CASE-002", "not open for bundle selection"):
        c.choose_bundle("CASE-002", "A")

    direct_vm.warp(T_CHOOSE)
    exp = c.expire_case("CASE-002")
    assert exp["status"] == "EXPIRED_UNRESOLVED"
    assert exp["slot_released"] is True
    assert c.list_active_cases() == []
    with direct_vm.prank(direct_alice):
        assert c.withdraw_bond("CASE-002") == 80
    with direct_vm.prank(direct_bob):
        assert c.withdraw_bond("CASE-002") == 0
    assert assert_conserved(c)["outstanding_bond_liabilities"] == 0


def test_adversarial_leader_forged_fields_rejected_by_validator(
    direct_vm, direct_deploy, direct_owner, direct_alice, direct_bob
):
    c = deploy(direct_vm, direct_deploy, direct_owner, max_active=2, max_per_addr=1)
    assets, _ = approve_and_open(c, direct_vm, direct_alice, direct_bob, "CASE-ADV", bond=100)
    with direct_vm.prank(direct_alice):
        c.propose_partition("CASE-ADV", json.dumps(["api_server", "public_docs"]), json.dumps(["auth_keys", "analytics_dash"]))
    mock_audit(
        direct_vm, assets,
        per_rule=[{"rule_id": "R1_NO_DEPENDENCY_SEVERANCE", "status": "VIOLATION", "severed_assets": ["api_server", "auth_keys"]}],
    )
    honest = c.audit_partition("CASE-ADV")
    assert direct_vm.run_validator(leader_result=honest) is True

    forged_sev = copy.deepcopy(honest)
    forged_sev["per_rule"][0]["severed_assets"] = ["analytics_dash", "public_docs"]
    assert direct_vm.run_validator(leader_result=forged_sev) is False

    forged_same_bundle = copy.deepcopy(honest)
    forged_same_bundle["per_rule"][0]["severed_assets"] = ["api_server", "public_docs"]
    assert direct_vm.run_validator(leader_result=forged_same_bundle) is False

    forged_bytes = copy.deepcopy(honest)
    forged_bytes["sources"][0]["raw_bytes"] += 1
    assert direct_vm.run_validator(leader_result=forged_bytes) is False

    forged_part = copy.deepcopy(honest)
    forged_part["partition_digest"] = "sha256:" + "0" * 64
    assert direct_vm.run_validator(leader_result=forged_part) is False

    mock_audit(direct_vm, assets, per_rule=[{"rule_id": "R1_NO_DEPENDENCY_SEVERANCE", "status": "VIABLE", "severed_assets": []}])
    assert direct_vm.run_validator(leader_result=honest) is False


@pytest.mark.parametrize(
    "case_name,override,expected_status",
    [
        ("non_200", {"status": 500, "body": b"server error"}, "HTTP_NON_200"),
        ("empty", {"status": 200, "body": b""}, "EMPTY_BODY"),
        ("whitespace", {"status": 200, "body": b"  \r\n\t "}, "WHITESPACE_ONLY"),
        ("oversized", {"status": 200, "body": b"X" * 4001}, "OVERSIZED"),
        ("invalid_utf8", {"status": 200, "body": b"\xff\xfe\xfa"}, "INVALID_UTF8"),
        ("digest_mismatch", {"status": 200, "body": b"modified asset specification"}, "DIGEST_MISMATCH"),
    ],
)
def test_evidence_failures_force_unclear_fail_closed(
    direct_vm, direct_deploy, direct_owner, direct_alice, direct_bob,
    case_name, override, expected_status
):
    c = deploy(direct_vm, direct_deploy, direct_owner, max_active=2, max_per_addr=1)
    cid = f"CASE-EV-{case_name}"
    assets, _ = approve_and_open(c, direct_vm, direct_alice, direct_bob, cid, assets=case2_assets(), bond=60)
    with direct_vm.prank(direct_alice):
        c.propose_partition(cid, json.dumps(["core_node"]), json.dumps(["legacy_bridge"]))

    mock_audit(
        direct_vm, assets,
        per_rule=[{"rule_id": "R1_NO_DEPENDENCY_SEVERANCE", "status": "VIABLE", "severed_assets": []}],
        overrides={"legacy_bridge": override},
    )
    res = c.audit_partition(cid)
    assert res["audit_mode"] == "SOURCE_INVALID"
    assert res["overall_status"] == "UNCLEAR"
    by_id = {s["asset_id"]: s for s in res["sources"]}
    assert by_id["legacy_bridge"]["available"] is False
    assert by_id["legacy_bridge"]["status"] == expected_status
    assert direct_vm.run_validator() is True
    assert c.get_case(cid)["status"] == "OPEN"
    assert_conserved(c)


def test_malformed_llm_outputs_and_role_partition_guards_and_bundle_b(
    direct_vm, direct_deploy, direct_owner, direct_alice, direct_bob, direct_charlie
):
    c = deploy(direct_vm, direct_deploy, direct_owner, max_active=2, max_per_addr=1)
    assets = case1_assets()
    a_json = json.dumps(strip_bytes(assets))
    r_json = json.dumps(default_rules())

    # Divider == Chooser rejected
    with direct_vm.prank(direct_alice), direct_vm.expect_revert("distinct addresses"):
        c.get_estate_digest("CASE-SELF", addr(direct_alice), addr(direct_alice), "Self estate", a_json, r_json, 100, 2500, T_CUT_DL, T_CHOOSE_DL)

    assets, _ = approve_and_open(c, direct_vm, direct_alice, direct_bob, "CASE-GRD", bond=100)

    # Chooser cannot propose_partition
    with direct_vm.prank(direct_bob), assert_reverts_unchanged(direct_vm, c, "CASE-GRD", "only divider"):
        c.propose_partition("CASE-GRD", json.dumps(["api_server", "auth_keys"]), json.dumps(["analytics_dash", "public_docs"]))

    # Invalid partitions rejected
    for ba, bb, err in (
        (["api_server", "auth_keys"], ["auth_keys", "analytics_dash", "public_docs"], "strictly disjoint"),
        (["api_server"], ["analytics_dash", "public_docs"], "cover every estate asset"),
        ([], ["api_server", "auth_keys", "analytics_dash", "public_docs"], "non-empty"),
        (["api_server", "unknown_x"], ["auth_keys", "analytics_dash", "public_docs"], "unknown asset_id"),
        (["api_server", "api_server"], ["auth_keys", "analytics_dash", "public_docs"], "duplicate asset_id"),
    ):
        with direct_vm.prank(direct_alice), assert_reverts_unchanged(direct_vm, c, "CASE-GRD", err):
            c.propose_partition("CASE-GRD", json.dumps(ba), json.dumps(bb))

    with direct_vm.prank(direct_alice):
        c.propose_partition("CASE-GRD", json.dumps(["api_server", "auth_keys"]), json.dumps(["analytics_dash", "public_docs"]))

    # Malformed LLM payloads rejected
    for payload in (
        {"per_rule": [{"rule_id": "FAKE_RULE", "status": "VIABLE", "severed_assets": []}]},
        {"per_rule": [{"rule_id": "R1_NO_DEPENDENCY_SEVERANCE", "status": "PROBABLY_OK", "severed_assets": []}]},
        {"per_rule": [{"rule_id": "R1_NO_DEPENDENCY_SEVERANCE", "status": "VIABLE", "severed_assets": ["api_server"]}]},
        {"per_rule": [{"rule_id": "R1_NO_DEPENDENCY_SEVERANCE", "status": "VIOLATION", "severed_assets": ["api_server", "auth_keys"]}]},
        {"per_rule": [{"rule_id": "R1_NO_DEPENDENCY_SEVERANCE", "status": "VIOLATION", "severed_assets": ["api_server", "ghost_asset"]}]},
    ):
        mock_audit(direct_vm, assets, raw_llm=json.dumps(json.dumps(payload)))
        with assert_reverts_unchanged(direct_vm, c, "CASE-GRD", "LLM_ERROR"):
            c.audit_partition("CASE-GRD")

    # Clean audit + wrong-role choose blocked + Bundle B pick settles and releases slot
    mock_audit(direct_vm, assets, per_rule=[{"rule_id": "R1_NO_DEPENDENCY_SEVERANCE", "status": "VIABLE", "severed_assets": []}])
    c.audit_partition("CASE-GRD")
    assert direct_vm.run_validator() is True
    with direct_vm.prank(direct_alice), assert_reverts_unchanged(direct_vm, c, "CASE-GRD", "only chooser"):
        c.choose_bundle("CASE-GRD", "B")
    with direct_vm.prank(direct_bob):
        settled = c.choose_bundle("CASE-GRD", "B")
    assert settled["chosen_bundle"] == "B"
    assert settled["slot_released"] is True
    assert settled["ownership"] == {
        "api_server": addr(direct_alice),
        "auth_keys": addr(direct_alice),
        "analytics_dash": addr(direct_bob),
        "public_docs": addr(direct_bob),
    }
    with direct_vm.prank(direct_charlie), assert_reverts_unchanged(direct_vm, c, "CASE-GRD", "only divider or chooser"):
        c.withdraw_bond("CASE-GRD")
    with direct_vm.prank(direct_alice):
        assert c.withdraw_bond("CASE-GRD") == 100
    assert assert_conserved(c)["outstanding_bond_liabilities"] == 0
