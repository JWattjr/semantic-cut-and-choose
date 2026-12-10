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
T_CUT_DL = "2030-02-01T14:00:00Z"
T_CHOOSE = "2030-02-01T15:00:00Z"
T_CHOOSE_DL = "2030-02-01T18:00:00Z"
T_AFTER_CHOOSE = "2030-02-01T18:05:00Z"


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


def strip_bytes(assets):
    return [{k: v for k, v in item.items() if k != "_bytes"} for item in assets]


def default_rules():
    return [{"rule_id": "R1_NO_DEPENDENCY_SEVERANCE", "description": RULE_DESC}]


def deploy(vm, deployer, owner):
    vm.sender = owner
    vm.warp(T_OPEN)
    return deployer("contracts/semantic_cut_and_choose.py", sdk_version=SDK)


def assert_conserved(contract):
    acct = contract.get_accounting()
    assert acct["synthetic_units_only"] is True
    assert acct["conserved"] is True
    assert acct["total_bonds_in"] == acct["total_paid_out"] + acct["total_held"]
    assert min(acct["total_bonds_in"], acct["total_paid_out"], acct["total_held"]) >= 0
    return acct


@contextmanager
def assert_reverts_unchanged(vm, contract, case_id: str, match: str):
    before = (contract.get_case(case_id), assert_conserved(contract))
    with vm.expect_revert(match):
        yield
    after = (contract.get_case(case_id), assert_conserved(contract))
    assert after == before


def open_and_confirm(contract, vm, divider, chooser, case_id="CASE-001", assets=None, bond=100, slash_bps=2500):
    assets = assets if assets is not None else case1_assets()
    with vm.prank(divider):
        contract.open_case(
            case_id,
            addr(chooser),
            "Joint Cloud Platform Dissolution",
            json.dumps(strip_bytes(assets)),
            json.dumps(default_rules()),
            bond,
            slash_bps,
            T_CUT_DL,
            T_CHOOSE_DL,
        )
    assert_conserved(contract)
    with vm.prank(chooser):
        contract.confirm_estate(case_id)
    assert_conserved(contract)
    return assets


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


def test_poisoned_cut_slashed_then_clean_cut_settled_with_disjoint_ownership(
    direct_vm, direct_deploy, direct_owner, direct_alice, direct_bob, direct_charlie
):
    c = deploy(direct_vm, direct_deploy, direct_owner)
    divider, chooser, outsider = direct_alice, direct_bob, direct_charlie
    assets = open_and_confirm(c, direct_vm, divider, chooser, "CASE-001", bond=100, slash_bps=2500)

    # Attempt 1: poisoned cut splits api_server (A) and auth_keys (B)
    with direct_vm.prank(divider):
        p1 = c.propose_partition("CASE-001", json.dumps(["api_server", "public_docs"]), json.dumps(["auth_keys", "analytics_dash"]))
    assert p1["attempt"] == 1

    # Premature choose before audit must revert
    with direct_vm.prank(chooser), assert_reverts_unchanged(direct_vm, c, "CASE-001", "not open for bundle selection"):
        c.choose_bundle("CASE-001", "A")

    # Permissionless audit returns VIOLATION citing ["api_server", "auth_keys"]
    mock_audit(
        direct_vm,
        assets,
        per_rule=[{"rule_id": "R1_NO_DEPENDENCY_SEVERANCE", "status": "VIOLATION", "severed_assets": ["auth_keys", "api_server"]}],
    )
    with direct_vm.prank(outsider):
        audit1 = c.audit_partition("CASE-001")
    assert audit1["overall_status"] == "VIOLATION"
    assert audit1["per_rule"][0]["severed_assets"] == ["api_server", "auth_keys"]
    assert direct_vm.run_validator() is True

    case_after_slash = c.get_case("CASE-001")
    assert case_after_slash["status"] == "OPEN"
    assert case_after_slash["divider_bond_remaining"] == 75
    assert case_after_slash["chooser_slash_award"] == 25
    assert_conserved(c)

    # Chooser STILL cannot choose after rejected cut
    with direct_vm.prank(chooser), assert_reverts_unchanged(direct_vm, c, "CASE-001", "not open for bundle selection"):
        c.choose_bundle("CASE-001", "A")

    # Attempt 2: clean viable cut keeps api_server + auth_keys together in A
    with direct_vm.prank(divider):
        p2 = c.propose_partition("CASE-001", json.dumps(["api_server", "auth_keys"]), json.dumps(["analytics_dash", "public_docs"]))
    assert p2["attempt"] == 2

    mock_audit(
        direct_vm,
        assets,
        per_rule=[{"rule_id": "R1_NO_DEPENDENCY_SEVERANCE", "status": "VIABLE", "severed_assets": []}],
    )
    with direct_vm.prank(outsider):
        audit2 = c.audit_partition("CASE-001")
    assert audit2["overall_status"] == "VIABLE"
    assert direct_vm.run_validator() is True
    assert c.get_case("CASE-001")["status"] == "CHOOSE_OPEN"

    # Divider cannot choose on behalf of Chooser
    with direct_vm.prank(divider), assert_reverts_unchanged(direct_vm, c, "CASE-001", "only chooser"):
        c.choose_bundle("CASE-001", "A")

    # Chooser selects Bundle A -> atomic disjoint ownership
    with direct_vm.prank(chooser):
        settled = c.choose_bundle("CASE-001", "A")
    assert settled["status"] == "SETTLED"
    assert settled["chosen_bundle"] == "A"
    assert settled["ownership"] == {
        "api_server": addr(chooser),
        "auth_keys": addr(chooser),
        "analytics_dash": addr(divider),
        "public_docs": addr(divider),
    }
    assert c.get_ownership("CASE-001")["ownership"] == settled["ownership"]

    # Replay choose rejected
    with direct_vm.prank(chooser), assert_reverts_unchanged(direct_vm, c, "CASE-001", "not open for bundle selection"):
        c.choose_bundle("CASE-001", "B")

    # Withdraw bonds (Divider 75, Chooser 25)
    with direct_vm.prank(outsider), assert_reverts_unchanged(direct_vm, c, "CASE-001", "only divider or chooser"):
        c.withdraw_bond("CASE-001")
    with direct_vm.prank(divider):
        assert c.withdraw_bond("CASE-001") == 75
    with direct_vm.prank(chooser):
        assert c.withdraw_bond("CASE-001") == 25
    assert assert_conserved(c)["total_held"] == 0

    # Replay withdrawals rejected
    with direct_vm.prank(divider), assert_reverts_unchanged(direct_vm, c, "CASE-001", "already been withdrawn"):
        c.withdraw_bond("CASE-001")
    with direct_vm.prank(chooser), assert_reverts_unchanged(direct_vm, c, "CASE-001", "already been withdrawn"):
        c.withdraw_bond("CASE-001")


def test_double_violation_closes_failed_slashed(
    direct_vm, direct_deploy, direct_owner, direct_alice, direct_bob
):
    c = deploy(direct_vm, direct_deploy, direct_owner)
    assets = open_and_confirm(c, direct_vm, direct_alice, direct_bob, "CASE-FAIL2", bond=100, slash_bps=3000)

    for attempt in (1, 2):
        with direct_vm.prank(direct_alice):
            c.propose_partition("CASE-FAIL2", json.dumps(["api_server", "public_docs"]), json.dumps(["auth_keys", "analytics_dash"]))
        mock_audit(
            direct_vm,
            assets,
            per_rule=[{"rule_id": "R1_NO_DEPENDENCY_SEVERANCE", "status": "VIOLATION", "severed_assets": ["api_server", "auth_keys"]}],
        )
        c.audit_partition("CASE-FAIL2")
        assert direct_vm.run_validator() is True

    state = c.get_case("CASE-FAIL2")
    assert state["status"] == "FAILED_SLASHED"
    assert state["divider_bond_remaining"] == 40
    assert state["chooser_slash_award"] == 60
    assert state["ownership"] == {}

    with direct_vm.prank(direct_alice):
        assert c.withdraw_bond("CASE-FAIL2") == 40
    with direct_vm.prank(direct_bob):
        assert c.withdraw_bond("CASE-FAIL2") == 60
    assert assert_conserved(c)["total_held"] == 0


def test_unclear_fails_closed_without_slash_and_blocks_choice(
    direct_vm, direct_deploy, direct_owner, direct_alice, direct_bob
):
    c = deploy(direct_vm, direct_deploy, direct_owner)
    assets = open_and_confirm(c, direct_vm, direct_alice, direct_bob, "CASE-002", assets=case2_assets(), bond=80, slash_bps=2500)

    with direct_vm.prank(direct_alice):
        c.propose_partition("CASE-002", json.dumps(["core_node"]), json.dumps(["legacy_bridge"]))
    mock_audit(
        direct_vm,
        assets,
        per_rule=[{"rule_id": "R1_NO_DEPENDENCY_SEVERANCE", "status": "UNCLEAR", "severed_assets": []}],
    )
    res = c.audit_partition("CASE-002")
    assert res["overall_status"] == "UNCLEAR"
    assert direct_vm.run_validator() is True

    state = c.get_case("CASE-002")
    assert state["status"] == "OPEN"
    assert state["divider_bond_remaining"] == 80
    assert state["chooser_slash_award"] == 0

    with direct_vm.prank(direct_bob), assert_reverts_unchanged(direct_vm, c, "CASE-002", "not open for bundle selection"):
        c.choose_bundle("CASE-002", "A")

    # Expire cleanly after cut_deadline -> full refund to divider
    direct_vm.warp(T_CHOOSE)
    exp = c.expire_case("CASE-002")
    assert exp["status"] == "EXPIRED_UNRESOLVED"
    with direct_vm.prank(direct_alice):
        assert c.withdraw_bond("CASE-002") == 80
    with direct_vm.prank(direct_bob):
        assert c.withdraw_bond("CASE-002") == 0
    assert assert_conserved(c)["total_held"] == 0


def test_anti_stalling_default_assign_after_choose_deadline(
    direct_vm, direct_deploy, direct_owner, direct_alice, direct_bob, direct_charlie
):
    c = deploy(direct_vm, direct_deploy, direct_owner)
    assets = open_and_confirm(c, direct_vm, direct_alice, direct_bob, "CASE-DEF", bond=50)
    with direct_vm.prank(direct_alice):
        c.propose_partition("CASE-DEF", json.dumps(["api_server", "auth_keys"]), json.dumps(["analytics_dash", "public_docs"]))
    mock_audit(direct_vm, assets, per_rule=[{"rule_id": "R1_NO_DEPENDENCY_SEVERANCE", "status": "VIABLE", "severed_assets": []}])
    c.audit_partition("CASE-DEF")
    assert direct_vm.run_validator() is True

    # Premature default_assign before choose_deadline must revert
    with assert_reverts_unchanged(direct_vm, c, "CASE-DEF", "not passed"):
        c.default_assign("CASE-DEF")

    # After choose_deadline, Chooser cannot manually choose; anyone can trigger default_assign
    direct_vm.warp(T_AFTER_CHOOSE)
    with direct_vm.prank(direct_bob), assert_reverts_unchanged(direct_vm, c, "CASE-DEF", "call default_assign"):
        c.choose_bundle("CASE-DEF", "B")

    with direct_vm.prank(direct_charlie):
        settled = c.default_assign("CASE-DEF")
    assert settled["status"] == "SETTLED_DEFAULT"
    assert settled["chosen_bundle"] == "A"
    assert settled["ownership"]["api_server"] == addr(direct_bob)
    assert settled["ownership"]["analytics_dash"] == addr(direct_alice)
    assert_conserved(c)


def test_adversarial_leader_forged_fields_rejected_by_validator(
    direct_vm, direct_deploy, direct_owner, direct_alice, direct_bob
):
    c = deploy(direct_vm, direct_deploy, direct_owner)
    assets = open_and_confirm(c, direct_vm, direct_alice, direct_bob, "CASE-ADV", bond=100)
    with direct_vm.prank(direct_alice):
        c.propose_partition("CASE-ADV", json.dumps(["api_server", "public_docs"]), json.dumps(["auth_keys", "analytics_dash"]))
    mock_audit(
        direct_vm,
        assets,
        per_rule=[{"rule_id": "R1_NO_DEPENDENCY_SEVERANCE", "status": "VIOLATION", "severed_assets": ["api_server", "auth_keys"]}],
    )
    honest = c.audit_partition("CASE-ADV")
    assert direct_vm.run_validator(leader_result=honest) is True

    # Same headline VIOLATION, forged severed_assets (different cross-bundle pair) -> MUST reject
    forged_sev = copy.deepcopy(honest)
    forged_sev["per_rule"][0]["severed_assets"] = ["analytics_dash", "public_docs"]
    assert direct_vm.run_validator(leader_result=forged_sev) is False

    # Same headline VIOLATION, forged same-bundle severed_assets -> MUST reject
    forged_same_bundle = copy.deepcopy(honest)
    forged_same_bundle["per_rule"][0]["severed_assets"] = ["api_server", "public_docs"]
    assert direct_vm.run_validator(leader_result=forged_same_bundle) is False

    # Same headline VIOLATION, forged source raw_bytes -> MUST reject
    forged_bytes = copy.deepcopy(honest)
    forged_bytes["sources"][0]["raw_bytes"] += 1
    assert direct_vm.run_validator(leader_result=forged_bytes) is False

    # Same headline VIOLATION, forged partition_digest -> MUST reject
    forged_part = copy.deepcopy(honest)
    forged_part["partition_digest"] = "sha256:" + "0" * 64
    assert direct_vm.run_validator(leader_result=forged_part) is False

    # Validator disagrees (VIABLE vs VIOLATION) -> MUST reject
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
    c = deploy(direct_vm, direct_deploy, direct_owner)
    cid = f"CASE-EV-{case_name}"
    assets = open_and_confirm(c, direct_vm, direct_alice, direct_bob, cid, assets=case2_assets(), bond=60)
    with direct_vm.prank(direct_alice):
        c.propose_partition(cid, json.dumps(["core_node"]), json.dumps(["legacy_bridge"]))

    # Even if LLM would say VIABLE, broken evidence MUST fail closed as SOURCE_INVALID / UNCLEAR
    mock_audit(
        direct_vm,
        assets,
        per_rule=[{"rule_id": "R1_NO_DEPENDENCY_SEVERANCE", "status": "VIABLE", "severed_assets": []}],
        overrides={"legacy_bridge": override},
    )
    res = c.audit_partition(cid)
    assert res["audit_mode"] == "SOURCE_INVALID"
    assert res["overall_status"] == "UNCLEAR"
    assert res["per_rule"][0]["status"] == "UNCLEAR"
    by_id = {s["asset_id"]: s for s in res["sources"]}
    assert by_id["legacy_bridge"]["available"] is False
    assert by_id["legacy_bridge"]["status"] == expected_status
    assert direct_vm.run_validator() is True
    assert c.get_case(cid)["status"] == "OPEN"
    assert c.get_case(cid)["divider_bond_remaining"] == 60


def test_malformed_llm_outputs_rejected_without_state_change(
    direct_vm, direct_deploy, direct_owner, direct_alice, direct_bob
):
    c = deploy(direct_vm, direct_deploy, direct_owner)
    assets = open_and_confirm(c, direct_vm, direct_alice, direct_bob, "CASE-LLM", bond=100)
    with direct_vm.prank(direct_alice):
        c.propose_partition("CASE-LLM", json.dumps(["api_server", "public_docs"]), json.dumps(["auth_keys", "analytics_dash"]))

    bad_payloads = [
        # Invented rule_id
        {"per_rule": [{"rule_id": "FAKE_RULE", "status": "VIABLE", "severed_assets": []}]},
        # Invented status
        {"per_rule": [{"rule_id": "R1_NO_DEPENDENCY_SEVERANCE", "status": "PROBABLY_OK", "severed_assets": []}]},
        # VIABLE with non-empty severed_assets
        {"per_rule": [{"rule_id": "R1_NO_DEPENDENCY_SEVERANCE", "status": "VIABLE", "severed_assets": ["api_server"]}]},
        # VIOLATION citing two assets in the SAME bundle (structural invariant!)
        {"per_rule": [{"rule_id": "R1_NO_DEPENDENCY_SEVERANCE", "status": "VIOLATION", "severed_assets": ["api_server", "public_docs"]}]},
        # VIOLATION citing invented asset_id
        {"per_rule": [{"rule_id": "R1_NO_DEPENDENCY_SEVERANCE", "status": "VIOLATION", "severed_assets": ["api_server", "ghost_asset"]}]},
        # VIOLATION citing only 1 asset
        {"per_rule": [{"rule_id": "R1_NO_DEPENDENCY_SEVERANCE", "status": "VIOLATION", "severed_assets": ["api_server"]}]},
    ]
    for payload in bad_payloads:
        mock_audit(direct_vm, assets, raw_llm=json.dumps(json.dumps(payload)))
        with assert_reverts_unchanged(direct_vm, c, "CASE-LLM", "LLM_ERROR"):
            c.audit_partition("CASE-LLM")


def test_role_and_partition_guards(
    direct_vm, direct_deploy, direct_owner, direct_alice, direct_bob, direct_charlie
):
    c = deploy(direct_vm, direct_deploy, direct_owner)
    assets = case1_assets()

    # Divider == Chooser rejected
    with direct_vm.prank(direct_alice), direct_vm.expect_revert("distinct addresses"):
        c.open_case("CASE-SELF", addr(direct_alice), "Self estate", json.dumps(strip_bytes(assets)), json.dumps(default_rules()), 100, 2500, T_CUT_DL, T_CHOOSE_DL)

    # Open normally; Divider cannot confirm_estate; outsider cannot confirm_estate
    with direct_vm.prank(direct_alice):
        c.open_case("CASE-GRD", addr(direct_bob), "Guarded estate", json.dumps(strip_bytes(assets)), json.dumps(default_rules()), 100, 2500, T_CUT_DL, T_CHOOSE_DL)
    with direct_vm.prank(direct_alice), assert_reverts_unchanged(direct_vm, c, "CASE-GRD", "only chooser"):
        c.confirm_estate("CASE-GRD")
    with direct_vm.prank(direct_alice), assert_reverts_unchanged(direct_vm, c, "CASE-GRD", "not open"):
        c.propose_partition("CASE-GRD", json.dumps(["api_server"]), json.dumps(["auth_keys", "analytics_dash", "public_docs"]))

    with direct_vm.prank(direct_bob):
        c.confirm_estate("CASE-GRD")

    # Chooser cannot propose_partition
    with direct_vm.prank(direct_bob), assert_reverts_unchanged(direct_vm, c, "CASE-GRD", "only divider"):
        c.propose_partition("CASE-GRD", json.dumps(["api_server", "auth_keys"]), json.dumps(["analytics_dash", "public_docs"]))

    # Invalid partitions: overlapping, missing asset, empty bundle, unknown asset, duplicate inside bundle
    bad_splits = [
        (["api_server", "auth_keys"], ["auth_keys", "analytics_dash", "public_docs"], "strictly disjoint"),
        (["api_server"], ["analytics_dash", "public_docs"], "cover every estate asset"),
        ([], ["api_server", "auth_keys", "analytics_dash", "public_docs"], "non-empty"),
        (["api_server", "unknown_x"], ["auth_keys", "analytics_dash", "public_docs"], "unknown asset_id"),
        (["api_server", "api_server"], ["auth_keys", "analytics_dash", "public_docs"], "duplicate asset_id"),
    ]
    for ba, bb, err in bad_splits:
        with direct_vm.prank(direct_alice), assert_reverts_unchanged(direct_vm, c, "CASE-GRD", err):
            c.propose_partition("CASE-GRD", json.dumps(ba), json.dumps(bb))


def test_chooser_picks_bundle_b_and_unconfirmed_case_expires(
    direct_vm, direct_deploy, direct_owner, direct_alice, direct_bob
):
    c = deploy(direct_vm, direct_deploy, direct_owner)
    assets = open_and_confirm(c, direct_vm, direct_alice, direct_bob, "CASE-PICKB", bond=100, slash_bps=2500)
    with direct_vm.prank(direct_alice):
        c.propose_partition("CASE-PICKB", json.dumps(["api_server", "auth_keys"]), json.dumps(["analytics_dash", "public_docs"]))
    mock_audit(direct_vm, assets, per_rule=[{"rule_id": "R1_NO_DEPENDENCY_SEVERANCE", "status": "VIABLE", "severed_assets": []}])
    c.audit_partition("CASE-PICKB")
    assert direct_vm.run_validator() is True
    with direct_vm.prank(direct_bob):
        settled = c.choose_bundle("CASE-PICKB", "B")
    assert settled["chosen_bundle"] == "B"
    assert settled["ownership"] == {
        "api_server": addr(direct_alice),
        "auth_keys": addr(direct_alice),
        "analytics_dash": addr(direct_bob),
        "public_docs": addr(direct_bob),
    }
    with direct_vm.prank(direct_alice):
        assert c.withdraw_bond("CASE-PICKB") == 100
    with direct_vm.prank(direct_bob):
        assert c.withdraw_bond("CASE-PICKB") == 0

    # Unconfirmed case expires cleanly after cut_deadline with full Divider refund
    with direct_vm.prank(direct_alice):
        c.open_case("CASE-UNCONF", addr(direct_bob), "Unconfirmed Estate", json.dumps(strip_bytes(assets)), json.dumps(default_rules()), 55, 2500, T_CUT_DL, T_CHOOSE_DL)
    direct_vm.warp(T_CHOOSE)
    exp = c.expire_case("CASE-UNCONF")
    assert exp["status"] == "EXPIRED_UNRESOLVED"
    with direct_vm.prank(direct_alice):
        assert c.withdraw_bond("CASE-UNCONF") == 55
    assert assert_conserved(c)["total_held"] == 0

