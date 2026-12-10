"""Deploy and execute the v2 live StudioNet demonstration for SemanticCutAndChoose.

Covers:
- Digest-bound mutual admission (Chooser approve_estate -> Divider open_case)
- Rejection of unilateral open_case (zero capacity consumed)
- Multi-slot capacity config with per-address cap < global cap (max_active=2, per_addr=1, max_dur=7200)
- Per-address cap enforcement and global capacity saturation across multiple approved pairs
- Case 1: poisoned cut (25-unit slash) -> clean cut -> Chooser picks A -> automatic slot reclamation
- Case 2: UNCLEAR fail-closed (0 slash, choice blocked) -> permissionless expiry reclamation
- Case 3: capacity recovery into reclaimed slot -> clean cut -> permissionless timeout default_assign
- Post-reclamation historical audit/ownership readbacks and delayed withdrawals by both parties
- Independent O(1) accounting verification across every step

Signers stay encrypted in Windows DPAPI outside the repository.
"""

from __future__ import annotations

import base64
import ctypes
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import subprocess
import time

from eth_account import Account
from genlayer_py import create_client
from genlayer_py.chains import studionet
from genlayer_py.types import TransactionHashVariant
import requests


ROOT = Path(__file__).resolve().parents[1]
WORK = ROOT.parent / "semantic-cut-and-choose-live-run" / "v2"
SECRET_FILE = WORK / "signers.dpapi"
STATE_FILE = WORK / "release.json"
MANIFEST_OUT = ROOT / "deployments" / "studionet-release.json"
CONTRACT_PATH = ROOT / "contracts" / "semantic_cut_and_choose.py"
FIXTURES_DIR = ROOT / "fixtures"

RPC = "https://studio.genlayer.com/api"
EXPLORER = "https://explorer-studio.genlayer.com"
RUNNER = "py-genlayer:1jb45aa8ynh2a9c9xn3b7qqh8sm5q93hwfp7jqmwsfhh8jpz09h6"
PINNED_SOURCE_COMMIT = "62ab3e2b0ea8e50a112a38736f98414c38c608ac"
REPO_SLUG = "JWattjr/semantic-cut-and-choose"

RULE_DESC = (
    "If any asset specification explicitly declares a mandatory operational dependency on another listed estate asset, "
    "both assets must be placed in the same bundle. Splitting them across Bundle A and Bundle B is a VIOLATION. "
    "If any asset specification states dependencies are TBD or undetermined, return UNCLEAR."
)

SESSION = requests.Session()
SESSION.trust_env = False


def iso(ts: int | None = None) -> str:
    if ts is not None:
        return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return datetime.now(timezone.utc).isoformat()


class DataBlob(ctypes.Structure):
    _fields_ = [("size", ctypes.c_ulong), ("data", ctypes.POINTER(ctypes.c_ubyte))]


def dpapi(payload: bytes, decrypt: bool = False) -> bytes:
    buf = ctypes.create_string_buffer(payload)
    src = DataBlob(len(payload), ctypes.cast(buf, ctypes.POINTER(ctypes.c_ubyte)))
    out = DataBlob()
    if decrypt:
        ok = ctypes.windll.crypt32.CryptUnprotectData(
            ctypes.byref(src), None, None, None, None, 0, ctypes.byref(out)
        )
    else:
        ok = ctypes.windll.crypt32.CryptProtectData(
            ctypes.byref(src), "semantic-cut-and-choose-v2-live", None, None, None, 0, ctypes.byref(out)
        )
    if not ok:
        raise RuntimeError("Windows DPAPI operation failed")
    try:
        return ctypes.string_at(out.data, out.size)
    finally:
        ctypes.windll.kernel32.LocalFree(out.data)


def load_or_create_secrets() -> dict:
    WORK.mkdir(parents=True, exist_ok=True)
    if SECRET_FILE.exists():
        return json.loads(dpapi(SECRET_FILE.read_bytes(), decrypt=True))
    roles = ("deployer", "divider1", "chooser1", "divider2", "chooser2", "divider3", "chooser3", "outsider")
    data = {"keys": {role: Account.create().key.hex() for role in roles}}
    SECRET_FILE.write_bytes(dpapi(json.dumps(data).encode("utf-8"), decrypt=False))
    return data


def rpc(method: str, params: list):
    resp = SESSION.post(RPC, json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params}, timeout=(10, 45))
    resp.raise_for_status()
    payload = resp.json()
    if "error" in payload:
        raise RuntimeError(f"RPC {method} error: {payload['error']}")
    return payload["result"]


def chain_time() -> int:
    return int(rpc("eth_getBlockByNumber", ["latest", False])["timestamp"], 16)


def ensure_funded(client, address: str, min_wei: int = 5 * 10**17) -> None:
    bal = int(rpc("eth_getBalance", [address, "latest"]), 16)
    if bal < min_wei:
        client.fund_account(address, 2 * 10**18)
        time.sleep(2)


def get_fees(client) -> dict:
    est = client.estimate_transaction_fees()
    return {"distribution": est["distribution"], "feeValue": est["feeValue"]}


def summarize_votes(consensus_data: dict) -> dict:
    votes = (consensus_data or {}).get("votes") or {}
    counts: dict[str, int] = {}
    for val in votes.values():
        key = str(val).upper()
        counts[key] = counts.get(key, 0) + 1
    return counts


def decode_contract_code(raw_result) -> bytes:
    if isinstance(raw_result, str):
        if raw_result.startswith("0x"):
            return bytes.fromhex(raw_result[2:])
        try:
            decoded = base64.b64decode(raw_result, validate=True)
            if b"py-genlayer:" in decoded:
                return decoded
        except Exception:
            pass
        return raw_result.encode("utf-8")
    raise RuntimeError(f"Unexpected gen_getContractCode type: {type(raw_result)}")


def save_state(record: dict) -> None:
    WORK.mkdir(parents=True, exist_ok=True)
    tmp = STATE_FILE.with_suffix(".tmp")
    tmp.write_text(json.dumps(record, indent=2, default=str) + "\n", encoding="utf-8", newline="\n")
    tmp.replace(STATE_FILE)


def read_final(client, address: str, method: str, args: list | None = None):
    last = None
    for attempt in range(8):
        try:
            val = client.read_contract(
                address=address,
                function_name=method,
                args=args or [],
                transaction_hash_variant=TransactionHashVariant.LATEST_FINAL,
            )
            if isinstance(val, str):
                try:
                    return json.loads(val)
                except Exception:
                    return val
            return val
        except Exception as exc:
            last = exc
            time.sleep(min(15, 2 + attempt * 2))
    raise RuntimeError(f"read_final failed for {method}: {last}")


def send_and_record(
    record: dict,
    label: str,
    client,
    *,
    method: str,
    args: list,
    source_bytes: bytes | None = None,
    expected_failure: bool = False,
    expected_error_hint: str = "",
) -> dict:
    existing = next((row for row in record["transactions"] if row["operation"] == label), None)
    if existing and existing.get("finality_status") == "FINALIZED":
        return existing

    if existing is None:
        row = {
            "operation": label,
            "method": method,
            "args": args,
            "actor": client.local_account.address,
            "expected_failure": expected_failure,
            "expected_error_hint": expected_error_hint,
            "started_at_utc": iso(),
        }
        record["transactions"].append(row)
        save_state(record)
        fees = get_fees(client)
        if method == "deploy":
            assert source_bytes is not None
            tx_hash = str(client.deploy_contract(code=source_bytes, args=args, leader_only=False, fees=fees))
        else:
            tx_hash = str(
                client.write_contract(
                    address=record["contract"]["address"],
                    function_name=method,
                    args=args,
                    leader_only=False,
                    fees=fees,
                )
            )
        row["hash"] = tx_hash
        row["explorer_url"] = f"{EXPLORER}/tx/{tx_hash}"
        row["submitted_at_utc"] = iso()
        save_state(record)
    else:
        row = existing

    tx_hash = row["hash"]
    print(f"[CUT-v2] {label} -> {tx_hash} ...", flush=True)
    client.wait_for_transaction_receipt(
        transaction_hash=tx_hash, wait_until="decided", interval=4000, retries=180, full_transaction=True
    )
    decided_tx = client.get_transaction(transaction_hash=tx_hash)
    decided_lc = decided_tx.get("lifecycle") or {}
    row["acceptance_status"] = str(decided_lc.get("outcome") or decided_lc.get("state") or "ACCEPTED").upper()
    row["accepted_at_utc"] = iso()
    save_state(record)

    client.wait_for_transaction_receipt(
        transaction_hash=tx_hash, wait_until="finalized", interval=4000, retries=240, full_transaction=True
    )
    details = client.get_transaction(transaction_hash=tx_hash)
    lc = details.get("lifecycle") or {}
    cd = details.get("consensus_data") or {}
    leaders = cd.get("leader_receipt") or []
    leader = leaders[0] if leaders else {}
    leader_exec = str(leader.get("execution_result") or "").upper()
    fin_state = str(lc.get("state") or "").upper()
    row.update(
        {
            "finality_status": fin_state,
            "lifecycle_outcome": str(lc.get("outcome") or "").upper(),
            "consensus_result": details.get("result_name"),
            "leader_execution": leader_exec,
            "votes": summarize_votes(cd),
            "rounds": details.get("num_of_rounds"),
            "finalized_at_utc": iso(),
        }
    )
    if leader.get("error"):
        row["leader_error"] = str(leader.get("error"))[:400]
    if method == "deploy":
        addr = (details.get("data") or {}).get("contract_address") or (
            details.get("tx_data_decoded") or {}
        ).get("contract_address")
        row["contract_address"] = addr

    (WORK / "receipts").mkdir(parents=True, exist_ok=True)
    (WORK / "receipts" / f"{label}.json").write_text(
        json.dumps(details, indent=2, default=str) + "\n", encoding="utf-8", newline="\n"
    )
    save_state(record)

    print(
        f"[CUT-v2] {label} DONE: finality={fin_state} consensus={row['consensus_result']} "
        f"leader={leader_exec} votes={row['votes']}",
        flush=True,
    )
    if fin_state != "FINALIZED":
        raise RuntimeError(f"{label}: did not reach FINALIZED ({fin_state})")
    if expected_failure:
        if leader_exec != "ERROR":
            raise RuntimeError(f"{label}: expected failure unexpectedly succeeded ({leader_exec})")
    else:
        if leader_exec != "SUCCESS":
            raise RuntimeError(f"{label}: unexpected leader failure ({leader_exec}): {row.get('leader_error')}")
    return row


def wait_until_chain_time(target_ts: int, label: str) -> None:
    while True:
        now = chain_time()
        if now > target_ts:
            return
        rem = target_ts - now + 2
        print(f"[CUT-v2] Waiting {rem}s for {label} ({iso(target_ts)})...", flush=True)
        time.sleep(min(15, max(2, rem)))


def build_asset_list(entries: list[tuple[str, str]]) -> list[dict]:
    out = []
    for aid, fname in entries:
        raw = (FIXTURES_DIR / fname).read_bytes()
        out.append(
            {
                "asset_id": aid,
                "url": f"https://raw.githubusercontent.com/{REPO_SLUG}/{PINNED_SOURCE_COMMIT}/fixtures/{fname}",
                "expected_sha256": "sha256:" + hashlib.sha256(raw).hexdigest(),
            }
        )
    return out


def main() -> None:
    # Step 1: Confirm StudioNet chain ID 61999
    chain_id_int = int(rpc("eth_chainId", []), 16)
    assert chain_id_int == 61999, f"Expected StudioNet 61999, got {chain_id_int}"

    source_bytes = CONTRACT_PATH.read_bytes()
    local_sha = hashlib.sha256(source_bytes).hexdigest()
    git_blob = subprocess.check_output(
        ["git", "-C", str(ROOT), "rev-parse", f"{PINNED_SOURCE_COMMIT}:contracts/semantic_cut_and_choose.py"],
        text=True,
    ).strip()

    raw_gh_url = f"https://raw.githubusercontent.com/{REPO_SLUG}/{PINNED_SOURCE_COMMIT}/contracts/semantic_cut_and_choose.py"
    gh_resp = SESSION.get(raw_gh_url, timeout=20)
    gh_resp.raise_for_status()
    assert hashlib.sha256(gh_resp.content).hexdigest() == local_sha, "GitHub raw source != local source"

    sec = load_or_create_secrets()
    accounts = {role: Account.from_key(k) for role, k in sec["keys"].items()}
    clients = {role: create_client(chain=studionet, account=acc) for role, acc in accounts.items()}
    for role, acc in accounts.items():
        ensure_funded(clients[role], acc.address)

    if STATE_FILE.exists():
        record = json.loads(STATE_FILE.read_text(encoding="utf-8"))
    else:
        now = chain_time()
        record = {
            "project": "SemanticCutAndChoose",
            "revision": "v2-mutual-admission-reusable-slots-o1-accounting",
            "historical_v1_manifest": "deployments/historical-v1-studionet-release.json",
            "network": {"name": "GenLayer StudioNet", "chain_id": chain_id_int, "rpc": RPC, "explorer": EXPLORER},
            "source": {
                "repo": f"https://github.com/{REPO_SLUG}",
                "deployed_commit": PINNED_SOURCE_COMMIT,
                "contract_path": "contracts/semantic_cut_and_choose.py",
                "pinned_source_url": f"https://github.com/{REPO_SLUG}/blob/{PINNED_SOURCE_COMMIT}/contracts/semantic_cut_and_choose.py",
                "pinned_raw_url": raw_gh_url,
                "git_blob_hash": git_blob,
                "local_sha256": local_sha,
                "local_bytes": len(source_bytes),
                "runner": RUNNER,
            },
            "toolchain": {
                "python": "3.14.2",
                "genlayer_py_live": "0.19.2",
                "genlayer_test_direct": "0.30.0rc2",
                "genvm_linter": "0.11.1rc2",
                "pytest": "9.1.1",
            },
            "actors": {role: acc.address.lower() for role, acc in accounts.items()},
            "constructor_args": [2, 1, 7200],
            "deadlines": {
                "case1_cut_ts": now + 3000,
                "case1_choose_ts": now + 4200,
                "case2_cut_ts": now + 1250,
                "case2_choose_ts": now + 2400,
                "case3_cut_ts": now + 1650,
                "case3_choose_ts": now + 1720,
            },
            "contract": {},
            "cases": {},
            "transactions": [],
            "readbacks": {},
        }
        save_state(record)

    # 1. Deploy with max_active_cases=2, max_active_per_address=1 (< global cap), max_case_duration_seconds=7200
    dep_row = send_and_record(
        record, "01_deploy", clients["deployer"], method="deploy", args=record["constructor_args"], source_bytes=source_bytes
    )
    contract_addr = dep_row["contract_address"]
    deployed_raw = decode_contract_code(rpc("gen_getContractCode", [contract_addr]))
    deployed_sha = hashlib.sha256(deployed_raw).hexdigest()
    assert deployed_sha == local_sha, f"Deployed SHA {deployed_sha} != local SHA {local_sha}"
    record["contract"] = {
        "address": contract_addr,
        "explorer_url": f"{EXPLORER}/address/{contract_addr}",
        "deployed_sha256": deployed_sha,
        "deployed_bytes": len(deployed_raw),
        "byte_identical_to_local_and_github_raw": True,
    }
    record["readbacks"]["after_deploy"] = {
        "active_cases": read_final(clients["deployer"], contract_addr, "list_active_cases"),
        "accounting": read_final(clients["deployer"], contract_addr, "get_accounting"),
    }
    save_state(record)

    rules = [{"rule_id": "R1_NO_DEPENDENCY_SEVERANCE", "description": RULE_DESC}]
    rules_json = json.dumps(rules)
    c1_assets = build_asset_list([
        ("api_server", "c1_api_server.txt"),
        ("auth_keys", "c1_auth_keys.txt"),
        ("analytics_dash", "c1_analytics_dash.txt"),
        ("public_docs", "c1_public_docs.txt"),
    ])
    c2_assets = build_asset_list([
        ("core_node", "c2_core_node.txt"),
        ("legacy_bridge", "c2_legacy_bridge_unclear.txt"),
    ])
    c3_assets = build_asset_list([
        ("analytics_dash", "c1_analytics_dash.txt"),
        ("public_docs", "c1_public_docs.txt"),
    ])

    dl = record["deadlines"]
    c1_cut, c1_choose = iso(dl["case1_cut_ts"]), iso(dl["case1_choose_ts"])
    c2_cut, c2_choose = iso(dl["case2_cut_ts"]), iso(dl["case2_choose_ts"])
    c3_cut, c3_choose = iso(dl["case3_cut_ts"]), iso(dl["case3_choose_ts"])

    record["cases"]["CASE-001"] = {"assets": c1_assets, "rules": rules, "bond_units": 100, "slash_bps": 2500, "cut_deadline_iso": c1_cut, "choose_deadline_iso": c1_choose}
    record["cases"]["CASE-002"] = {"assets": c2_assets, "rules": rules, "bond_units": 60, "slash_bps": 2500, "cut_deadline_iso": c2_cut, "choose_deadline_iso": c2_choose}
    record["cases"]["CASE-003"] = {"assets": c3_assets, "rules": rules, "bond_units": 40, "slash_bps": 2500, "cut_deadline_iso": c3_cut, "choose_deadline_iso": c3_choose}
    save_state(record)

    # 2. EXPECTED FAILURE: Unilateral open_case without Chooser approval -> zero capacity consumed
    send_and_record(
        record,
        "02_expected_fail_unilateral_open_no_approval",
        clients["divider1"],
        method="open_case",
        args=["CASE-UNILAT", accounts["chooser1"].address, "Unilateral Estate", json.dumps(c1_assets), rules_json, 100, 2500, c1_cut, c1_choose],
        expected_failure=True,
        expected_error_hint="chooser has not approved exact estate digest",
    )
    assert read_final(clients["deployer"], contract_addr, "list_active_cases") == []

    # 3. Mutual admission of CASE-001 (Pair 1)
    dig1 = read_final(
        clients["deployer"], contract_addr, "get_estate_digest",
        ["CASE-001", accounts["divider1"].address, accounts["chooser1"].address, "Joint Cloud Platform Dissolution", json.dumps(c1_assets), rules_json, 100, 2500, c1_cut, c1_choose],
    )
    send_and_record(record, "03_case1_chooser1_approve", clients["chooser1"], method="approve_estate", args=[dig1])
    send_and_record(
        record, "04_case1_divider1_open", clients["divider1"], method="open_case",
        args=["CASE-001", accounts["chooser1"].address, "Joint Cloud Platform Dissolution", json.dumps(c1_assets), rules_json, 100, 2500, c1_cut, c1_choose],
    )

    # 4. Per-address active cap (< global cap): Pair 1 blocked from opening a 2nd concurrent case
    dig_p1b = read_final(
        clients["deployer"], contract_addr, "get_estate_digest",
        ["CASE-P1B", accounts["divider1"].address, accounts["chooser1"].address, "Pair1 Second Estate", json.dumps(c3_assets), rules_json, 30, 2500, c1_cut, c1_choose],
    )
    send_and_record(record, "05_pair1_extra_approve", clients["chooser1"], method="approve_estate", args=[dig_p1b])
    send_and_record(
        record, "06_expected_fail_per_address_cap", clients["divider1"], method="open_case",
        args=["CASE-P1B", accounts["chooser1"].address, "Pair1 Second Estate", json.dumps(c3_assets), rules_json, 30, 2500, c1_cut, c1_choose],
        expected_failure=True,
        expected_error_hint="per-address active case cap reached",
    )

    # 5. Mutual admission of CASE-002 (Pair 2) -> fills global active capacity (2/2)
    dig2 = read_final(
        clients["deployer"], contract_addr, "get_estate_digest",
        ["CASE-002", accounts["divider2"].address, accounts["chooser2"].address, "Legacy Relay Unaudited Dissolution", json.dumps(c2_assets), rules_json, 60, 2500, c2_cut, c2_choose],
    )
    send_and_record(record, "07_case2_chooser2_approve", clients["chooser2"], method="approve_estate", args=[dig2])
    send_and_record(
        record, "08_case2_divider2_open", clients["divider2"], method="open_case",
        args=["CASE-002", accounts["chooser2"].address, "Legacy Relay Unaudited Dissolution", json.dumps(c2_assets), rules_json, 60, 2500, c2_cut, c2_choose],
    )
    record["readbacks"]["after_capacity_full"] = {
        "active_cases": read_final(clients["deployer"], contract_addr, "list_active_cases"),
        "accounting": read_final(clients["deployer"], contract_addr, "get_accounting"),
    }
    assert record["readbacks"]["after_capacity_full"]["accounting"]["active_case_count"] == 2
    save_state(record)

    # 6. Pair 3 approves CASE-003, blocked while 2/2 active capacity is full
    dig3 = read_final(
        clients["deployer"], contract_addr, "get_estate_digest",
        ["CASE-003", accounts["divider3"].address, accounts["chooser3"].address, "Timeout Default Verification Estate", json.dumps(c3_assets), rules_json, 40, 2500, c3_cut, c3_choose],
    )
    send_and_record(record, "09_case3_chooser3_approve", clients["chooser3"], method="approve_estate", args=[dig3])
    send_and_record(
        record, "10_expected_fail_global_capacity_full", clients["divider3"], method="open_case",
        args=["CASE-003", accounts["chooser3"].address, "Timeout Default Verification Estate", json.dumps(c3_assets), rules_json, 40, 2500, c3_cut, c3_choose],
        expected_failure=True,
        expected_error_hint="active case capacity reached",
    )

    # 7. CASE-001 full Cut-and-Choose + poisoned-cut 25-unit slash + clean cut + choice -> slot reclaimed (unpaid!)
    send_and_record(
        record, "11_expected_fail_chooser1_propose", clients["chooser1"], method="propose_partition",
        args=["CASE-001", json.dumps(["api_server", "auth_keys"]), json.dumps(["analytics_dash", "public_docs"])],
        expected_failure=True, expected_error_hint="only divider may propose a partition",
    )
    send_and_record(
        record, "12_expected_fail_overlapping_partition", clients["divider1"], method="propose_partition",
        args=["CASE-001", json.dumps(["api_server", "auth_keys"]), json.dumps(["auth_keys", "analytics_dash", "public_docs"])],
        expected_failure=True, expected_error_hint="strictly disjoint",
    )
    send_and_record(
        record, "13_case1_propose_poisoned_cut", clients["divider1"], method="propose_partition",
        args=["CASE-001", json.dumps(["api_server", "public_docs"]), json.dumps(["auth_keys", "analytics_dash"])],
    )
    send_and_record(
        record, "14_expected_fail_premature_choose", clients["chooser1"], method="choose_bundle",
        args=["CASE-001", "A"], expected_failure=True, expected_error_hint="not open for bundle selection",
    )
    send_and_record(record, "15_case1_audit_poisoned_cut", clients["outsider"], method="audit_partition", args=["CASE-001"])
    c1_poison = read_final(clients["deployer"], contract_addr, "get_case", ["CASE-001"])
    record["readbacks"]["case1_after_poison_audit"] = c1_poison
    save_state(record)
    a1 = c1_poison["audit_history"][-1]
    print(f"[CUT-v2] CASE-001 Attempt 1 overall={a1['overall_status']} per_rule={a1['per_rule']}", flush=True)
    if a1["overall_status"] != "VIOLATION" or a1["per_rule"][0]["severed_assets"] != ["api_server", "auth_keys"]:
        raise RuntimeError(f"STOPPING: unexpected CASE-001 Attempt 1 audit: {a1}")
    assert c1_poison["divider_bond_remaining"] == 75 and c1_poison["chooser_slash_award"] == 25

    send_and_record(
        record, "16_case1_propose_clean_cut", clients["divider1"], method="propose_partition",
        args=["CASE-001", json.dumps(["api_server", "auth_keys"]), json.dumps(["analytics_dash", "public_docs"])],
    )
    send_and_record(record, "17_case1_audit_clean_cut", clients["outsider"], method="audit_partition", args=["CASE-001"])
    c1_clean = read_final(clients["deployer"], contract_addr, "get_case", ["CASE-001"])
    record["readbacks"]["case1_after_clean_audit"] = c1_clean
    save_state(record)
    if c1_clean["audit_history"][-1]["overall_status"] != "VIABLE":
        raise RuntimeError(f"STOPPING: unexpected CASE-001 Attempt 2 audit: {c1_clean['audit_history'][-1]}")

    send_and_record(
        record, "18_expected_fail_divider1_choose", clients["divider1"], method="choose_bundle",
        args=["CASE-001", "A"], expected_failure=True, expected_error_hint="only chooser may select a bundle",
    )
    send_and_record(record, "19_case1_chooser1_picks_A", clients["chooser1"], method="choose_bundle", args=["CASE-001", "A"])
    record["readbacks"]["after_case1_settled_and_reclaimed"] = {
        "ownership": read_final(clients["deployer"], contract_addr, "get_ownership", ["CASE-001"]),
        "active_cases": read_final(clients["deployer"], contract_addr, "list_active_cases"),
        "accounting": read_final(clients["deployer"], contract_addr, "get_accounting"),
    }
    assert record["readbacks"]["after_case1_settled_and_reclaimed"]["active_cases"] == ["CASE-002"]
    save_state(record)

    # 8. CASE-002 UNCLEAR fail-closed -> zero slash, choice blocked -> permissionless expiry reclamation
    send_and_record(
        record, "20_case2_propose_split", clients["divider2"], method="propose_partition",
        args=["CASE-002", json.dumps(["core_node"]), json.dumps(["legacy_bridge"])],
    )
    send_and_record(record, "21_case2_audit_unclear", clients["outsider"], method="audit_partition", args=["CASE-002"])
    c2_unclear = read_final(clients["deployer"], contract_addr, "get_case", ["CASE-002"])
    record["readbacks"]["case2_after_unclear_audit"] = c2_unclear
    save_state(record)
    if c2_unclear["audit_history"][-1]["overall_status"] != "UNCLEAR":
        raise RuntimeError(f"STOPPING: unexpected CASE-002 audit: {c2_unclear['audit_history'][-1]}")
    assert c2_unclear["divider_bond_remaining"] == 60 and c2_unclear["chooser_slash_award"] == 0

    send_and_record(
        record, "22_expected_fail_case2_choose_blocked_on_unclear", clients["chooser2"], method="choose_bundle",
        args=["CASE-002", "A"], expected_failure=True, expected_error_hint="not open for bundle selection",
    )
    wait_until_chain_time(dl["case2_cut_ts"], "case2_cut_deadline")
    send_and_record(record, "23_case2_permissionless_expire", clients["outsider"], method="expire_case", args=["CASE-002"])
    record["readbacks"]["after_case2_expired_reclaimed"] = {
        "case2": read_final(clients["deployer"], contract_addr, "get_case", ["CASE-002"]),
        "active_cases": read_final(clients["deployer"], contract_addr, "list_active_cases"),
        "accounting": read_final(clients["deployer"], contract_addr, "get_accounting"),
    }
    assert record["readbacks"]["after_case2_expired_reclaimed"]["active_cases"] == []
    save_state(record)

    # 9. Capacity recovery: Pair 3 opens CASE-003 using previously blocked approval -> clean audit -> permissionless default_assign!
    send_and_record(
        record, "24_case3_divider3_open_recovered_slot", clients["divider3"], method="open_case",
        args=["CASE-003", accounts["chooser3"].address, "Timeout Default Verification Estate", json.dumps(c3_assets), rules_json, 40, 2500, c3_cut, c3_choose],
    )
    send_and_record(
        record, "25_case3_propose_clean_split", clients["divider3"], method="propose_partition",
        args=["CASE-003", json.dumps(["analytics_dash"]), json.dumps(["public_docs"])],
    )
    send_and_record(record, "26_case3_audit_clean_split", clients["outsider"], method="audit_partition", args=["CASE-003"])
    c3_clean = read_final(clients["deployer"], contract_addr, "get_case", ["CASE-003"])
    record["readbacks"]["case3_after_clean_audit"] = c3_clean
    save_state(record)
    if c3_clean["audit_history"][-1]["overall_status"] != "VIABLE":
        raise RuntimeError(f"STOPPING: unexpected CASE-003 audit: {c3_clean['audit_history'][-1]}")

    wait_until_chain_time(dl["case3_choose_ts"], "case3_choose_deadline")
    send_and_record(record, "27_case3_permissionless_default_assign", clients["outsider"], method="default_assign", args=["CASE-003"])
    c3_own = read_final(clients["deployer"], contract_addr, "get_ownership", ["CASE-003"])
    assert c3_own["status"] == "SETTLED_DEFAULT" and c3_own["slot_released"] is True
    assert c3_own["ownership"] == {
        "analytics_dash": accounts["chooser3"].address.lower(),
        "public_docs": accounts["divider3"].address.lower(),
    }

    # 10. Verify post-reclamation historical reads AND delayed withdrawals across all 3 reclaimed cases
    pre_wd_acct = read_final(clients["deployer"], contract_addr, "get_accounting")
    assert pre_wd_acct["active_case_count"] == 0
    assert pre_wd_acct["reclaimed_case_count"] == 3
    assert pre_wd_acct["outstanding_divider_liabilities"] == 175
    assert pre_wd_acct["outstanding_chooser_liabilities"] == 25
    assert pre_wd_acct["outstanding_bond_liabilities"] == 200
    assert pre_wd_acct["conserved"] is True
    record["readbacks"]["before_delayed_withdrawals"] = {
        "accounting": pre_wd_acct,
        "case1_ownership": read_final(clients["deployer"], contract_addr, "get_ownership", ["CASE-001"]),
        "case1_audits": read_final(clients["deployer"], contract_addr, "get_audits", ["CASE-001"]),
        "case3_ownership": c3_own,
    }
    save_state(record)

    send_and_record(record, "28_case1_delayed_withdraw_divider1", clients["divider1"], method="withdraw_bond", args=["CASE-001"])
    send_and_record(record, "29_case1_delayed_withdraw_chooser1", clients["chooser1"], method="withdraw_bond", args=["CASE-001"])
    send_and_record(
        record, "30_expected_fail_replay_withdraw_divider1", clients["divider1"], method="withdraw_bond",
        args=["CASE-001"], expected_failure=True, expected_error_hint="divider bond has already been withdrawn",
    )
    send_and_record(record, "31_case2_delayed_withdraw_divider2", clients["divider2"], method="withdraw_bond", args=["CASE-002"])
    send_and_record(record, "32_case3_delayed_withdraw_divider3", clients["divider3"], method="withdraw_bond", args=["CASE-003"])

    final_acct = read_final(clients["deployer"], contract_addr, "get_accounting")
    record["readbacks"]["final"] = {
        "active_cases": read_final(clients["deployer"], contract_addr, "list_active_cases"),
        "accounting": final_acct,
        "case1": read_final(clients["deployer"], contract_addr, "get_case", ["CASE-001"]),
        "case2": read_final(clients["deployer"], contract_addr, "get_case", ["CASE-002"]),
        "case3": read_final(clients["deployer"], contract_addr, "get_case", ["CASE-003"]),
    }
    assert final_acct["conserved"] is True
    assert final_acct["total_bonds_in"] == 200
    assert final_acct["total_paid_out"] == 200
    assert final_acct["outstanding_divider_liabilities"] == 0
    assert final_acct["outstanding_chooser_liabilities"] == 0
    assert final_acct["outstanding_bond_liabilities"] == 0
    assert final_acct["total_held"] == 0
    assert final_acct["active_case_count"] == 0
    assert final_acct["total_case_count"] == 3
    assert final_acct["reclaimed_case_count"] == 3
    record["completed_at_utc"] = iso()
    save_state(record)

    MANIFEST_OUT.parent.mkdir(parents=True, exist_ok=True)
    MANIFEST_OUT.write_text(json.dumps(record, indent=2, default=str) + "\n", encoding="utf-8", newline="\n")
    print("[CUT-v2] ALL 32 LIVE TRANSACTIONS AND VERIFICATIONS PASSED!", flush=True)


if __name__ == "__main__":
    main()
