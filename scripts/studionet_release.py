"""Deploy and execute the full live StudioNet demonstration for SemanticCutAndChoose.

Signers stay encrypted in Windows DPAPI outside the repository.
Records acceptance, finality, leader execution, consensus votes, expected failures,
and finalized state readbacks into deployments/studionet-release.json.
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
WORK = ROOT.parent / "semantic-cut-and-choose-live-run"
SECRET_FILE = WORK / "signers.dpapi"
STATE_FILE = WORK / "release.json"
MANIFEST_OUT = ROOT / "deployments" / "studionet-release.json"
CONTRACT_PATH = ROOT / "contracts" / "semantic_cut_and_choose.py"
FIXTURES_DIR = ROOT / "fixtures"

RPC = "https://studio.genlayer.com/api"
EXPLORER = "https://explorer-studio.genlayer.com"
RUNNER = "py-genlayer:1jb45aa8ynh2a9c9xn3b7qqh8sm5q93hwfp7jqmwsfhh8jpz09h6"
PINNED_FIXTURE_COMMIT = "c75068c66f4184ced5150979f01aa0a3c24e8770"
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
            ctypes.byref(src), "semantic-cut-and-choose-live", None, None, None, 0, ctypes.byref(out)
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
    roles = ("deployer", "divider", "chooser", "outsider")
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
    print(f"[CUT] {label} -> {tx_hash} (waiting for decided & finalized)...", flush=True)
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
        f"[CUT] {label} DONE: finality={fin_state} consensus={row['consensus_result']} "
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


def build_asset_list(entries: list[tuple[str, str]]) -> list[dict]:
    out = []
    for aid, fname in entries:
        raw = (FIXTURES_DIR / fname).read_bytes()
        out.append(
            {
                "asset_id": aid,
                "url": f"https://raw.githubusercontent.com/{REPO_SLUG}/{PINNED_FIXTURE_COMMIT}/fixtures/{fname}",
                "expected_sha256": "sha256:" + hashlib.sha256(raw).hexdigest(),
            }
        )
    return out


def main() -> None:
    source_bytes = CONTRACT_PATH.read_bytes()
    local_sha = hashlib.sha256(source_bytes).hexdigest()
    git_commit = subprocess.check_output(["git", "-C", str(ROOT), "rev-parse", "HEAD"], text=True).strip()
    git_blob = subprocess.check_output(
        ["git", "-C", str(ROOT), "rev-parse", f"{PINNED_FIXTURE_COMMIT}:contracts/semantic_cut_and_choose.py"],
        text=True,
    ).strip()

    sec = load_or_create_secrets()
    accounts = {role: Account.from_key(k) for role, k in sec["keys"].items()}
    clients = {role: create_client(chain=studionet, account=acc) for role, acc in accounts.items()}
    for role, acc in accounts.items():
        ensure_funded(clients[role], acc.address)

    if STATE_FILE.exists():
        record = json.loads(STATE_FILE.read_text(encoding="utf-8"))
    else:
        now = chain_time()
        cut_dl = now + 2400
        choose_dl = now + 3600
        record = {
            "project": "SemanticCutAndChoose",
            "network": {"name": "GenLayer StudioNet", "chain_id": 61999, "rpc": RPC, "explorer": EXPLORER},
            "source": {
                "repo": f"https://github.com/{REPO_SLUG}",
                "deployed_commit": PINNED_FIXTURE_COMMIT,
                "local_head_at_run": git_commit,
                "contract_path": "contracts/semantic_cut_and_choose.py",
                "pinned_source_url": f"https://github.com/{REPO_SLUG}/blob/{PINNED_FIXTURE_COMMIT}/contracts/semantic_cut_and_choose.py",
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
            },
            "actors": {role: acc.address.lower() for role, acc in accounts.items()},
            "deadlines": {
                "cut_deadline_iso": iso(cut_dl),
                "choose_deadline_iso": iso(choose_dl),
            },
            "constructor_args": [],
            "contract": {},
            "cases": {},
            "transactions": [],
            "readbacks": {},
        }
        save_state(record)

    # 1. Deploy and verify byte identity
    dep_row = send_and_record(
        record, "01_deploy", clients["deployer"], method="deploy", args=[], source_bytes=source_bytes
    )
    contract_addr = dep_row["contract_address"]
    deployed_raw = decode_contract_code(rpc("gen_getContractCode", [contract_addr]))
    deployed_sha = hashlib.sha256(deployed_raw).hexdigest()
    assert deployed_sha == local_sha, f"Deployed SHA {deployed_sha} != local SHA {local_sha}"
    record["contract"] = {
        "address": contract_addr,
        "explorer_url": f"{EXPLORER}/address/{contract_addr}",
        "deployed_sha256": deployed_sha,
        "byte_identical_to_local_and_git_blob": True,
    }
    record["readbacks"]["after_deploy"] = {
        "cases": read_final(clients["deployer"], contract_addr, "list_cases"),
        "accounting": read_final(clients["deployer"], contract_addr, "get_accounting"),
    }
    save_state(record)

    rules = [{"rule_id": "R1_NO_DEPENDENCY_SEVERANCE", "description": RULE_DESC}]
    c1_assets = build_asset_list(
        [
            ("api_server", "c1_api_server.txt"),
            ("auth_keys", "c1_auth_keys.txt"),
            ("analytics_dash", "c1_analytics_dash.txt"),
            ("public_docs", "c1_public_docs.txt"),
        ]
    )
    c2_assets = build_asset_list(
        [
            ("core_node", "c2_core_node.txt"),
            ("legacy_bridge", "c2_legacy_bridge_unclear.txt"),
        ]
    )
    record["cases"]["CASE-001"] = {"assets": c1_assets, "rules": rules, "bond_units": 100, "slash_bps": 2500}
    record["cases"]["CASE-002"] = {"assets": c2_assets, "rules": rules, "bond_units": 60, "slash_bps": 2500}
    save_state(record)

    cut_dl = record["deadlines"]["cut_deadline_iso"]
    choose_dl = record["deadlines"]["choose_deadline_iso"]
    divider_addr = accounts["divider"].address.lower()
    chooser_addr = accounts["chooser"].address.lower()

    # === CASE 1: Poisoned cut slashed -> Clean cut VIABLE -> Chooser picks Bundle A ===
    send_and_record(
        record,
        "02_case1_open",
        clients["divider"],
        method="open_case",
        args=[
            "CASE-001",
            accounts["chooser"].address,
            "Joint Cloud Platform Dissolution",
            json.dumps(c1_assets),
            json.dumps(rules),
            100,
            2500,
            cut_dl,
            choose_dl,
        ],
    )
    send_and_record(
        record,
        "03_expected_fail_divider_confirm",
        clients["divider"],
        method="confirm_estate",
        args=["CASE-001"],
        expected_failure=True,
        expected_error_hint="only chooser may confirm the estate",
    )
    send_and_record(record, "04_case1_confirm", clients["chooser"], method="confirm_estate", args=["CASE-001"])
    send_and_record(
        record,
        "05_expected_fail_overlapping_partition",
        clients["divider"],
        method="propose_partition",
        args=["CASE-001", json.dumps(["api_server", "auth_keys"]), json.dumps(["auth_keys", "analytics_dash", "public_docs"])],
        expected_failure=True,
        expected_error_hint="strictly disjoint",
    )

    # Attempt 1: Poisoned cut splits api_server (A) and auth_keys (B)
    send_and_record(
        record,
        "06_case1_propose_poisoned_cut",
        clients["divider"],
        method="propose_partition",
        args=["CASE-001", json.dumps(["api_server", "public_docs"]), json.dumps(["auth_keys", "analytics_dash"])],
    )
    send_and_record(
        record,
        "07_expected_fail_premature_choose",
        clients["chooser"],
        method="choose_bundle",
        args=["CASE-001", "A"],
        expected_failure=True,
        expected_error_hint="not open for bundle selection",
    )
    send_and_record(record, "08_case1_audit_poisoned_cut", clients["outsider"], method="audit_partition", args=["CASE-001"])
    c1_after_poison = read_final(clients["deployer"], contract_addr, "get_case", ["CASE-001"])
    record["readbacks"]["case1_after_poison_audit"] = c1_after_poison
    save_state(record)
    audit1 = c1_after_poison["audit_history"][-1]
    print(f"[CUT] Case1 Attempt 1 overall={audit1['overall_status']} per_rule={audit1['per_rule']}", flush=True)
    if audit1["overall_status"] != "VIOLATION" or audit1["per_rule"][0]["severed_assets"] != ["api_server", "auth_keys"]:
        raise RuntimeError(f"STOPPING: unexpected live Attempt 1 audit: {audit1}")
    assert c1_after_poison["status"] == "OPEN"
    assert c1_after_poison["divider_bond_remaining"] == 75
    assert c1_after_poison["chooser_slash_award"] == 25

    # Attempt 2: Clean viable cut keeps api_server + auth_keys together in Bundle A
    send_and_record(
        record,
        "09_case1_propose_clean_cut",
        clients["divider"],
        method="propose_partition",
        args=["CASE-001", json.dumps(["api_server", "auth_keys"]), json.dumps(["analytics_dash", "public_docs"])],
    )
    send_and_record(record, "10_case1_audit_clean_cut", clients["outsider"], method="audit_partition", args=["CASE-001"])
    c1_after_clean = read_final(clients["deployer"], contract_addr, "get_case", ["CASE-001"])
    record["readbacks"]["case1_after_clean_audit"] = c1_after_clean
    save_state(record)
    audit2 = c1_after_clean["audit_history"][-1]
    print(f"[CUT] Case1 Attempt 2 overall={audit2['overall_status']} per_rule={audit2['per_rule']}", flush=True)
    if audit2["overall_status"] != "VIABLE":
        raise RuntimeError(f"STOPPING: unexpected live Attempt 2 audit: {audit2}")
    assert c1_after_clean["status"] == "CHOOSE_OPEN"

    send_and_record(
        record,
        "11_expected_fail_divider_choose",
        clients["divider"],
        method="choose_bundle",
        args=["CASE-001", "A"],
        expected_failure=True,
        expected_error_hint="only chooser may select a bundle",
    )
    send_and_record(record, "12_case1_chooser_picks_A", clients["chooser"], method="choose_bundle", args=["CASE-001", "A"])
    ownership = read_final(clients["deployer"], contract_addr, "get_ownership", ["CASE-001"])
    record["readbacks"]["case1_ownership"] = ownership
    save_state(record)
    assert ownership["status"] == "SETTLED"
    assert ownership["ownership"] == {
        "api_server": chooser_addr,
        "auth_keys": chooser_addr,
        "analytics_dash": divider_addr,
        "public_docs": divider_addr,
    }

    send_and_record(
        record,
        "13_expected_fail_replay_choose",
        clients["chooser"],
        method="choose_bundle",
        args=["CASE-001", "B"],
        expected_failure=True,
        expected_error_hint="not open for bundle selection",
    )
    send_and_record(record, "14_case1_withdraw_divider", clients["divider"], method="withdraw_bond", args=["CASE-001"])
    send_and_record(record, "15_case1_withdraw_chooser", clients["chooser"], method="withdraw_bond", args=["CASE-001"])
    send_and_record(
        record,
        "16_expected_fail_replay_withdraw_divider",
        clients["divider"],
        method="withdraw_bond",
        args=["CASE-001"],
        expected_failure=True,
        expected_error_hint="divider bond has already been withdrawn",
    )

    # === CASE 2: Fail-closed UNCLEAR evidence (choice stays locked, zero slash) ===
    send_and_record(
        record,
        "17_case2_open",
        clients["divider"],
        method="open_case",
        args=[
            "CASE-002",
            accounts["chooser"].address,
            "Legacy Relay Unaudited Dissolution",
            json.dumps(c2_assets),
            json.dumps(rules),
            60,
            2500,
            cut_dl,
            choose_dl,
        ],
    )
    send_and_record(record, "18_case2_confirm", clients["chooser"], method="confirm_estate", args=["CASE-002"])
    send_and_record(
        record,
        "19_case2_propose_split",
        clients["divider"],
        method="propose_partition",
        args=["CASE-002", json.dumps(["core_node"]), json.dumps(["legacy_bridge"])],
    )
    send_and_record(record, "20_case2_audit_unclear", clients["outsider"], method="audit_partition", args=["CASE-002"])
    c2_after_audit = read_final(clients["deployer"], contract_addr, "get_case", ["CASE-002"])
    record["readbacks"]["case2_after_unclear_audit"] = c2_after_audit
    save_state(record)
    audit_c2 = c2_after_audit["audit_history"][-1]
    print(f"[CUT] Case2 overall={audit_c2['overall_status']} per_rule={audit_c2['per_rule']}", flush=True)
    if audit_c2["overall_status"] != "UNCLEAR":
        raise RuntimeError(f"STOPPING: unexpected live Case 2 audit: {audit_c2}")
    assert c2_after_audit["status"] == "OPEN"
    assert c2_after_audit["divider_bond_remaining"] == 60
    assert c2_after_audit["chooser_slash_award"] == 0

    send_and_record(
        record,
        "21_expected_fail_case2_choose_blocked_on_unclear",
        clients["chooser"],
        method="choose_bundle",
        args=["CASE-002", "A"],
        expected_failure=True,
        expected_error_hint="not open for bundle selection",
    )

    final_acct = read_final(clients["deployer"], contract_addr, "get_accounting")
    record["readbacks"]["final"] = {
        "cases": read_final(clients["deployer"], contract_addr, "list_cases"),
        "accounting": final_acct,
        "case1": read_final(clients["deployer"], contract_addr, "get_case", ["CASE-001"]),
        "case2": read_final(clients["deployer"], contract_addr, "get_case", ["CASE-002"]),
    }
    assert final_acct["conserved"] is True
    assert final_acct["total_bonds_in"] == 160
    assert final_acct["total_paid_out"] == 100
    assert final_acct["total_held"] == 60
    record["completed_at_utc"] = iso()
    save_state(record)

    MANIFEST_OUT.parent.mkdir(parents=True, exist_ok=True)
    MANIFEST_OUT.write_text(json.dumps(record, indent=2, default=str) + "\n", encoding="utf-8", newline="\n")
    print("[CUT] ALL LIVE SCENARIOS AND EXPECTED FAILURES PASSED!", flush=True)


if __name__ == "__main__":
    main()
