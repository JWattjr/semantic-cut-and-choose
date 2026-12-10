# Security & Consensus Notes — SemanticCutAndChoose

## Consensus Binding & Structural Invariant

- `leader_fn` and `validator_fn` capture only the plain local `snapshot` dictionary constructed before `gl.vm.run_nondet_unsafe`; `self` is never referenced inside either closure.
- `validator_fn` independently fetches all pinned asset URLs, verifies raw byte caps and `expected_sha256`, re-runs `gl.nondet.exec_prompt`, normalizes both leader and validator payloads through `_valid_audit_result`, and requires exact byte-for-byte canonical JSON equality (`_canonical(leader) == _canonical(mine)`).
- Every stored field (`snapshot_digest`, `case_id`, `attempt`, `partition_digest`, `audit_mode`, `overall_status`, `sources`, `per_rule[{rule_id, status, severed_assets}]`) is bound to frozen allowlists (`rule_id`, `asset_id`, `RULE_STATUSES`) and exact-equal compared. Zero free-form text is persisted.
- **Cross-bundle `severed_assets` check**: `_normalize_per_rule` deterministically rejects any `VIOLATION` whose `severed_assets` list contains `< 2` assets, unknown/duplicate IDs, or assets residing solely inside one bundle (must include at least one asset in `BUNDLE_A` and at least one in `BUNDLE_B`).

## Fail-Closed Evidence Handling

- Every asset specification URL must be a public HTTPS DNS hostname returning HTTP 200, `1..4000` raw bytes (no silent truncation), valid non-empty UTF-8, and exact `expected_sha256` match.
- Any evidence failure (`HTTP_NON_200`, `EMPTY_BODY`, `WHITESPACE_ONLY`, `OVERSIZED`, `INVALID_UTF8`, `DIGEST_MISMATCH`, `FETCH_ERROR`) deterministically produces `audit_mode = "SOURCE_INVALID"` and `status = "UNCLEAR"` for all rules without calling the LLM.
- `UNCLEAR` fails closed: `choose_bundle` remains locked and no bond is slashed.

## Role Isolation, Anti-Stalling & Accounting

- `divider` and `chooser` must be distinct addresses. Only `chooser` may call `confirm_estate` and `choose_bundle`; only `divider` may call `propose_partition`; outsiders cannot call any role-gated write or `withdraw_bond`.
- `slash_bps` is bounded to `1..5000` (at most 50% per attempt across `MAX_ATTEMPTS = 2`), preventing negative balances or over-slashing.
- Anti-stalling: once a cut passes `VIABLE` (`CHOOSE_OPEN`), if `chooser` fails to pick by `choose_deadline_iso`, anyone may call `default_assign(case_id)` to finalize `Bundle A -> chooser`, `Bundle B -> divider`.
- Replay & terminal guards: terminal cases reject all mutations; `withdraw_bond` is callable at most once per party per case; `get_accounting()` recomputes and verifies `total_bonds_in == total_paid_out + total_held` across all stored cases.
