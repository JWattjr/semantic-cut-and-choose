# Security & Consensus Notes — SemanticCutAndChoose (v2)

## Consensus Binding & Structural Invariant

- `leader_fn` and `validator_fn` capture only the plain local `snapshot` dict constructed before `gl.vm.run_nondet_unsafe`; `self` is never referenced inside either closure.
- `validator_fn` independently fetches all pinned asset URLs (`1..4000` raw bytes, HTTP 200, valid non-empty UTF-8, exact `expected_sha256`), re-runs `gl.nondet.exec_prompt`, normalizes both leader and validator payloads through `_valid_audit_result`, and requires exact byte-for-byte canonical JSON equality (`_canonical(leader) == _canonical(mine)`).
- Every persisted field (`snapshot_digest`, `case_id`, `attempt`, `partition_digest`, `audit_mode`, `overall_status`, `sources`, `per_rule[{rule_id, status, severed_assets}]`) uses frozen allowlists (`rule_id`, `asset_id`, `RULE_STATUSES`) and is exact-equal compared. Zero free-form text is stored.
- **Cross-bundle `severed_assets` invariant**: `_normalize_per_rule` deterministically rejects any `VIOLATION` citing `< 2` assets, unknown/duplicate asset IDs, or assets in only one bundle (must cite at least one asset in `BUNDLE_A` and at least one in `BUNDLE_B`).

## Admission, Capacity Safety & Bounded Work

- **No unilateral capacity consumption**: `open_case` reverts unless `chooser` previously approved the exact canonical `estate_digest` (`approve_estate`), consuming zero active slots or case storage on failure. Any single-character tamper after approval changes the digest and reverts.
- **Reusable capacity & bounded O(1)/O(16) work**: Active occupancy uses fixed indices `0..max_active_cases-1` (`<= 16`) in `active_slots`. Every terminal transition (`SETTLED`, `SETTLED_DEFAULT`, `FAILED_SLASHED`, `EXPIRED_UNRESOLVED`) releases the active slot in O(1) while leaving `cases[case_id]` permanently readable and `withdraw_bond` permanently executable. Unpaid withdrawals cannot squat slots.
- **Coordinated saturation bounds & documented tradeoff**: Configuring `max_active_per_address < max_active_cases` blocks a single colluding pair from filling all slots, and `max_case_duration_seconds` bounds every case's lifetime until permissionless `expire_case` or `default_assign` reclaims its slot. Because admission is open and bonds are synthetic, multiple coordinated Sybil address pairs can still temporarily fill and refill global slots across windows.
- **Independent O(1) double-entry accounting**: `outstanding_divider_liabilities` and `outstanding_chooser_liabilities` are updated independently of `total_bonds_in` and `total_paid_out`, and `_assert_accounting_conserved()` verifies `outstanding_divider_liabilities + outstanding_chooser_liabilities == total_bonds_in - total_paid_out` after every admission, slash, and withdrawal—with zero loops over historical cases.

## Fail-Closed Evidence, Role Isolation & Replay Protection

- Any source failure (`HTTP_NON_200`, `EMPTY_BODY`, `WHITESPACE_ONLY`, `OVERSIZED`, `INVALID_UTF8`, `DIGEST_MISMATCH`, `FETCH_ERROR`) deterministically produces `audit_mode = "SOURCE_INVALID"` and `status = "UNCLEAR"` for all rules without calling the LLM; `choose_bundle` remains blocked and no bond is slashed.
- Strict role separation (`divider != chooser`; Chooser-only `approve_estate` / `choose_bundle`; Divider-only `open_case` / `propose_partition`; party-only `withdraw_bond`). Historical `case_id` cannot be overwritten after reclamation; approvals are consumed once; `withdraw_bond` is once-only per party per case.
