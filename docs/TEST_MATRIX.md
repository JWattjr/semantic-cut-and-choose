# Local Direct-Mode Test Matrix — SemanticCutAndChoose

All 14 tests in `tests/test_cut_and_choose.py` passed locally (`2.66s`, `genlayer-test==0.30.0rc2`, cached `v0.6.0-rc5`, mocked web/LLM with explicit `vm.run_validator()` verification). Local direct tests do not establish live consensus; see `deployments/studionet-release.json` for live StudioNet evidence.

| # | Test Case | Invariant / Guard Verified | Result |
|---|---|---|---|
| 1 | `test_poisoned_cut_slashed_then_clean_cut_settled_with_disjoint_ownership` | Poisoned Attempt 1 (`api_server` vs `auth_keys`) returns `VIOLATION`, slashes 25% (`25` units) to Chooser, locks `choose_bundle`; clean Attempt 2 returns `VIABLE`; Chooser picks `A` -> 100% disjoint ownership; Divider/Chooser withdraw `75`/`25`; wrong-role & replay writes revert; accounting conserved | PASS |
| 2 | `test_double_violation_closes_failed_slashed` | 2 consecutive violations exhaust `MAX_ATTEMPTS=2`, terminate as `FAILED_SLASHED` with `60` slashed to Chooser, `40` refunded to Divider, zero ownership transfer | PASS |
| 3 | `test_unclear_fails_closed_without_slash_and_blocks_choice` | `UNCLEAR` audit never unlocks `choose_bundle`, slashes `0`, and `expire_case` after `cut_deadline` refunds 100% of bond | PASS |
| 4 | `test_anti_stalling_default_assign_after_choose_deadline` | Premature `default_assign` reverts; post-deadline `choose_bundle` reverts; permissionless `default_assign` finalizes `SETTLED_DEFAULT` (`A -> chooser`, `B -> divider`) | PASS |
| 5 | `test_adversarial_leader_forged_fields_rejected_by_validator` | Same headline `VIOLATION` with forged `severed_assets` (different cross-bundle or same-bundle pair), forged `raw_bytes`, forged `partition_digest`, or validator verdict mismatch all return `False` from `run_validator()` | PASS |
| 6–11 | `test_evidence_failures_force_unclear_fail_closed` (6 parametrized cases) | HTTP 500, empty body, whitespace-only body, oversized (`4001` bytes), invalid UTF-8, and SHA-256 `DIGEST_MISMATCH` force `SOURCE_INVALID` / `UNCLEAR` with zero slash and choice blocked | PASS (6/6) |
| 12 | `test_malformed_llm_outputs_rejected_without_state_change` | Invented `rule_id`, invented status, non-empty `severed_assets` on `VIABLE`, same-bundle `severed_assets` on `VIOLATION`, invented `asset_id`, and `< 2` `severed_assets` all raise `[LLM_ERROR]` with zero state change | PASS |
| 13 | `test_role_and_partition_guards` | `divider == chooser` rejected; wrong-role `confirm_estate` and `propose_partition` rejected; overlapping, incomplete, empty, unknown, and duplicate-asset partitions all revert | PASS |
| 14 | `test_chooser_picks_bundle_b_and_unconfirmed_case_expires` | Selecting Bundle `B` reverses ownership (`B -> chooser`, `A -> divider`) with 100% bond return; unconfirmed case expires cleanly with full refund | PASS |
