# SemanticCutAndChoose — Architecture & Design

## Mechanism

`SemanticCutAndChoose` implements a game-theoretic **Cut-and-Choose** dissolution protocol for `2..6` indivisible operational assets co-owned by two distinct parties (`divider` and `chooser`), gated by an impartial semantic **non-severance viability audit** before selection opens.

1. **Freeze Estate (`open_case`) & Mutual Confirmation (`confirm_estate`)**:
   - The `divider` opens a bounded case (`MAX_CASES = 16`), depositing conserved synthetic bond `bond_units`, naming a distinct `chooser`, freezing `2..6` indivisible assets (`asset_id`, pinned HTTPS `url`, `expected_sha256`), `1..3` natural-language viability/non-severance rules (`rule_id`, `description`), `slash_bps` (`1..5000`), and strictly ordered deadlines (`now < cut_deadline < choose_deadline`).
   - Only `chooser` may call `confirm_estate(case_id)` to transition from `AWAITING_CONFIRMATION` to `OPEN`, preventing unilateral forced estates.
2. **Propose Partition (`propose_partition`)**:
   - Only `divider` may propose `(bundle_a_json, bundle_b_json)` while `OPEN` before `cut_deadline` (bounded to `MAX_ATTEMPTS = 2`).
   - Deterministic code verifies an exact disjoint cover: $A \neq \emptyset$, $B \neq \emptyset$, $A \cap B = \emptyset$, and $A \cup B = U$. Any omission, duplication, or overlap reverts immediately.
   - Canonical sorted bundles produce `partition_digest`, moving the case to `PENDING_AUDIT`.
3. **Permissionless Whole-Partition Viability Audit (`audit_partition`)**:
   - Anyone calls `audit_partition(case_id)` while `PENDING_AUDIT` before `cut_deadline`.
   - All case data and the pending partition are snapshotted into plain local variables before entering nondeterministic closures (`self` is never referenced inside `leader_fn` or `validator_fn`).
   - Leader and validators independently fetch every pinned asset specification (`1..4000` raw bytes, HTTP 200, strict UTF-8, non-empty, exact `expected_sha256` match). Any failed/mismatched/oversized source deterministically forces `audit_mode = "SOURCE_INVALID"` and `status = "UNCLEAR"` for every rule (fail closed).
   - Otherwise, validators evaluate all frozen rules over the proposed `(BUNDLE_A, BUNDLE_B)` split and return strict allowlisted JSON `{"per_rule": [{"rule_id", "status": "VIABLE|VIOLATION|UNCLEAR", "severed_assets": [...]}]}`.
   - **Cross-bundle structural invariant**: deterministic code rejects any `VIOLATION` whose `severed_assets` fail to contain `>= 2` distinct frozen `asset_id`s spanning **both** `BUNDLE_A` and `BUNDLE_B`, or any non-`VIOLATION` rule with non-empty `severed_assets`.
   - Validators independently re-fetch, re-evaluate, validate, and require **exact canonical equality** across every stored field (`snapshot_digest`, `case_id`, `attempt`, `partition_digest`, `audit_mode`, `overall_status`, `sources`, `per_rule`).
4. **Deterministic Anti-Poisoning Slashing & State Transitions**:
   - All rules `VIABLE` → unlocks `CHOOSE_OPEN`.
   - Any rule `VIOLATION` → slashes `max(1, (bond_units * slash_bps) // 10000)` (capped at remaining bond) from `divider_bond_remaining` to `chooser_slash_award`. If `attempts_used < 2`, returns to `OPEN` for one clean revision; otherwise terminates as `FAILED_SLASHED` with no ownership transfer.
   - No `VIOLATION`, any `UNCLEAR` → fails closed (`choose_bundle` never unlocks, zero slash); returns to `OPEN` (or `EXPIRED_UNRESOLVED` on final attempt).
5. **Envy-Free Selection (`choose_bundle`) & Anti-Stalling Default (`default_assign`)**:
   - While `CHOOSE_OPEN` and `<= choose_deadline`, only `chooser` calls `choose_bundle(case_id, "A" | "B")`, atomically assigning 100% disjoint `ownership[asset_id]` (`chooser` gets chosen bundle; `divider` gets complement) and settling terminal `SETTLED`.
   - After `choose_deadline`, anyone may call `default_assign(case_id)` to assign `Bundle A` to `chooser` and `Bundle B` to `divider` (`SETTLED_DEFAULT`), preventing the Chooser from stalling dissolution after a verified clean cut.
   - After `cut_deadline` in pre-choice states, anyone calls `expire_case(case_id)` (`EXPIRED_UNRESOLVED`).
6. **Pull Bond Withdrawals (`withdraw_bond`)**: In any terminal state, `divider` and `chooser` each withdraw their conserved entitlement once.

## Accounting Invariant

All bond units are **synthetic bookkeeping units** (no GEN or token custody). After every write, `get_accounting()` independently sums all cases and enforces:

$$\text{total\_bonds\_in} = \text{total\_paid\_out} + \text{total\_held}$$

## Scope & Limits

- Synthetic ledger units and on-chain ownership receipts only; no native asset custody or legal title transfer.
- Asset specs must be public HTTPS UTF-8 documents `<= 4000` raw bytes matching `expected_sha256`; no external link-following or publisher signature verification occurs.
