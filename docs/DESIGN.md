# SemanticCutAndChoose (v2) — Architecture & Design

## Mechanism

`SemanticCutAndChoose` implements a two-party **Cut-and-Choose** dissolution protocol for `2..6` indivisible operational assets with digest-bound mutual admission, reusable active capacity slots, semantic non-severance auditing, anti-poisoning slashing, and O(1) double-entry bond accounting.

1. **Deployment Bounds (`__init__`)**:
   - Immutable constructor parameters: `max_active_cases` (`1..16`), `max_active_per_address` (`1..max_active_cases`, configured strictly below `max_active_cases` for multi-slot deployments), and `max_case_duration_seconds` (`60..2592000`, up to 30 days). Owner has zero post-deploy override or withdrawal privilege.
2. **Digest-Bound Mutual Admission (`get_estate_digest`, `approve_estate`, `revoke_estate_approval`, `open_case`)**:
   - A unilateral proposal **never consumes active case capacity**.
   - `get_estate_digest(...)` hashes the canonical estate tuple `(contract_address, case_id, divider, chooser, estate_title, assets, rules, bond_units, slash_bps, cut_deadline_iso, choose_deadline_iso)`.
   - Only `chooser` calls `approve_estate(estate_digest)` (storing a boolean approval keyed by `chooser|estate_digest` outside the active slot table; revocable via `revoke_estate_approval` prior to activation).
   - Only `divider` calls `open_case(...)`. The contract recomputes `estate_digest`, rejects any unapproved or tampered parameters, checks `now < cut_deadline < choose_deadline`, `choose_deadline - now <= max_case_duration_seconds`, global `active_case_count < max_active_cases`, and per-address `active_count < max_active_per_address` for both parties.
   - Upon passing, the approval is consumed once, the case is assigned an index `0..max_active_cases-1` in `active_slots` in status `OPEN`, `case_id` uniqueness is permanently locked, and O(1) bond accounting is updated.
   - **Admission & saturation tradeoff**: Admission is permissionless (no centralized gatekeeper). Configuring `max_active_per_address < max_active_cases` prevents any single pair of addresses from exhausting multi-slot capacity, while `max_case_duration_seconds` caps each case's occupancy horizon before permissionless `expire_case` or `default_assign` reclaims its slot. Because bonds are synthetic and accounts are open, coordinated multi-account (Sybil) pairs can still fill and refill active capacity across windows; eliminating Sybil saturation completely would require real collateral custody or a centralized allowlist.
3. **Disjoint Partition (`propose_partition`)**:
   - Only `divider` proposes `(bundle_a_json, bundle_b_json)` while `OPEN` before `cut_deadline` (`MAX_ATTEMPTS = 2`).
   - Deterministic code enforces $A \neq \emptyset, B \neq \emptyset, A \cap B = \emptyset, A \cup B = U$.
4. **Permissionless Whole-Partition Non-Severance Audit (`audit_partition`)**:
   - Snapshots all inputs into plain locals (`self` never referenced inside `leader_fn` or `validator_fn`).
   - Leader and validators independently fetch all pinned HTTPS specs (`1..4000` raw bytes, HTTP 200, strict UTF-8, exact `expected_sha256`). Any broken/mismatched/oversized source deterministically yields `audit_mode = "SOURCE_INVALID"` and `status = "UNCLEAR"` for every rule.
   - Validators evaluate all frozen rules and return strict allowlisted JSON `{"per_rule": [{"rule_id", "status": "VIABLE|VIOLATION|UNCLEAR", "severed_assets": [...]}]}`.
   - Deterministic cross-bundle check rejects any `VIOLATION` whose `severed_assets` list fails to span both `BUNDLE_A` and `BUNDLE_B` (`>= 2` frozen asset IDs) or any non-`VIOLATION` with non-empty `severed_assets`.
   - `validator_fn` requires exact byte-for-byte canonical JSON equality across every persisted field.
   - **Deterministic transition:**
     - All `VIABLE` -> `CHOOSE_OPEN`.
     - Any `VIOLATION` -> slashes `max(1, (bond_units * slash_bps) // 10000)` (capped at remaining bond) from Divider to Chooser, updating O(1) liabilities. Attempt 1 returns to `OPEN`; Attempt 2 terminates as `FAILED_SLASHED` and releases the active slot.
     - No `VIOLATION`, any `UNCLEAR` -> fails closed (`choose_bundle` never unlocks, zero slash); Attempt 2 terminates as `EXPIRED_UNRESOLVED` and releases the active slot.
5. **Selection (`choose_bundle`), Permissionless Timeout (`default_assign` / `expire_case`), & Slot Reclamation**:
   - While `CHOOSE_OPEN` and `<= choose_deadline`, only `chooser` calls `choose_bundle(case_id, "A" | "B")`, atomically recording 100% disjoint `ownership[asset_id]` (`SETTLED`) and releasing the active slot in O(1).
   - After `choose_deadline` in `CHOOSE_OPEN`, anyone may call `default_assign(case_id)` (`Bundle A -> chooser`, `Bundle B -> divider`, `SETTLED_DEFAULT`) and release the slot.
   - After `cut_deadline` in `OPEN` or `PENDING_AUDIT`, anyone may call `expire_case(case_id)` (`EXPIRED_UNRESOLVED`) and release the slot.
   - **Permanent historical preservation**: Releasing a slot clears only `active_slots[slot_index]` and decrements active counters. `cases[case_id]` is never deleted or overwritable, so `get_case`, `get_audits`, `get_ownership`, and delayed `withdraw_bond` calls remain permanently available after reclamation and slot reuse. Unpaid withdrawals can never hold active capacity hostage.

## What the Choice and Timeout Paths Actually Guarantee

- **`choose_bundle` path (`SETTLED`)**: Guarantees the Chooser first selection between two verified non-severed bundles `(Bundle A, Bundle B)`. Under the Chooser's own subjective preferences over those two bundles, the Chooser is assured their preferred bundle of the pair, creating a strong incentive for the Divider to balance the cut. It does **not** guarantee mathematical envy-freeness against hidden off-chain valuations, external side agreements, unmodeled asset properties outside the frozen specs, or Divider estimation error.
- **`default_assign` timeout path (`SETTLED_DEFAULT`)**: Guarantees bounded liveness and slot recovery if the Chooser fails to select before `choose_deadline`, preventing indefinite lockup or slot squatting. It deterministically assigns `Bundle A` to the Chooser and `Bundle B` to the Divider; it does **not** guarantee preference optimality or envy-freeness for an unresponsive Chooser (a Divider anticipating Chooser absence could place preferred assets in Bundle B).

## Independent O(1) Double-Entry Accounting

The contract never loops over historical cases. Instead it tracks `total_bonds_in`, `total_paid_out`, `outstanding_divider_liabilities`, and `outstanding_chooser_liabilities` independently in O(1) across admission, slashing, terminalization, slot reuse, and delayed withdrawals, enforcing after every mutating write:

$$\text{outstanding\_divider\_liabilities} + \text{outstanding\_chooser\_liabilities} = \text{total\_bonds\_in} - \text{total\_paid\_out} \ge 0$$

All units are synthetic bookkeeping units; no GEN or token is custodied or transferred. Historical v1 StudioNet evidence (`c75068c`) is preserved separately in `deployments/historical-v1-studionet-release.json`.
