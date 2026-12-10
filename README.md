# Semantic Cut-and-Choose (v2)

**Synthetic units only: no GEN or token is locked, transferred, or custodied.**

Two co-owners dissolve a shared set of `2..6` indivisible operational assets via **Cut-and-Choose** with digest-bound mutual admission, reusable active capacity slots, semantic non-severance auditing, anti-poisoning slashing, and independent O(1) double-entry bond accounting. The Chooser pre-approves the exact canonical `estate_digest` (`approve_estate`), preventing unilateral proposals from consuming active slots; the Divider opens the case (`open_case`) subject to immutable global (`max_active_cases`), per-address (`max_active_per_address < max_active_cases`), and duration (`max_case_duration_seconds`) caps. GenLayer validators independently fetch SHA-256-pinned HTTPS specs and judge frozen non-severance rules with exact canonical consensus over every stored field, including a deterministic cross-bundle `severed_assets` invariant. Every terminal transition (`choose_bundle`, permissionless `default_assign`, permissionless `expire_case`, or terminal `FAILED_SLASHED`) immediately releases the active slot while keeping historical audits, ownership receipts, and delayed unpaid withdrawals permanently readable and executable.

Public repository: [JWattjr/semantic-cut-and-choose](https://github.com/JWattjr/semantic-cut-and-choose)

## Live StudioNet Proof (v2 Revision)

* **Network:** GenLayer StudioNet (chain ID `61999`)
* **GenLayer Explorer Contract:** [0x72cC437c903d5b5aC4e2413075cD322e58aBbBF1](https://explorer-studio.genlayer.com/address/0x72cC437c903d5b5aC4e2413075cD322e58aBbBF1)
* **Pinned Deployed Source:** [contracts/semantic_cut_and_choose.py @ `62ab3e2`](https://github.com/JWattjr/semantic-cut-and-choose/blob/62ab3e2b0ea8e50a112a38736f98414c38c608ac/contracts/semantic_cut_and_choose.py)
* **Source Byte Identity:** Local SHA-256 = GitHub Raw SHA-256 = StudioNet `gen_getContractCode` SHA-256 = `c24953ff7880b13999d3cad2c1e637c07904a638bd3e319aaaf7a658a31dd534` (`42,903` bytes, Git blob `d9b3a0e03ad382eb8568756e40692207883386b6`)
* **Constructor Args:** `max_active_cases = 2`, `max_active_per_address = 1`, `max_case_duration_seconds = 7200`
* **Pinned Runner:** `py-genlayer:1jb45aa8ynh2a9c9xn3b7qqh8sm5q93hwfp7jqmwsfhh8jpz09h6`
* **Release Manifest:** [deployments/studionet-release.json](deployments/studionet-release.json) *(prior v1 deployment archived at [deployments/historical-v1-studionet-release.json](deployments/historical-v1-studionet-release.json))*

### Key Finalized StudioNet Transactions (32/32 Finalized: 23 `SUCCESS`, 9 `EXPECTED FAILURE`)

| Step | Outcome | Leader Execution | Votes | Explorer Link |
|---|---|---|---|---|
| Deploy `SemanticCutAndChoose(2, 1, 7200)` | `FINALIZED` / `MAJORITY_AGREE` | `SUCCESS` | `3 AGREE, 2 IDLE` | [0x8763738a…](https://explorer-studio.genlayer.com/tx/0x8763738a9ce53b0eaa2c679ead8eef7e8f6e087e6281feafecbb7fa672aa4719) |
| **EXPECTED FAILURE:** Unilateral `open_case` without approval | Blocked (`0` slots consumed) | `ERROR` | `3 AGREE, 2 IDLE` | [0xc8e01f62…](https://explorer-studio.genlayer.com/tx/0xc8e01f621d36d3512fcbf3f43ab1aa5465d465027552de02b786f338d4dbb561) |
| **EXPECTED FAILURE:** Per-address cap (`1 < 2`) on Pair 1 | Blocked (`per-address cap`) | `ERROR` | `3 AGREE, 2 IDLE` | [0xc573de9e…](https://explorer-studio.genlayer.com/tx/0xc573de9e240addc2f8ae9fa8c5a1b00d34bd6ad5c67ff793d068c5165384971b) |
| **EXPECTED FAILURE:** Global capacity full (`2/2`) on Pair 3 | Blocked (approval preserved) | `ERROR` | `3 AGREE, 2 IDLE` | [0x177e4542…](https://explorer-studio.genlayer.com/tx/0x177e454204dd353c5e765730e99113f338a54567c82a769afb34a5b95e5a6aeb) |
| Case 1 Poisoned-Cut Audit (`api_server` vs `auth_keys`) | `VIOLATION` (`["api_server","auth_keys"]`), **25 units slashed** | `SUCCESS` | `3 AGREE, 2 IDLE` | [0xdca1a67e…](https://explorer-studio.genlayer.com/tx/0xdca1a67e4c1e07b076894f1567dad85d7f8cc9518f39df74a37298209f3418e9) |
| Case 1 Clean-Cut Audit → Chooser Picks `A` | `VIABLE` → `SETTLED` (disjoint ownership, slot reclaimed while unpaid) | `SUCCESS` | `3 AGREE, 2 IDLE` | [Audit](https://explorer-studio.genlayer.com/tx/0x6189c94345918e92b09f6c776615de20870dfb6c43ce487b633ab089eb3284b2) · [Pick A](https://explorer-studio.genlayer.com/tx/0x8b867a10cda7c636a02b3ca820e0cb0df4369dd5316ea7286bdf32095f62b93b) |
| Case 2 Ambiguous Spec Audit → Blocked Choice → Permissionless `expire_case` | `UNCLEAR` (`0` slash) → `ERROR` → `EXPIRED_UNRESOLVED` (slot reclaimed) | `SUCCESS` / `ERROR` / `SUCCESS` | `3 AGREE, 2 IDLE` | [Audit](https://explorer-studio.genlayer.com/tx/0x66213772ae13e3e63db417610b021ee298b0a18109d3ac33af264966d485be1a) · [Blocked](https://explorer-studio.genlayer.com/tx/0x20102cfa21922f6cad75fa308ee65d4c88b0153167f4c084dc67ce433ea21b4a) · [Expire](https://explorer-studio.genlayer.com/tx/0x97a918d5f46bd0d486fa9dc28c07fd8fccf893190a7cfd23bbd9ae7d70131f02) |
| Case 3 Capacity Recovery → Clean Audit → Permissionless `default_assign` | Reuses freed slot → `VIABLE` → `SETTLED_DEFAULT` (`A→chooser3`, `B→divider3`) | `SUCCESS` | `3-4 AGREE` | [Open](https://explorer-studio.genlayer.com/tx/0x5902f733161a70bd2d7b65f72013c808108f0b8694bd662ced4ec90a39fdfc75) · [Default](https://explorer-studio.genlayer.com/tx/0x238bb58d7480292141d7abd60a9afc4e5a9be0412d1fb484c79f1d9ddc3cd084) |
| Post-Reclamation Delayed Withdrawals (`75`, `25`, `60`, `40`) + Replay Fail | All `200` paid out; replay blocked (`ERROR`) | `SUCCESS` / `ERROR` | `3-4 AGREE` | [Div1](https://explorer-studio.genlayer.com/tx/0x30420a43b549b324ff622640f2ed2671b8a7115a511439ec923c3e933ca605db) · [Cho1](https://explorer-studio.genlayer.com/tx/0x41828dcd3d862491bd1ad3f851facfeed4110ca8ec1d3ddccbd887b5cd0ac65f) · [Replay](https://explorer-studio.genlayer.com/tx/0xd8bacf1fbcbee2e1163ad848be8c93deec3daf55f6512909b44110da891e0c7d) |

Final O(1) accounting readback (`LATEST_FINAL`): `total_bonds_in = 200`, `total_paid_out = 200`, `outstanding_bond_liabilities = 0`, `total_held = 0`, `active_case_count = 0`, `total_case_count = 3`, `reclaimed_case_count = 3`, `conserved = true`.

## Local Reproduction

Pinned direct-test toolchain: Python 3.14.2, `genlayer-test==0.30.0rc2`, `genvm-linter==0.11.1rc2`, `pytest==9.1.1`.

```powershell
$env:GENVM_VERSION = "v0.6.0-rc19"
genvm-lint check contracts/semantic_cut_and_choose.py --json
python -B -m pytest -vv --tb=short
```

Saved local verification: **3/3 lint PASS** ([verification/lint.txt](verification/lint.txt)) and **12/12 adversarial direct tests PASS** ([verification/tests.txt](verification/tests.txt)).

## Guarantees & Limits

* `choose_bundle` guarantees the Chooser first selection between two verified non-severed bundles; it does not guarantee mathematical envy-freeness against hidden off-chain valuations or unmodeled asset attributes.
* `default_assign` guarantees bounded liveness and slot recovery after `choose_deadline`, not preference optimality for an unresponsive Chooser.
* Coordinated multi-account pairs can temporarily fill and refill active capacity up to `max_case_duration_seconds` because admission is permissionless with synthetic units.

## Documentation

[Design](docs/DESIGN.md) · [Distinctiveness](docs/DISTINCTIVENESS.md) · [Security Notes](docs/SECURITY_NOTES.md) · [Test Matrix](docs/TEST_MATRIX.md) · [Submission Draft](SUBMISSION_DRAFT.md)
