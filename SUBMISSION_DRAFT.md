# GenLayer Builder Portal Submission Draft — SemanticCutAndChoose (v2)

> Draft only — not submitted to the Portal. Leave final Portal submission for manual review.

## Portal Note (921 characters — under 1,000-char limit)

Two-party Cut-and-Choose dissolution for indivisible assets with digest-bound mutual admission, reusable active slots, semantic non-severance auditing, and O(1) liability accounting. Chooser pre-approval of the exact estate digest prevents unilateral slot consumption; global, per-address, and duration caps govern active slots, which reclaim on termination while preserving history and delayed withdrawals. Validators fetch SHA-256-pinned HTTPS specs and verify non-severance with exact canonical consensus and cross-bundle severed_assets checks. Live on StudioNet (0x72cC437c...bBF1, cap 2, per-addr 1): blocked unilateral open, per-address cap, and full capacity; poisoned split slashed 25 units; clean revision settled ownership; UNCLEAR blocked choice before permissionless expiry freed the slot; Pair 3 recovered the slot and finalized via default_assign; all 200 units withdrew (9 expected failures). Synthetic units only; choice gives first pick and timeout ensures liveness, not universal envy-freeness.

## Evidence List

1. **GenLayer Explorer Contract (separate entry — select type "GenLayer Explorer Contract"):**
   `https://explorer-studio.genlayer.com/address/0x72cC437c903d5b5aC4e2413075cD322e58aBbBF1`
2. **Public GitHub Repository:**
   `https://github.com/JWattjr/semantic-cut-and-choose`
3. **Contract File Pinned to Deployed Commit (`62ab3e2`):**
   `https://github.com/JWattjr/semantic-cut-and-choose/blob/62ab3e2b0ea8e50a112a38736f98414c38c608ac/contracts/semantic_cut_and_choose.py`
4. **Release Manifest (all 32 v2 txs, votes, expected-failure labels, O(1) accounting readbacks):**
   `https://github.com/JWattjr/semantic-cut-and-choose/blob/main/deployments/studionet-release.json`
5. **Key Fresh StudioNet v2 Transaction Links:**
   * Deploy `SemanticCutAndChoose(2, 1, 7200)` (`FINALIZED + SUCCESS`): `https://explorer-studio.genlayer.com/tx/0x8763738a9ce53b0eaa2c679ead8eef7e8f6e087e6281feafecbb7fa672aa4719`
   * Expected Failure — Unilateral Open Blocked, 0 Slots Consumed (`FINALIZED + ERROR`): `https://explorer-studio.genlayer.com/tx/0xc8e01f621d36d3512fcbf3f43ab1aa5465d465027552de02b786f338d4dbb561`
   * Expected Failure — Per-Address Cap (`1 < 2`) Blocked (`FINALIZED + ERROR`): `https://explorer-studio.genlayer.com/tx/0xc573de9e240addc2f8ae9fa8c5a1b00d34bd6ad5c67ff793d068c5165384971b`
   * Expected Failure — Global Capacity Full (`2/2`) Blocked (`FINALIZED + ERROR`): `https://explorer-studio.genlayer.com/tx/0x177e454204dd353c5e765730e99113f338a54567c82a769afb34a5b95e5a6aeb`
   * Case 1 Poisoned-Cut Audit (`VIOLATION` + 25-unit slash, `FINALIZED + SUCCESS`): `https://explorer-studio.genlayer.com/tx/0xdca1a67e4c1e07b076894f1567dad85d7f8cc9518f39df74a37298209f3418e9`
   * Case 1 Clean-Cut Audit (`VIABLE`, `FINALIZED + SUCCESS`): `https://explorer-studio.genlayer.com/tx/0x6189c94345918e92b09f6c776615de20870dfb6c43ce487b633ab089eb3284b2`
   * Case 1 Chooser Picks Bundle A (`SETTLED` + auto-reclaim while unpaid, `FINALIZED + SUCCESS`): `https://explorer-studio.genlayer.com/tx/0x8b867a10cda7c636a02b3ca820e0cb0df4369dd5316ea7286bdf32095f62b93b`
   * Case 2 Ambiguous Spec Audit (`UNCLEAR`, 0 slash, `FINALIZED + SUCCESS`): `https://explorer-studio.genlayer.com/tx/0x66213772ae13e3e63db417610b021ee298b0a18109d3ac33af264966d485be1a`
   * Expected Failure — Choose Blocked After `UNCLEAR` (`FINALIZED + ERROR`): `https://explorer-studio.genlayer.com/tx/0x20102cfa21922f6cad75fa308ee65d4c88b0153167f4c084dc67ce433ea21b4a`
   * Case 2 Permissionless `expire_case` Reclaims Slot (`FINALIZED + SUCCESS`): `https://explorer-studio.genlayer.com/tx/0x97a918d5f46bd0d486fa9dc28c07fd8fccf893190a7cfd23bbd9ae7d70131f02`
   * Case 3 Capacity Recovery into Freed Slot (`FINALIZED + SUCCESS`): `https://explorer-studio.genlayer.com/tx/0x5902f733161a70bd2d7b65f72013c808108f0b8694bd662ced4ec90a39fdfc75`
   * Case 3 Permissionless Timeout `default_assign` (`SETTLED_DEFAULT`, `FINALIZED + SUCCESS`): `https://explorer-studio.genlayer.com/tx/0x238bb58d7480292141d7abd60a9afc4e5a9be0412d1fb484c79f1d9ddc3cd084`
   * Post-Reclamation Delayed Withdrawals (`75` Divider1, `25` Chooser1) + Replay Blocked (`FINALIZED + ERROR`): `https://explorer-studio.genlayer.com/tx/0x30420a43b549b324ff622640f2ed2671b8a7115a511439ec923c3e933ca605db`, `https://explorer-studio.genlayer.com/tx/0x41828dcd3d862491bd1ad3f851facfeed4110ca8ec1d3ddccbd887b5cd0ac65f`, `https://explorer-studio.genlayer.com/tx/0xd8bacf1fbcbee2e1163ad848be8c93deec3daf55f6512909b44110da891e0c7d`
