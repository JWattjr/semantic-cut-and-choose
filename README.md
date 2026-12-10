# Semantic Cut-and-Choose

**Synthetic units only: no GEN or token is locked, transferred, or custodied.**

Two co-owners dissolve a shared set of indivisible operational assets via **Cut-and-Choose** gated by a semantic non-severance audit. The Divider posts a synthetic bond and proposes a disjoint partition `(Bundle A, Bundle B)`. GenLayer validators independently fetch pinned HTTPS asset specifications, verify raw byte limits and SHA-256 digests, and audit the split against frozen non-severance rules (`VIABLE`, `VIOLATION`, or `UNCLEAR`). Poisoned splits that sever coupled assets across bundles slash the Divider's bond to the Chooser and keep selection locked; ambiguous or failed evidence fails closed as `UNCLEAR`. Only a `VIABLE` cut unlocks `choose_bundle`, letting the Chooser select first for an envy-free split (with a permissionless post-deadline `default_assign` preventing Chooser stalling).

Public repository: [JWattjr/semantic-cut-and-choose](https://github.com/JWattjr/semantic-cut-and-choose)

## Live StudioNet Proof

* **Network:** GenLayer StudioNet (chain ID `61999`)
* **GenLayer Explorer Contract:** [0x8FE78CAE53C0b2Ab29d1A5547272e0C1a5B074EA](https://explorer-studio.genlayer.com/address/0x8FE78CAE53C0b2Ab29d1A5547272e0C1a5B074EA)
* **Pinned Deployed Source:** [contracts/semantic_cut_and_choose.py @ `c75068c`](https://github.com/JWattjr/semantic-cut-and-choose/blob/c75068c66f4184ced5150979f01aa0a3c24e8770/contracts/semantic_cut_and_choose.py)
* **Source Byte Identity:** Local SHA-256 = StudioNet `gen_getContractCode` SHA-256 = `33cacba94c4160049d99879aa43cffe28d0af0b4fdaa4c6d3124495f0b6dacad` (`34,572` bytes, Git blob `29330b9a2cdca7b7f800a8daf73d95f8110fea5f`)
* **Pinned Runner:** `py-genlayer:1jb45aa8ynh2a9c9xn3b7qqh8sm5q93hwfp7jqmwsfhh8jpz09h6`
* **Release Manifest:** [deployments/studionet-release.json](deployments/studionet-release.json)

### Key Finalized StudioNet Transactions (21/21 Finalized)

| Step | Outcome | Leader Execution | Votes | Explorer Link |
|---|---|---|---|---|
| Deploy `SemanticCutAndChoose` | `FINALIZED` / `MAJORITY_AGREE` | `SUCCESS` | `4 AGREE, 1 IDLE` | [0xd97f738b…](https://explorer-studio.genlayer.com/tx/0xd97f738b47eebebaef7209739ca7cd8ce41379670a2a53a360036b947bb10bb6) |
| Case 1 Attempt 1: Poisoned Cut Audit (`api_server` vs `auth_keys`) | `VIOLATION` (`["api_server","auth_keys"]`), **25 units slashed** | `SUCCESS` | `3 AGREE, 2 IDLE` | [0xd8549f7d…](https://explorer-studio.genlayer.com/tx/0xd8549f7dc8419c0d476b70fbd756776bfca4ce705307cceedf45f848918d59b6) |
| Case 1 Attempt 2: Clean Cut Audit (`{api_server,auth_keys}` \| `{analytics_dash,public_docs}`) | `VIABLE`, unlocks `CHOOSE_OPEN` | `SUCCESS` | `3 AGREE, 2 IDLE` | [0x9b9d5faa…](https://explorer-studio.genlayer.com/tx/0x9b9d5faab696e4bf9ae8ce552ee61c1e829184d5fb2236152960a141507d8998) |
| Case 1: Chooser Selects Bundle `A` | `SETTLED`, 100% disjoint ownership assigned | `SUCCESS` | `3 AGREE, 2 IDLE` | [0x2df10550…](https://explorer-studio.genlayer.com/tx/0x2df1055018c457f12f041b8bb80147fe63e681782dddd0c1320d0899f9962cbe) |
| Case 1: Bond Withdrawals (`75` Divider, `25` Chooser) | Conserved (`100` in = `100` paid out) | `SUCCESS` | `4 AGREE, 1 IDLE` | [Divider](https://explorer-studio.genlayer.com/tx/0x11b3ffe952dc8679d5c6244ad3e15801217f64a03682e51ddfe939e2a8db9e71) · [Chooser](https://explorer-studio.genlayer.com/tx/0xf98f6418a3072ddf44794ee61e553167a2c127543cc26e24344a0a4aabc13c34) |
| Case 2: Ambiguous Spec Audit (`legacy_bridge` TBD) | `UNCLEAR` (fail closed, `0` slash, `OPEN`) | `SUCCESS` | `3 AGREE, 2 IDLE` | [0x72970c5e…](https://explorer-studio.genlayer.com/tx/0x72970c5e43169154eba3a5f8dc82294a69bb52a7c3fa2a3fb7aa077c3617e750) |
| **EXPECTED FAILURE:** Divider tries `confirm_estate` | Blocked (`only chooser`) | `ERROR` | `4 AGREE, 1 IDLE` | [0xdd35409d…](https://explorer-studio.genlayer.com/tx/0xdd35409df3f06236505db6f6f4e6db58966a33b860341e2a1ce2fbeb9d8db5f8) |
| **EXPECTED FAILURE:** Overlapping partition | Blocked (`strictly disjoint`) | `ERROR` | `3 AGREE, 2 IDLE` | [0x3afb2fd8…](https://explorer-studio.genlayer.com/tx/0x3afb2fd8d81e4c586a57120365b58cdd98e1eff35fa5d403aebf74d6a8bc3e12) |
| **EXPECTED FAILURE:** Premature `choose_bundle` before audit | Blocked (`not open`) | `ERROR` | `4 AGREE, 1 IDLE` | [0x1b9477a7…](https://explorer-studio.genlayer.com/tx/0x1b9477a7aa20256d75d6d8b033a8c6ad39a07661a298c3a530e5a97555bf6bf8) |
| **EXPECTED FAILURE:** Divider tries `choose_bundle` | Blocked (`only chooser`) | `ERROR` | `3 AGREE, 2 IDLE` | [0xd9330527…](https://explorer-studio.genlayer.com/tx/0xd93305271c827db16a412b33b0e003623150dacab67aceafb50af546a6320ef6) |
| **EXPECTED FAILURE:** Replay `choose_bundle` / replay `withdraw_bond` | Blocked | `ERROR` | `3 AGREE, 2 IDLE` | [Choose replay](https://explorer-studio.genlayer.com/tx/0x4b96686bee93fefad5e547572fabbcedeb8fdc597a8a8f83baec26b5eecbe03e) · [Withdraw replay](https://explorer-studio.genlayer.com/tx/0xc3baa848d2ed4ea37219c787257cc642877ebafa577d52ed85a4889a04bb4685) |
| **EXPECTED FAILURE:** Case 2 `choose_bundle` after `UNCLEAR` | Blocked (fail closed) | `ERROR` | `3 AGREE, 2 IDLE` | [0x94a9f7a7…](https://explorer-studio.genlayer.com/tx/0x94a9f7a774e2e7f85da95200d66de6c36943125b7da2c50b69e9b012a3ed86c4) |

Final on-chain accounting readback (`LATEST_FINAL`): `total_bonds_in = 160`, `total_paid_out = 100`, `total_held = 60`, `conserved = true`.

## Local Reproduction

Pinned direct-test toolchain: Python 3.14.2, `genlayer-test==0.30.0rc2`, `genvm-linter==0.11.1rc2`, `pytest==9.1.1`.

```powershell
$env:GENVM_VERSION = "v0.6.0-rc19"
genvm-lint check contracts/semantic_cut_and_choose.py --json
python -B -m pytest -vv --tb=short
```

Saved local verification: **3/3 lint PASS** ([verification/lint.txt](verification/lint.txt)) and **14/14 adversarial direct tests PASS** ([verification/tests.txt](verification/tests.txt)).

## Documentation

[Design](docs/DESIGN.md) · [Distinctiveness](docs/DISTINCTIVENESS.md) · [Security Notes](docs/SECURITY_NOTES.md) · [Test Matrix](docs/TEST_MATRIX.md) · [Submission Draft](SUBMISSION_DRAFT.md)
