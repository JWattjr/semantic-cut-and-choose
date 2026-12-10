# GenLayer Builder Portal Submission Draft — SemanticCutAndChoose

> Draft only — not submitted to the Portal. Verify all links while logged out before submission.

## Portal Note (887 characters — under 1,000-char limit)

Two-party Cut-and-Choose dissolution for indivisible assets gated by a semantic non-severance audit. The Divider posts a synthetic bond and proposes a disjoint split (Bundle A, Bundle B); GenLayer validators independently fetch SHA-256-pinned HTTPS specs and judge frozen non-severance rules with exact canonical consensus over every stored field, including a deterministic cross-bundle severed_assets check. Live on StudioNet (0x8FE78CAE...74EA): a poisoned split separating api_server and auth_keys finalized as VIOLATION, slashed 25 units to the Chooser, and blocked selection; a clean revision finalized VIABLE, letting the Chooser pick Bundle A for 100% disjoint ownership; an ambiguous spec failed closed as UNCLEAR (blocking choice), alongside 7 finalized expected-failure guard proofs. Uses synthetic bond units and ownership receipts only, not native GEN custody or legal title.

## Evidence List

1. **GenLayer Explorer Contract (separate entry — select "GenLayer Explorer Contract"):**
   `https://explorer-studio.genlayer.com/address/0x8FE78CAE53C0b2Ab29d1A5547272e0C1a5B074EA`
2. **Public GitHub Repository:**
   `https://github.com/JWattjr/semantic-cut-and-choose`
3. **Contract File Pinned to Deployed Commit (`c75068c`):**
   `https://github.com/JWattjr/semantic-cut-and-choose/blob/c75068c66f4184ced5150979f01aa0a3c24e8770/contracts/semantic_cut_and_choose.py`
4. **Release Manifest (all 21 txs, votes, expected-failure labels, readbacks):**
   `https://github.com/JWattjr/semantic-cut-and-choose/blob/main/deployments/studionet-release.json`
5. **Key StudioNet Transaction Links:**
   * Deploy (`FINALIZED + SUCCESS`): `https://explorer-studio.genlayer.com/tx/0xd97f738b47eebebaef7209739ca7cd8ce41379670a2a53a360036b947bb10bb6`
   * Case 1 Poisoned-Cut Audit (`VIOLATION` + 25-unit slash, `FINALIZED + SUCCESS`): `https://explorer-studio.genlayer.com/tx/0xd8549f7dc8419c0d476b70fbd756776bfca4ce705307cceedf45f848918d59b6`
   * Case 1 Clean-Cut Audit (`VIABLE`, `FINALIZED + SUCCESS`): `https://explorer-studio.genlayer.com/tx/0x9b9d5faab696e4bf9ae8ce552ee61c1e829184d5fb2236152960a141507d8998`
   * Case 1 Chooser Picks Bundle A (`SETTLED`, `FINALIZED + SUCCESS`): `https://explorer-studio.genlayer.com/tx/0x2df1055018c457f12f041b8bb80147fe63e681782dddd0c1320d0899f9962cbe`
   * Case 2 Ambiguous Spec Audit (`UNCLEAR` fail-closed, `FINALIZED + SUCCESS`): `https://explorer-studio.genlayer.com/tx/0x72970c5e43169154eba3a5f8dc82294a69bb52a7c3fa2a3fb7aa077c3617e750`
   * Expected Failure — Overlapping Partition Blocked (`FINALIZED + ERROR`): `https://explorer-studio.genlayer.com/tx/0x3afb2fd8d81e4c586a57120365b58cdd98e1eff35fa5d403aebf74d6a8bc3e12`
   * Expected Failure — Premature Choose Blocked (`FINALIZED + ERROR`): `https://explorer-studio.genlayer.com/tx/0x1b9477a7aa20256d75d6d8b033a8c6ad39a07661a298c3a530e5a97555bf6bf8`
   * Expected Failure — Choose Blocked After `UNCLEAR` (`FINALIZED + ERROR`): `https://explorer-studio.genlayer.com/tx/0x94a9f7a774e2e7f85da95200d66de6c36943125b7da2c50b69e9b012a3ed86c4`
   * Expected Failure — Replay Withdraw Blocked (`FINALIZED + ERROR`): `https://explorer-studio.genlayer.com/tx/0xc3baa848d2ed4ea37219c787257cc642877ebafa577d52ed85a4889a04bb4685`
