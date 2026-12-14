# Postfiatd multi-purpose token issuance and authorization assessment

Pinned upstream: postfiatorg/postfiatd `0085a1ff885d6a446369cf73a4430f75af22be55`.

## Source inventory [source]
- `src/xrpld/app/tx/detail/MPTokenIssuanceCreate.cpp#L60-L67` transfer fee above `maxTransferFee` returns `temBAD_TRANSFER_FEE`; a non-zero fee without `tfMPTCanTransfer` returns `temMALFORMED`.
- `MPTokenIssuanceCreate.cpp#L70-L77` a zero domain ID, or a domain without `tfMPTRequireAuth`, returns `temMALFORMED`.
- `MPTokenIssuanceCreate.cpp#L80-L84` empty or over-length metadata returns `temMALFORMED`.
- `MPTokenIssuanceCreate.cpp#L87-L94` maximum amount of zero or above `maxMPTokenAmount` returns `temMALFORMED`.
- `src/xrpld/app/tx/detail/MPTokenAuthorize.cpp#L80-L94` unauthorize with obligations returns `tecHAS_OBLIGATIONS`; locked holder returns `tecNO_PERMISSION`.
- `MPTokenAuthorize.cpp#L111` duplicate authorize returns `tecDUPLICATE`; `#L139-L140` issuer authorize without require-auth returns `tecNO_AUTH`.
- `src/xrpld/app/tx/detail/MPTokenIssuanceDestroy.cpp#L51-L55` destroy by non-issuer returns `tecNO_PERMISSION`; destroy with obligations returns `tecHAS_OBLIGATIONS`.

## Harness cases [modelled]
Deterministic model in `harness/mpt.py`, unedited output in `evidence/harness.log`:
valid-create ACCEPT, fee-without-transfer REJECT temMALFORMED, domain-without-auth REJECT temMALFORMED, zero-max-amount REJECT temMALFORMED, authorize ACCEPT, duplicate-authorize REJECT tecDUPLICATE, unauthorize-with-balance REJECT tecHAS_OBLIGATIONS, unauthorize-locked REJECT tecNO_PERMISSION, destroy-with-outstanding REJECT tecHAS_OBLIGATIONS, destroy-by-nonissuer REJECT tecNO_PERMISSION, shrunk-manifest ABORT, manifest-tamper ABORT with full SHA-256 digests.

## Findings
1. **MEDIUM** [modelled] Require-auth plus domain gating is only as strong as issuer authorization operations: a compromised issuer key can authorize arbitrary holders. Remediation: issuer key in multisig/HSM, monitor authorize events.
2. **LOW** [source] Create-time preflight rejects inconsistent fee/transfer/domain/metadata/max-amount combinations before ledger state is touched. Remediation: none; keep preflight.
3. **LOW** [modelled] Holders with balance or lock cannot be unauthorized and issuances with outstanding cannot be destroyed, preventing stranded obligations. Remediation: document holder exit path (transfer/redeem then unauthorize).

## Claim-to-evidence index
- Fee requires transferable: [source] MPTokenIssuanceCreate.cpp#L60-L67; harness case=fee-without-transfer.
- Domain requires auth: [source] MPTokenIssuanceCreate.cpp#L70-L77; harness case=domain-without-auth.
- Zero max amount rejected: [source] MPTokenIssuanceCreate.cpp#L87-L94; harness case=zero-max-amount.
- Duplicate authorize: [source] MPTokenAuthorize.cpp#L111; harness case=duplicate-authorize.
- Unauthorize obligations: [source] MPTokenAuthorize.cpp#L80-L94; harness case=unauthorize-with-balance.
- Locked holder unauthorize: [source] MPTokenAuthorize.cpp#L93-L94 `lsfMPTLocked` returns `tecNO_PERMISSION`; harness case=unauthorize-locked.
- Destroy guards: [source] MPTokenIssuanceDestroy.cpp#L51-L55; harness cases destroy-with-outstanding, destroy-by-nonissuer.
- Manifest guards: harness cases shrunk-manifest and manifest-tamper, full digests in evidence/harness.log.

## Reproduction
`bash run_all.sh` — verifies committed `evidence/SHA256SUMS` before regeneration, runs harness, regenerates and re-verifies manifest. Exit 0, `harness=PASS`.
