# AI04 | SEC-E7-EFFECT-01 security handoff | 2026-12-12

## Exact source ownership and state
- Accepted canonical baseline: `f53fb66f9de2defaeca6a7f9e4df74b5fbaef4c0`; canonical remains FROZEN.
- AI04 ACL donor: `60009c70179f8976673128e9d6a1215e2d32ae98`; tree `60365642b0d30e5b3765215b2b5f6e28f2498e32`.
- ACL exact files: `scripts/Install-Nexowire-SystemHubRuntime.ps1` blob `3f51aeb8708ddff89fc19df30f67768bc1d35dc9`; `test/ai04/system-runtime-private-acl-negative.ps1` blob `787d8375f9a367af56cc4f6edd7c74034ca91266`. Independently accepted raw by AI08 #7636026724 (17/17), hosted CI `48813623657` terminal SUCCESS. DO NOT DISPATCH DUPLICATE.
- Isolated AI04 effect remediation branch: `agent/nx-04-e7-production-mode-20261212`; patch commits `0aeec0ae3eff21b2288ce7924f9a3665350ea391`, `c190889d032ef784d474760124c224843c20fc46`, `7f74bddd4b937b428a174ac9ea593462645d6bac` and `5e929fc27fd94ce8c911e6f83533382819cd537e`. No canonical merge, release, provider, signing, installer or production activation.

## Exact source finding and repro
Before patch, `startProtectedTransferAndCoreServices()` in `src/security/protected-transfer-services-startup.ts` checked `config.r6RuntimeAdmission!==undefined` only. An explicit R6 provider was denied, while omitted provider continued into the legacy `UNANCHORED` three-listener configuration and DB pool startup checks. The old AI05 compatibility fixture with no R6 provider previously progressed until `DISPATCH_PG_PROTECTED_CONFIGURATION_REQUIRED` for a deliberately invalid disposable database config. This is an API/runtime-mode separation defect; no demonstrated unauthorized OS effect or real privilege escalation.

Remediation: production-named `startProtectedTransferAndCoreServices` now demands a real `ProtectedRecoveryRuntimeAdmission` instance, binds the protected composition clock, and still denies before any listener with `TRANSFER_R6_ANCHORED_WRITER_SUPERVISOR_REQUIRED` while the native provider is unavailable. Missing, JSON-shaped and prototype-looking candidates cannot enable the legacy startup branch. Legacy `UNANCHORED` is available only through separately named `startUnanchoredLegacyTransferAndCoreServices`, with an explicit denial for an R6 provider. Existing compatibility behavior was preserved deliberately; this exported legacy API is NOT production authority and cannot substitute for a protected product composition/root.

Specific tests: `test/ai04/protected-production-effect-boundary.test.ts` new; negative-only fixture imports in `test/ai03/production-authority-boundary.test.ts`, `test/ai05/protected-helper-startup-rollback.test.ts` and `test/mcp/ai07-transfer-startup.test.ts` renamed to explicitly legacy; AI03 original fixture also now supplies previously absent inert `readNativeDrainProof` for signer-separation negative. Existing explicit malformed-R6 error `TRANSFER_R6_PROVIDER_REQUIRED` retained for AI02 regression compatibility, while truly omitted R6 yields `TRANSFER_PROTECTED_R6_ADMISSION_REQUIRED`. Coordinate AI02/AI03/AI05/AI07 test callsites with owners before fan-in.

## Actual scoped execution (Windows; isolated head c190889d through 5e929fc)
- Device: Windows Work-PC isolated clone `%TEMP%\\nx04-e7-0aeec0ae`, with `npm ci --ignore-scripts --no-audit --no-fund` (126), no protected install/service launch. Final executed git HEAD `5e929fc27fd94ce8c911e6f83533382819cd537e`.
- `npm run typecheck`: PASS.
- `npm run build`: PASS (release review isolation + tsc).
- Initial four affected test files: 15/15 PASS at c190889d.
- Six existing security/recovery test files: 78/78 PASS at c190889d.
- Three runtime/trust/control-plane test files: 15/15 PASS at c190889d.
- Final affected four files INCLUDING AI07 and explicit forged provider negative: 18/18 PASS at 5e929fc.
- Total **116 UNIQUE scoped test cases** across these disjoint file sets, 0 FAIL/0 SKIP in the completed scoped suites; `npm run typecheck` and `npm run build` passed again on final source HEAD. This is local targeted acceptance, NOT prior 81/81 nor historical ACL17/17, and NOT full production NEG01-NEG15 execution.
- Extra AI02 r6/r8-clock legacy harness attempt 0/5 not runnable on this Windows fixture: 4 `RECOVERY_RUNTIME_PRECISE_CLOCK_REQUIRED` prerequisite errors, 1 CommonJS test-resolver `installer-observer-correspondence.js` missing. These are separately recorded as test-environment blocks, NOT code/security acceptance, and must not be included as passing tests or blamed on this patch without a matching AI02 environment.
- GitHub Actions on this remediation SHA: none observed; no duplicate ACL run.

## Production negative matrix applicability
The list below is coverage by scoped synthetic/negative tests, not hardware/restore acceptance:
- NEG-01 no provider: LAB_PASS via production entrypoint early denial.
- NEG-02 env flag: LAB_PASS (cannot supply R6 provider).
- NEG-03 mock provider: LAB_PASS (shape and prototype spoof denied).
- NEG-04 FULL/bearer: LAB_PASS (configuration/status/bearer cannot supply R6 provider).
- NEG-05 wrong installation identity: LAB_PASS via protected dispatch credential/installation binding fixture, not live native installation.
- NEG-06 stale boot epoch: PARTIAL; owner/device/session epoch synthetic denials, actual independent boot epoch NOT_RUN.
- NEG-07 expired reservation: LAB_PASS in atomic/legacy fixture; actual restore-external witness expiry NOT_RUN.
- NEG-08 revoked principal: LAB_PASS credential/epoch fixture; physical principal revocation NOT_RUN.
- NEG-09 second callback: LAB_PASS double-use/one-shot callback negatives.
- NEG-10 detached late callback: LAB_PASS verifier timeout and native detached callback negatives; real suspended host drain NOT_RUN.
- NEG-11 status receipt as permit: LAB_PASS startup readiness is not effect admission.
- NEG-12 legacy/local compatibility: LAB_PASS anchored provider cannot enter legacy, production entrypoint cannot default to compatibility; legacy API remains externally callable for non-production users.
- NEG-13 restore old authority: BLOCKED; actual independent witness restore and operator continuity unproven.
- NEG-14 lost settlement: LAB_PASS synthetic UNKNOWN/no retry; physical independent durable settlement/abort not executed.
- NEG-15 module/launcher mismatch: LAB_PASS static privileged runtime paths/preload/signer negatives; actual protected loaded module section identity and signed installed launch NOT_RUN.

## Source owner handoff: AI01/AI03/AI05 and AI02
- SEC-E7-PATH-01: AI01 isolated host `1f73fb77402bb86fa3d1aa567a3352f53ea62418`, 19/19 Windows tests, requires original pre-start owner-bound stage/receipt file creation HANDLE, exact native process/Job adoption, no pathname reopen/ambiguous duplicate, retained owner until verified terminal settlement/retirement. Current unsigned host and no independent provider are deny-only. Original release ACL and prestart semantics remain mandatory.
- SEC-E7-LOAD-01: owner must bind signed manifest and publisher chain to actual installed SYSTEM/Session0 host, worker, Node/Python, clock, runtime/loaded-module provenance; prevent user-writable source/module search and loader/preload/hijack before image start; full protected path + HANDLE/section identity through use. Signed file readback is not loaded-image proof. Any missing signer/manifest/provider/mapping denies; no unsigned fail-open.
- AI03 rollback domain: isolated provider `0233e8f03ebcb4b95c9b16a7c7688fbd58ca25d5`; hosted CI `48884250260` SUCCESS after corrected shallow checkout; real disposable dual PostgreSQL fixtures. Actual independent operational deployment, separate restore domains and key custody, durable pending/consume/terminal/freeze, current owner/boot generation readback and lost-reply quarantine remain acceptance gates. Provider callbacks must be independently authenticated, no caller-boolean provenance.
- AI05 signed installer: latest detached `3d94e2c45b89f16a59456726d3eee00b3b14e74c`; new native original-handle quarantine/retirement and unsigned→signed exact byte correspondence, five signed PE inventory and read-only WinVerifyTrust review, still no actual signed release enrollment/certificate, original handle custody integration or installed lifecycle. Original nine AI05 tests are AI02-owned and NOT_RUN at last verified coordination. Never rerun them without owner coordination.
- AI02 selective post-lab union and exact ACL blob correspondence: PENDING until an independently verified AI02 union SHA/tree exists. Must compare both donor blobs against that exact tree, not assume a successful donor CI implies inclusion. Existing ACL CI must not be restarted.

**Security outcome:** source-targeted early production gate closes R6-missing legacy fallthrough, compatibility still available under distinct explicit API; no positive production admission, no physical EGRESS, no signing, no install, no canonical mutation. `CORE=FALSE`, `EffectivePolicySHA256=NULL`, `PRODUCTION=NO_GO`.
