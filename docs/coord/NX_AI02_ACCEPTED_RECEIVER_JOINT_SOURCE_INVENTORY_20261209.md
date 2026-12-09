# AI02 final joint source inventory — 2026-12-09

Status: PINNED_CANDIDATE_ONLY / AUTHENTICATED_HOST_BLOCKED / PRODUCTION_NO_GO.
This document is a source selection record, not a build, grant, dispatcher, test adapter, or approval.

## Exact owner heads

| Owner | Commit | Scope |
|---|---|---|
| AI02 baseline | `7a1d1fdcd472320abbb7548598a7d7c1d44a3101` | Current TS startup/admission, historical 13 scoped TAP; this revision imports only the two AI07 blobs below |
| AI01 | `9accc3b94db3e90f2ec77647b789c22d445ce363` | Actual borrowed Node descriptor LAB + receipt namespace / deferred close LAB |
| AI05 | `a466159a25110463b8902a0393e3ddb02eeca3f4` | Native readback/Helper union and retained thread/final STOP LAB |
| AI07 | `68b7647d354b7d062937f5817bfa2ec99b9b39a9` | Worker, held IO, publisher, immutable receipt ingress and single-parse wire |
| Canonical | `5d03f105b5a67960f3a7d3468cf03a1fe061c7c2` | FROZEN draft/unmerged, AI00 fan-in only |

## Native candidate roots (not assembled)

Use AI01's new full launcher with the unchanged shared SCM source, not AI05's older 145702d7 launcher or AI02 historical native root. AI05's previous native union remains accepted only at its own exact; the new launcher has not been jointly built with AI05 latest lifecycle. The existing unsigned stage script uses separate installer and clock roots. AI05 latest NWJOB6 is a separate native Job owner executable, not the protected supervisor worker.

| Path | Select from | Exact Git blob |
|---|---|---|
| native/windows-protected-supervisor-worker-launch.h | AI01 only | 3dcbd0f772e5d887a48dbcd0e1e6e77f16581d49 |
| native/windows-protected-supervisor-service-custody.h | AI01 / AI05 | fd607214c0749cfadb5b3cc9747e37f429c79683 |
| native/windows-protected-supervisor.h | AI01 | d4cc46358cbddb991c1cb9f88f3671d1d403938b |
| native/windows-protected-supervisor-worker.c | AI01 | ffcbf9d3abe509c27dd61b7d42e2c8cf16249f9b |
| src/security/protected-supervisor-transport.py | AI01 existing relay only | 8507df6133094238128641ca94261459ebe3b65c |
| scripts/build-windows-protected-supervisor.ps1 | AI01 / AI05 | c9c03932dee14b3a5aa3b973d7113d4ea59432a3 |
| native/windows-native-installer.c | AI05 installer source root | 198dec88934eb265f1827ae7d49c46b4e27f3e43 |
| native/windows-recovery-precise-clock-load-custody.h | AI02 clock source root | 907dd155901d9edb63891714d17d1df8a410a8ab |
| native/windows-job-owner.c | AI05 | ce22026dbf327bf69871a8ef74f8b2b2dbdd300a |

The stage script compiles the worker and a loader translation unit, then stages four unsigned files; it does not build or provision the missing authenticated host. Source pins are not a complete signed dependency inventory.

## TS owner source selection

| Path | Select from | Exact Git blob |
|---|---|---|
| src/agent/protected-transfer-startup.ts | AI02 | a1c611e87ef2642722dc5c8367bae1ddeaf462d3 |
| src/agent/windows-protected-transfer-publisher.ts | AI02 | 993c27f21da46cdf5949657b33c79b85b7d55961 |
| src/agent/native-transfer-publisher.ts | AI02 = AI07 | aa18070b05665bf6bdf92287310b581e57583f83 |
| src/agent/protected-transfer-receipt-store.ts | AI02 = AI07 | ce77d0cb6c82c4da47d551afe47a02bbc1cf7cc7 |
| src/agent/native-transfer-wire.ts | AI02 = AI07 | b8501deb7ea4424fc8aa28b9c75adb78faac9995 |
| src/security/protected-transfer-authority.ts | AI02 | 27fd416e802ccef33011598f51c6736870fb89e8 |
| src/security/postgres-protected-transfer-authority.ts | AI02 | 4689119fd07a609fde8095f384c9e16d7539d00d |
| src/security/protected-transfer-services-startup.ts | AI02 | 52bf8018868581740792c1921d97ec65a4dd3b9b |
| src/security/protected-helper-services-startup.ts | AI02 = AI05 | b16c33a6e0152fc13800dd30c86671656b9b7989 |
| src/security/recovery-provider-runtime-admission.ts | AI02 | f9ae948336ba49916e166f3c44ebf9a943538b23 |
| src/mcp/durable-large-transfer.ts | AI02 = AI07 | f4a64f573d636a35ab525376310769f0753cdeee |
| src/agent/native-transfer-io.ts | AI02 = AI07 | faaadab99afa205ccdff2791e0001fd1df7b0aa8 |
| src/agent/windows-job-owner.ts | AI05 legacy client | 1267f9ba98809d23562b4ca3987d0286a22deb59 |
| src/agent/windows-scheduled-v6-provider-review.ts | AI05 | c4face81329298b75f77ea6213dccd54ddaa8154 |
| src/agent/windows-scheduled-v6-evidence.ts | AI05 | 7dfb569b7a08917b556ed92a624787359a6e028d |
| src/agent/windows-prelogin-lifecycle.ts | AI05 | 97df4ff53a97af965d301170c0c4941d4c193e7b |
| src/agent/windows-scheduled-v6-registered-use.ts | AI05 | 9ebd4e49b02e0bf55cbd0bf9d44363d4fd151e4e |
| src/agent/windows-scheduled-v6-use-ledger.ts | AI05 | a1582cd77a0f2de1e4faca19c010c2eee5084332 |

Keep the AI02 Windows factory: the AI07 donor factory drops contentBase64. No wholesale owner-tree import. Preserve payload, immutable signed receipt/commit, original claim, pending recovery, Helper scope and runtime drain. New wire freezes parsed binding/lease/intent and uses captured contentBase64/first through existing publisher call; new store snapshots direct ingress and retains same-descriptor barrier. No new capability, signature schema or activation.

## Accepted scopes and exclusions

- AI01 48298579663/job148284459095 terminal SUCCESS: actual Node SOURCE/TARGET receiver uses libuv CRT adoption, fstat, positional read and AI07 held IO, six-byte source, three-byte range and empty stage. LAB addon e5aa20490a06234e5fe1337b3a48fa3c538aec70 and receiver b6bb8a28062a34c9deb341ca9ca8b7abd613dc6f are **test fixtures only**, excluded from production. Separate CRT proven in this runner; earlier truncated exception not retrospectively established. No 4GiB streaming, signed dispatcher or mutation proof.
- AI05 48298419183/job148283877826 four native markers; 48299016552/job148285994021 two native markers. Local original process/thread/job query-only guards and final STOP after custody. No independent release, suspend-count attestation, atomic STOP/resume or actual scheduled resume proof.
- AI02 48298273223/job148283364706 typecheck + 2/2 TAP 2121.211516ms, historical13 preserved. AI07 6/6 donor and prior AI05 native/Helper accepted separately. No replay of historical tests.

- AI07 48302127681/job148296928808 terminal SUCCESS, 5/5 TAP 313.848875ms: own primitive receipt/binding/intent snapshots before verification/serialization/await; lookup snapshot; original wire parsed once before path policy awaits; immutable payload/first/claim and publish-kind checks. Same-descriptor receipt flush retained. Donor historical49, not AI02 TAP.
- AI01 48302454930/job148298041834 terminal SUCCESS: distinct receipt namespace, sticky late-name denial and deferred finished cleanup, plus SCM cleanup. One composite native scope, not TAP. Read-only existing receipt OPEN_EXISTING is not original writer descriptor handoff. Receipt absence point-in-time only, no trusted writer exclusion. Actual fixture closes write HANDLE before readback reopen; local finished flag not signed finish. No combined stage/receipt hold across settlement accepted. Positive exit cleanup does not establish bounded failure retirement.

## BOOL close and original descriptor ownership

- `nx_transfer_process_readback_close` and `nx_transfer_target_stage_readback_close` now return BOOL. FALSE means defer, retain the original host context, file/parent/process/job references and original slots even if local finished. Do not free/reuse context or infer release. A failed open with remote slot allocated can also need deferred cleanup even when output is NULL. Source uses process close; existing native owner must propagate the result, not ignore it.
- `NX_TRANSFER_RECEIPT_READBACK` retains a pointer to the original TARGET context. Receipt directory/object guards have separate lifetime; target context storage must outlive them, even after target local close. Neither process exit nor TRUE close proves settlement, durable reconciliation, permanent fence or authority to release; caller must establish these separately. Do not invoke cleanup while original settlement continuation unresolved.
- Original receipt handoff must occur while existing store persist descriptor is still open, with same-kernel-object comparison and verified signed immutable bytes, original claim and protected directory/file identity. No post-close path reopen presented as continuous custody. Actual native writer must retain stage/target/receipt/namespace from original effect through awaited one-shot settlement and authenticated finish, and enforce absent-name exclusion against trusted competing writers. Do not add an alternate callback/transport; integrate into existing real owner when supplied. No such production owner is available at this exact.
- Failure retirement: preserve original context in existing owner quarantine until confirmed exact receiver exit and independent fence. A timeout or unchecked terminate/wait is not cleanup proof. Do not claim bounded retirement from the positive LAB fixture.

## Existing callsites and unresolved owner delivery

1. SOURCE: private real signed prestart dispatcher must deliver the original receiver-owned read-only descriptor to the existing AI07 borrowed read interface, retaining authenticated role/registration, original process/job, PID/creation/session, operation/nonce/request and fixed remote slot. Receiver must use Node-compatible adoption and live checks before/after each operation; no raw HANDLE as fd, no path-content reopen, no LAB addon or new transport. Ordinary files.read/hash are legacy path I/O, not protected SOURCE admission. Existing IO is readback-only and must not mint authority.
2. TARGET: existing runProtectedTransferNativeAgent (startup L184) binds the mandatory seven-argument withProtectedEffect; preserve payload and active Helper scope through settlement and finish. Actual native guard must retain stage, parent/absent target and receipt namespace/object custody and verify original claim across mutation, awaited settleCompletedWhileHeld and authenticated explicit finish. Accepted read-only receiver and same-descriptor local receipt flush cannot satisfy this. On custody loss keep UNKNOWN or acknowledged SETTLED with pending; no success receipt or implicit cleanup. Failed receiver delivery/deferred close retains original host context through confirmed retirement and independent permanent fence.
3. Scheduler: existing registered provider review binds distinct FORWARD/RELEASE roles and current registration; nativeCustodyVerified/activation/release flags remain false. Actual independent registration, unique boot epoch (not bootId inference), exact signed task identity, original retained task/process/thread/job and assignment, authenticated suspend-count and fresh release authority, durable consumption and restore-independent checkpoint must precede existing resume. Legacy verified.ok marker, local NWJOB6 and post-call ResumeThread result are not independent release proof. No new resume call.
4. Build root: actual original signed host dispatcher/entrypoint, full verified Node/Python/native/module/dependency manifest and signature/anchor, original producer/codec/key/enrollment linkage, actual role-specific CORE/Helper/Transfer authority and three listeners, independent permanent fence/restore continuity remain missing. AI01/AI03 actual host owner delivery and AI05 scheduled owner delivery required. Existing generic operation-specific consume denial and anchored three-listener hard denial remain.
5. Joint gate: only AI02 initiates new affected exact joint after actual authenticated host and scoped independent owner acceptance; check current refs/diffs/active run first, use one exact candidate root, typecheck and only newly affected cases. Verify current build pins and actual independent settlement/finish or fail closed. No Windows joint or activation now. Canonical frozen, CORE=false, product0/6 installer0/4, production NO-GO.
