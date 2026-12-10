# AI02 final joint source inventory — 2026-12-10

Status: SECURE_ASSEMBLED_SOURCE / NEW_EXACT_BUILD_PENDING / AUTHENTICATED_HOST_BLOCKED / PRODUCTION_NO_GO.
This document records actual selected blobs assembled on the AI02 owner branch. It is not a compiled build, grant, dispatcher, test adapter, or approval.

## Exact owner heads

| Owner | Commit | Scope |
|---|---|---|
| AI02 baseline | `036a2b6326173d11e356b61be429729db5f513cb` | Existing TS startup/admission, historical 13 scoped TAP and exact ingress typecheck |
| AI01 | `a6d09a325cb7cd888b4601e13ab4c98e89de2988` | Latest original receipt handoff and worker retirement LAB delta |
| AI05 | `a466159a25110463b8902a0393e3ddb02eeca3f4` | Native readback/Helper union and retained thread/final STOP LAB |
| AI07 | `68b7647d354b7d062937f5817bfa2ec99b9b39a9` | Worker, held IO, publisher, immutable receipt ingress and single-parse wire |
| AI04 | `e2cc7ee83a0fc4963f865b024bc88f3650abc667` | Scoped cross-spawn 7.1.2 remediation; full/prod audit zero on donor |
| AI05 release isolation | `27984084bf2316976cb78b65e632af81e6342d86` | Four accepted package/isolation paths only |
| Canonical | `5d03f105b5a67960f3a7d3468cf03a1fe061c7c2` | FROZEN draft/unmerged, AI00 fan-in only |

## Native candidate root (assembled source-only)

The selected AI01 full launcher replaces AI02 historical 0ee20494 and the selected AI05 NWJOB6 replaces historical 40253fe2. Shared SCM/supervisor/worker and the eight worker/installer include sources are byte-identical AI01/AI05. The existing unsigned stage script accepts separate installer and clock roots; for this assembled source tree the same exact checkout can supply both root arguments, subject to future build validation. AI05 latest NWJOB6 remains a separate native Job owner executable. No native compile or joint acceptance was performed.

| Path | Select from | Exact Git blob |
|---|---|---|
| native/windows-protected-supervisor-worker-launch.h | AI01 only | 766a0669be799b23d73d1b0b4dee114d5cab7cc3 |
| native/windows-protected-supervisor-service-custody.h | AI01 / AI05 | fd607214c0749cfadb5b3cc9747e37f429c79683 |
| native/windows-protected-supervisor.h | AI01 | d4cc46358cbddb991c1cb9f88f3671d1d403938b |
| native/windows-protected-supervisor-worker.c | AI01 | ffcbf9d3abe509c27dd61b7d42e2c8cf16249f9b |
| src/security/protected-supervisor-transport.py | AI01 existing relay only | 8507df6133094238128641ca94261459ebe3b65c |
| scripts/build-windows-protected-supervisor.ps1 | AI01 / AI05 | 1148acd239a777a9d420199c982587afd6febbd4 |
| native/windows-native-installer.c | AI05 installer source root | 198dec88934eb265f1827ae7d49c46b4e27f3e43 |
| native/windows-recovery-precise-clock-load-custody.h | AI02 clock source root | 907dd155901d9edb63891714d17d1df8a410a8ab |
| native/windows-job-owner.c | AI05 | ce22026dbf327bf69871a8ef74f8b2b2dbdd300a |
| native/windows-installer-lifecycle-custody.h | Shared or existing exact | 29433b914a4826dc5f17e7c335b24339997c4ea6 |
| native/windows-installer-supervisor-binding.h | Shared or existing exact | 6157639a074606afacafea36297808a5d4b6eeda |
| native/windows-ordinary-writer-fence-session.h | Shared or existing exact | 61da28f12166ca0cd5f8244717f9ec1648036d35 |
| native/windows-ordinary-writer-r5-boundary.h | Shared or existing exact | c53528a0b65b867c0ac0a2c46131a9197286042e |
| native/windows-ordinary-writer-r6-archive.h | Shared or existing exact | 1a26f382ad10bfa53ec82bd9a6770049d2a6fccc |
| native/windows-ordinary-writer-r6-history.h | Shared or existing exact | d32e0a4ccfef2523b7d18373ca0432bba89a500b |
| native/windows-scheduled-v6-writer-fence.h | Shared or existing exact | fdd21c1e40fd646be38f0a82b928291701e9d883 |
| native/windows-scheduled-v6-custody.c | Shared or existing exact | a4941f6b4b0c9dfdb331230a6c8b03c2323e00a9 |
| native/recovery-precise-clock/binding.gyp | Shared or existing exact | 17d76ca763efd11e9dc75d1e178da2596382839b |
| native/recovery-precise-clock/clock.c | Shared or existing exact | 2d0bdef56fa3a798616de016eb6c81f426a86378 |
| scripts/build-windows-native-installer.ps1 | AI05 | c8d45adfa4b0b85093b099ad0fe538b4eb28048d |
| scripts/build-windows-job-owner.ps1 | Shared or existing exact | 6f4e36a7941c384e8e7c57868fc398ef4e14bf6e |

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
| sql/scheduled-agent-v6-use-ledger.sql | AI02 = AI05 | 89c5bbb576a12c945c2413ea78fe36c54d2170dc |
| src/hub/system-hub-state-cutover.ts | AI05 | 8dd68e4f9b6a5c08e50343d9518d969e68a28e4a |
| src/security/recovery-runtime-clock.ts | AI02 | ebc7a534ecda96428d0b2f726cc1df70e06d674b |
| package.json | AI05 hardened release donor | b7f7b4e238cd35f4ef076c34a3c2fb7fc3a4263c |
| package-lock.json | AI04 | 5693196a6f10e94980ed41ba577d59a5ac999bf3 |
| tsconfig.release.json | AI05 isolation | 8d5199e379fc2f695d4b088e20012da69af3d9db |
| scripts/release-review-isolation.ts | AI05 hardened release donor | eea6791d572b99351580c6e799d3be89f819f5ee |
| scripts/check-release-package.ts | AI05 hardened release donor | 47995b4ad54b15905f21fc8da4b13aa144eb8c38 |

Keep the AI02 Windows factory: the AI07 donor factory drops contentBase64. No wholesale owner-tree import. Preserve payload, immutable signed receipt/commit, original claim, pending recovery, Helper scope and runtime drain. New wire freezes parsed binding/lease/intent and uses captured contentBase64/first through existing publisher call; new store snapshots direct ingress and retains same-descriptor barrier. No new capability, signature schema or activation.

## Source assembly and dependency scope

- Import existing AI05 scheduled prelogin lifecycle, registered-use and provider review (no new review layer), plus existing hub cutover receipt-readback delta; unchanged machine-startup hard denial retained. Existing scheduled evidence/ledger/SQL and runtime participant role checks are already present. Do not provision or execute them. Other independent machine-startup accepted-runtime-manifest review deltas were not included in this targeted assembly; those remain owner fan-in work.
- AI04 exact old lock b4b0e6feacc5a340133363f68ff63b44ee649dc5 replaced by accepted 9e19abad. Root package record and exact package.json match. Changed nine dependency entries only: @hono/node-server, body-parser, cross-spawn, fast-uri, hono, ip-address, qs, ws, zod. Prior AI04 run47118095956 audit job144294468472 raw full/production totals 9 -> 0 and four Linux/Windows Node22/24 compatibility jobs SUCCESS at AI04 exact; not renewed audit or acceptance for this assembled source tree. No dependency regeneration. Do not import AI01 package.json's unrelated exclusion delta. Release packaging and signed package verification remain separate gates.
- No LAB receiver addon or new native authority entrypoint copied. Existing optional native-installer fixture build is not supported in this candidate (test/fixtures/windows-native-installer-cancel.c not imported); production source-only build inputs present. Existing three Job build fixtures remain in baseline, not executed.

## Accepted scopes and exclusions

- AI01 48298579663/job148284459095 terminal SUCCESS: actual Node SOURCE/TARGET receiver uses libuv CRT adoption, fstat, positional read and AI07 held IO, six-byte source, three-byte range and empty stage. LAB addon e5aa20490a06234e5fe1337b3a48fa3c538aec70 and receiver b6bb8a28062a34c9deb341ca9ca8b7abd613dc6f are **test fixtures only**, excluded from production. Separate CRT proven in this runner; earlier truncated exception not retrospectively established. No 4GiB streaming, signed dispatcher or mutation proof.
- AI05 48298419183/job148283877826 four native markers; 48299016552/job148285994021 two native markers. Local original process/thread/job query-only guards and final STOP after custody. No independent release, suspend-count attestation, atomic STOP/resume or actual scheduled resume proof.
- AI02 48298273223/job148283364706 typecheck + 2/2 TAP 2121.211516ms, historical13 preserved. AI07 6/6 donor and prior AI05 native/Helper accepted separately. No replay of historical tests.

- AI07 48302127681/job148296928808 terminal SUCCESS, 5/5 TAP 313.848875ms: own primitive receipt/binding/intent snapshots before verification/serialization/await; lookup snapshot; original wire parsed once before path policy awaits; immutable payload/first/claim and publish-kind checks. Same-descriptor receipt flush retained. Donor historical49, not AI02 TAP.
- AI01 48302454930/job148298041834 terminal SUCCESS: distinct receipt namespace, sticky late-name denial and deferred finished cleanup, plus SCM cleanup. One composite native scope, not TAP. Read-only existing receipt OPEN_EXISTING is not original writer descriptor handoff. Receipt absence point-in-time only, no trusted writer exclusion. Actual fixture closes write HANDLE before readback reopen; local finished flag not signed finish. No combined stage/receipt hold across settlement accepted. Positive exit cleanup does not establish bounded failure retirement.

- AI01 48307760471/job148316527781 and 48308624097/job148319519072 terminal SUCCESS: local original writer same-kernel-object receipt handoff (seven-byte literal, not signed receipt), combined retirement quarantine, explicit worker retirement and final close, plus cleanup. Later launcher retains original process/job/image/pipe on uncertain close, receipt_dependents prevents stage close. Native local handoff is not cross-process Node writer adoption; safe creation sharing/no uncontrolled writer aliases and actual signed receipt/original claim verification remain external. No forced kernel termination failure or slow-retirement positive proof.

## BOOL close and original descriptor ownership

- `nx_transfer_process_readback_close` and `nx_transfer_target_stage_readback_close` now return BOOL. FALSE means defer, retain the original host context, file/parent/process/job references and original slots even if local finished. Do not free/reuse context or infer release. A failed open with remote slot allocated can also need deferred cleanup even when output is NULL. Source uses process close; existing native owner must propagate the result, not ignore it.
- `NX_TRANSFER_RECEIPT_READBACK` retains a pointer to the original TARGET context. Receipt directory/object guards have separate lifetime; target context storage must outlive them. New receipt_dependents blocks target wrapper close until receipt guards release; do not bypass it via base close. Neither process exit nor TRUE close proves settlement, durable reconciliation, permanent fence or authority to release; caller must establish these separately. Do not invoke cleanup while original settlement continuation unresolved.
- Original receipt handoff must occur while existing store persist descriptor is still open, with same-kernel-object comparison and verified signed immutable bytes, original claim and protected directory/file identity. No post-close path reopen presented as continuous custody. Actual native writer must retain stage/target/receipt/namespace from original effect through awaited one-shot settlement and authenticated finish, and enforce absent-name exclusion against trusted competing writers. Do not add an alternate callback/transport; integrate into existing real owner when supplied. No such production owner is available at this exact.
- Failure retirement: new local bounded exact process/job retirement and worker quarantine exist; enclosing signed host must preserve address-stable context on FALSE (including nx_worker_launch_fail returning FALSE) until actual retirement and applicable independent recovery. No implicit retry or timeout-as-release. Local bounded retirement success does not prove forced kernel failure handling or independent permanent fence.

## Existing callsites and unresolved owner delivery

1. SOURCE: private real signed prestart dispatcher must deliver the original receiver-owned read-only descriptor to the existing AI07 borrowed read interface, retaining authenticated role/registration, original process/job, PID/creation/session, operation/nonce/request and fixed remote slot. Receiver must use Node-compatible adoption and live checks before/after each operation; no raw HANDLE as fd, no path-content reopen, no LAB addon or new transport. Ordinary files.read/hash are legacy path I/O, not protected SOURCE admission. Existing IO is readback-only and must not mint authority.
2. TARGET: existing runProtectedTransferNativeAgent (startup L184) binds the mandatory seven-argument withProtectedEffect; preserve payload and active Helper scope through settlement and finish. Actual native guard must retain stage, parent/absent target and receipt namespace/object custody and verify original claim across mutation, awaited settleCompletedWhileHeld and authenticated explicit finish. Accepted read-only receiver and same-descriptor local receipt flush cannot satisfy this. On custody loss keep UNKNOWN or acknowledged SETTLED with pending; no success receipt or implicit cleanup. Failed receiver delivery/deferred close retains original host context through confirmed retirement and independent permanent fence.
3. Scheduler: existing registered provider review binds distinct FORWARD/RELEASE roles and current registration; nativeCustodyVerified/activation/release flags remain false. Actual independent registration, unique boot epoch (not bootId inference), exact signed task identity, original retained task/process/thread/job and assignment, authenticated suspend-count and fresh release authority, durable consumption and restore-independent checkpoint must precede existing resume. Legacy verified.ok marker, local NWJOB6 and post-call ResumeThread result are not independent release proof. No new resume call.
4. Build root: actual original signed host dispatcher/entrypoint, full verified Node/Python/native/module/dependency manifest and signature/anchor, original producer/codec/key/enrollment linkage, actual role-specific CORE/Helper/Transfer authority and three listeners, independent permanent fence/restore continuity remain missing. AI01/AI03 actual host owner delivery and AI05 scheduled owner delivery required. Existing generic operation-specific consume denial and anchored three-listener hard denial remain.
5. Joint gate: only AI02 initiates new affected exact joint after actual authenticated host and scoped independent owner acceptance; check current refs/diffs/active run first, use one exact candidate root, typecheck and only newly affected cases. Verify current build pins and actual independent settlement/finish or fail closed. No Windows joint or activation now. Canonical frozen, CORE=false, product0/6 installer0/4, production NO-GO.

## 2026-12-10 secure assembly delta (supersedes historical dependency/build status above)

AI00 acceptance https://github.com/Naveax/Nexowire/pull/1388#issuecomment-7584919814. Exactly five product/package paths selected from the accepted donors, no donor tree merge. AI04 lock 5693196a6f10e94980ed41ba577d59a5ac999bf3 SHA256 d8a4ecb9a0ff2edce7d590259342fe451654cb3358f6ea2e680883b9c2458fa3, only cross-spawn version/resolved/integrity changed. Donor 48536933394 5/5 SUCCESS, 140 scoped executions and full/prod audit zero; combined exact audit pending AI04. AI05 48537363278/job149120131334 1/1 PASS on old lock overlay, four paths selected exactly. The scheduled provider review remains source-only and excluded from release outputs; drain-review remains absent. Historical Windows build 48325035638 succeeded for old source 7188ab1, no downloadable binary artifact. New exact build and package archive evidence pending; no installed CLI/payload execution, no signing, no service or device changes. Historical AI02 TAP 13 unchanged. Canonical frozen, runtimeAuthorized=false, effectAuthorized=false, productionReady=false, CORE=false, production NO-GO.

## 2026-12-10 isolated MSVC CFG build delta

AI00 authorization 7586716238. Baseline source 0e2c19f25b618d9da158614dc1b645dfec07cd23 tree d68f1271cc001e80e537757598294e84e4269775, artifact16403915313 and npm16403860109 remain baseline only. Parent owner c9c62b89ec020081dc078ea79ef1af76954b3328. Three build paths changed only: explicit CFG compiler/linker, GS and existing ASLR/NX/HIGHENTROPYVA; optional CI-only copies of transient supervisor/loader and job-owner COFF objects and exact command batches, default behavior unchanged. Gyp compiler/linker options explicit; NAPI8 and CRT unchanged. Installer unchanged. Zig excluded from acceptance. New build-only static acceptance pending. No runtime smoke, signing, device, install or release; runtimeAuthorized=false effectAuthorized=false productionReady=false. Package and lock inputs unchanged; no new npm archive claim.

## 2026-12-10 MSVC enforcement and isolated evidence donor (source only)

AI04 7588118345 and AI08 7588180406. Prior accepted source 41902f2ef0ffdf86116cc3bc329e98dc05e62260, owner 6adaad7c0776543deda1cfb15cc445c5187815db. -MsvcOnly selects MSVC for helper and all fixtures, no Zig probing or fallback; rejects compiler option override environment. -CiBuildEvidence requires explicit MSVC for job owner and a fixed GitHub-hosted disposable external root, protected ACL, plain ancestors, known file names, exclusive file creation, atomic directory rename, fail-closed cleanup. No caller-supplied export path; not a boundary against malicious same-runner identity. Release caller uses -MsvcOnly ONLY. No new CI or native execution; previous two artifacts unchanged, scanner local regression on their actual bytes 15/16/15/30, 76 total references, not product coverage. Windows negative tests prepared NOT_RUN. Source donor-only; workflow pins/union updated separately after AI05 delivery. No C/TS/package/lock/authority changes. Production NO-GO.

| scripts/nx02-ci-build-evidence.ps1 | AI02 CI-only source/test | 6ec0f048e78a74db41e5a1329a56aa9d0c1e95a2 |
| test/ai02/cfg_dispatch_scan.py | AI02 CI-only source/test | da0848d6fe56b593244d59d19c2cb16ad0b90906 |
| test/ai02/test_cfg_dispatch_scan.py | AI02 CI-only source/test | 2b45ece086de8a0a7e4c9ef72c7c167cd98c684d |
| test/ai02/nx02-ci-build-evidence-negative.ps1 | AI02 CI-only source/test | eeed4f7336298496dc5a679f61aea0b3a8f5d91c |

## 2026-12-10 AI00 hardened source union (source only)

Selected exact AI02 donor 0fa4002955deb66d50f444b829854c1d1a4bb7f0 and eight paths of AI05 donor eed9cfb68b86e26bad49ab15d7f84feeb14d9646, official records 7588664440 and 7589112221. No overlap in changed paths relative to 41902f2ef0ffdf86116cc3bc329e98dc05e62260. The three package/isolation rows above are superseded by the hardened donor values. Existing historical acceptance remains bound to its old exact. Package script and files allowlist changed; dependency declarations and lock unchanged. Prepared negative tests not yet executed. Windows hosted build-only and unsigned npm packaging only; no product/consumer runtime, install, signing, release or live host. Canonical frozen, CORE=false, runtimeAuthorized=false, effectAuthorized=false, productionReady=false.

| Path | Select from | Exact Git blob |
|---|---|---|
| scripts/build-windows-user-bundle.ts | AI05 hardened release donor | 85b34acf3bcb233d888d6c3e9be4b6d474d741c0 |
| scripts/assert-windows-release-pe.ts | AI05 hardened release donor | 57e43b811518c66789bac81e461f9d44564ca63a |
| scripts/windows-release-archive.ts | AI05 hardened release donor | 438a66f7f65c352c15a4ab2b527d0149e5e73ed2 |
| test/ai05/hardened-release-enforcement.test.ts | AI05 hardened release donor | b7eeafec9038d26e84d33944c2eb0935f0806983 |
| docs/coord/NX_AI05_HARDENED_RELEASE_ENFORCEMENT_20261210.md | AI05 hardened release donor | 0316037b03bfb3330c73897e223619e6fdf6e917 |

## AI00 hosted directory ancestor type correction

Run 48572741962/job149244917769 proved all observed checkout and runner-temp ancestors were DirectoryInfo with reparse=False; raw Parent objects lacked PSIsContainer. Retain reparse denial, require DirectoryInfo, refresh attributes, require Exists and Directory at every ancestor. Added plain nested directory positive and file/junction descendant negatives. AI05 unchanged six targeted Windows tests passed on prior exact; new CI-only helper and test require new hosted acceptance. Package/lock and all runtime/native product inputs unchanged; previous npm provenance historical, no automatic source rebind. No execution authorization.
