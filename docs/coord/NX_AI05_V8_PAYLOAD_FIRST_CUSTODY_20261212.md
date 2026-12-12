# AI05 V8 payload-first and custody lifetime delta

Parent donor 809c0e463f59f8a9f73a38556e5871685e5d2687; previous accepted native precreation 6/6 and signing intake 3/3 are historical, not retested or counted here.

Only AI05 private stage-create header is changed. The AI02 common owner header at blob 6f4ce3765cd8022f2f5931ec3b0a5a8d449d80b3 is not edited. Production authority remains absent. No signed provider, installation, SYSTEM service, credential, SCM change or ProgramData mutation.

1. A pure child payload gate checks SHA256, length <= 1 MiB, file/empty-directory shape and fixed index BEFORE any independent pre-effect authorization callback. The existing native creator rechecks immediately before FILE_CREATE.
2. Enrolled parent admission rejects a previously dirty/unreleased stage owner before original ancestor HANDLE transfer. No caller-owned close on failure.
3. A successfully verified parent+ancestor close marks closed; read-only owner predicates require all four original/guard HANDLE slots empty. A failure, partial close or merely armed/released-looking struct cannot qualify as clean unarmed custody.
4. AI02 integration required: replace legacy parent_take with independently enrolled original ProgramData ancestor and known-parent relative FILE_OPEN, add authenticated fresh precreate authority to a bumped owner ABI (no V1 positive fallback), retain terminal fence through two namespace probes and four HANDLE closes, use both owner predicates in cancel/release, and avoid direct parent CloseHandle.
5. Test is isolated Windows hosted MSVC predicate-only verification (payload positive/negative and lifetime negative) and is NOT independent authorization testing. No positive fake authority is provided.

Open blockers: real deployed authenticated pre-effect consume, original ancestor provenance and sustained exclusive mutation fence, complete AI02 ABI union, signed publisher/installed lifetime, physically verified effect. Canonical FROZEN; UNSIGNED STAGING ONLY; PRODUCTION NO-GO.
