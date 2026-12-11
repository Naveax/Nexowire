# AI01 | Actual native host owner (isolated donor, 2026-12-12)

## Scope
This delta builds an actual Windows SCM-service executable linked against the
existing installer, clock, protected runtime custody, worker launcher and AI07
transfer readback code. It introduces NO second transport, supervisor, signer,
migration, effect issuer, installer registration, production launch or release.

The single NX_HOST_OWNER is allocated in a private Win32 heap and cannot be
copied into a transient stack slot. Actual SCM identity, closed file inventory,
clock, signed manifest/signature, signed worker image, worker Job/process and the
original Node/transfer stage/receipt handles are retained under this same
address. Stage and receipt original descriptor transfer calls AI07's existing
nx_transfer_receipt_original_handoff; it never calls path-based status reopen.

nx_host_relay checks the real nx_worker_serve_relay result. Independent
terminal retirement checks nx_worker_launch_close and refuses owner disposal
on its FALSE result, deferred observer cleanup, Job quarantine or un-drained
original process. Original HANDLE custody is never inferred from a duplicate
or path. An unarmed, never-dispatched owner alone can be discarded without a
terminal grant; even this path checks native worker close and rejects DEFERRED.

## Exact AI03 integration surface
NX_HOST_AUTHORITY_V1 ABI 1 must be provided from an independently authenticated
in-process release composition, with mandatory:
- prestart: authenticates the exact independently signed manifest, root
  authority, runtime measurement and signature-file digest before launch.
- dispatch: verifies binding/nonce/original descriptor and pre-start role.
- receiver: checks signed original operation/session, Node process/Job,
  original stage and receipt writer adoption.
- peer: verifies existing original Python/Node process provenance for relay.
- terminal: independently attests terminal ownership/settlement of the exact
  operation; local CLOSED_STATUS_ONLY or Job exit is not a signed grant.

No provider is compiled into this unsigned donor. The service's default
bootstrap denies and stops with service-specific error 0x4e580101. A future
signed release may compile its provider header into the SAME service; an
argument, environment variable, runtime-loaded DLL or public IPC cannot
supply authorization.

## Acceptance separation
MSVC host linkage and negative owner retention are source-level laboratory
acceptance only. They do not establish production correctness of an actual
signed provider, manifest/anchor, Node/Python enclosing process launcher,
original physical cross-process HANDLE writer transfer, authenticated
provider ACK, independently committed recovery or SYSTEM/Session 0 service.

External inputs required before activation:
1. Independently issued/pinned Authenticode publisher chain, release manifest,
   signer and verified manifest anchor for host/worker/Node/Python/clock.
2. Protected, enrolled SCM own-process service identity and private service
   SID/ACL, exact installed runtime file inventory and signed installer.
3. AI03 independently deployed authority service, anchored operation witness,
   authenticated session/terminal/fence and original final receipt binding.
4. AI07 live original stage and CREATE_NEW receipt writer producer with exact
   cross-process receiver/Job provenance and end-to-end continuation.
5. Independent Windows install/reboot/System lifecycle, terminal crash matrix
   and external physical EGRESS acceptance.

The existing migration gate stays enforced. Canonical is FROZEN, CORE FALSE,
EffectivePolicySHA256 NULL, physical EGRESS NOT_RUN, production NO-GO.
