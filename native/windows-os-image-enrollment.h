/* OS-only, independently signed evidence contract. No generic hardlink
 * exception and no discovery-to-approval conversion. A trusted composition
 * root must supply the pinned independent public key, policy generation and
 * original HANDLE; the verifier does not provision trust. LAB only until
 * signer custody, freshness/revocation and enclosing owner are accepted. */
#ifndef NX_OS_IMAGE_ENROLLMENT_H
#define NX_OS_IMAGE_ENROLLMENT_H
#include "windows-mapped-image-trust.h"
#define NX_OS_PATH 1024
#define NX_OS_KEY_BYTES 72
#define NX_OS_SIGNATURE_BYTES 64
/* Fixed little-endian AMD64 UTF-16 record. Zero all unused bytes. */
#pragma pack(push,1)
typedef struct NX_OS_IMAGE_RECORD {
  BYTE domain[16];
  DWORD version,build,ubr,generation;
  ULONGLONG volume;
  BYTE file_id[16],sha256[32],security_sha256[32],publisher_sha256[32];
  WCHAR system_path[NX_OS_PATH],servicing_path[NX_OS_PATH];
} NX_OS_IMAGE_RECORD;
#pragma pack(pop)
typedef struct NX_OS_IMAGE_ENROLLMENT {
  NX_OS_IMAGE_RECORD record;
  BYTE signature[NX_OS_SIGNATURE_BYTES];
} NX_OS_IMAGE_ENROLLMENT;
typedef struct NX_OS_IMAGE_TRUST {
  BYTE independent_key[NX_OS_KEY_BYTES]; /* BCRYPT_ECCPUBLIC_BLOB P-256 */
  DWORD generation;
} NX_OS_IMAGE_TRUST;
typedef enum NX_OS_RESULT {
  NX_OS_MATCH=0,NX_OS_INPUT_DENIED,NX_OS_BUILD_DENIED,NX_OS_ALIAS_DENIED,
  NX_OS_ACL_DENIED,NX_OS_FILE_DENIED,NX_OS_PUBLISHER_DENIED,NX_OS_SIGNATURE_DENIED,
  NX_OS_MAPPED_DENIED
} NX_OS_RESULT;
/* Evidence only; does not sign, authorize or return a reusable permit. */
NX_OS_RESULT nx_os_image_observe(const NX_MAPPED_IMAGE_PIN *pin,DWORD generation,NX_OS_IMAGE_RECORD *record);
/* Signature-only check for deterministic independent-enrollment tests. */
BOOL nx_os_enrollment_signature(const NX_OS_IMAGE_ENROLLMENT *enrollment,const NX_OS_IMAGE_TRUST *trust);
/* No generic link-count argument is exported. Same-process only. */
NX_OS_RESULT nx_os_mapped_image_verify(HMODULE module,const NX_MAPPED_IMAGE_PIN *pin,
  const NX_OS_IMAGE_ENROLLMENT *enrollment,const NX_OS_IMAGE_TRUST *trust);
/* LAB diagnostics only: phase of last underlying mapped verifier call and
 * native backing status, never an alternate admission path. */
DWORD nx_os_last_mapped_diagnostic(LONG *status);
#endif
