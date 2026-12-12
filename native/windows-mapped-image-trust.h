/* Private read-only same-process evidence API. Not an activation or signature
 * authority. The caller owns the original no-write/no-delete-share file and
 * ancestor handles and independently enrolled signature/digest. */
#ifndef NX_MAPPED_IMAGE_TRUST_H
#define NX_MAPPED_IMAGE_TRUST_H
#include <windows.h>
typedef enum NX_MAPPED_RESULT {
  NX_MAPPED_MATCH=0, NX_MAPPED_INPUT_DENIED, NX_MAPPED_FILE_DENIED,
  NX_MAPPED_PE_DENIED, NX_MAPPED_MODULE_DENIED, NX_MAPPED_ABI_DENIED,
  NX_MAPPED_BACKING_DENIED, NX_MAPPED_CODE_DENIED
} NX_MAPPED_RESULT;
typedef struct NX_MAPPED_IMAGE_PIN {
  HANDLE original_file;
  FILE_ID_INFO file_id;
  BYTE sha256[32];
  BOOL dll;
} NX_MAPPED_IMAGE_PIN;
/* HMODULE is the actual loaded base in THIS process. No pathname reopening,
 * remote PID, loader call, or path-only fallback. Caller must serialize loader
 * changes and retain the original custody across the operation. */
NX_MAPPED_RESULT nx_mapped_image_verify(HMODULE module,const NX_MAPPED_IMAGE_PIN *pin);
#endif
