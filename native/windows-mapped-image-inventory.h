/* Private independent inventory/custody API, not an authority or approval.
 * Original HANDLEs and ancestor protection remain owned by the trusted caller.
 * No discovery-to-approval conversion, path reopen or process-id trust. */
#ifndef NX_MAPPED_IMAGE_INVENTORY_H
#define NX_MAPPED_IMAGE_INVENTORY_H
#include "windows-mapped-image-trust.h"
#define NX_MAPPED_INVENTORY_MAX 512u
typedef struct NX_MAPPED_MODULE_CUSTODY NX_MAPPED_MODULE_CUSTODY;
/* Exact current loader set AND all MEM_IMAGE allocation bases, status only.
 * No signature, pin or byte verification is implied by this function. */
BOOL nx_mapped_inventory_matches(const HMODULE *approved,DWORD count);
/* Caller serializes loader and custody changes on the owning thread. A
 * retained loader reference and duplicate of the original object are guards,
 * never replacements for original handle provenance. Failure is sticky. */
NX_MAPPED_MODULE_CUSTODY *nx_mapped_custody_open(HMODULE module,const NX_MAPPED_IMAGE_PIN *pin);
BOOL nx_mapped_custody_check(NX_MAPPED_MODULE_CUSTODY *c);
BOOL nx_mapped_custody_close(NX_MAPPED_MODULE_CUSTODY **slot);
/* Entire approved inventory must pass; unknown/missing modules deny. Does
 * not claim atomic or continuous absence between checkpoints, or cover JIT. */
BOOL nx_mapped_inventory_verify(NX_MAPPED_MODULE_CUSTODY *const *approved,DWORD count);
/* The trusted caller supplies the independently approved original pins,
 * not an automatically enrolled loader snapshot. An opaque session copies
 * the whole set once, retains all object/module guards, and never accepts
 * a replacement set after begin. Keep it until the independent terminal
 * fence; close is explicitly a local resource cleanup, not terminal proof. */
typedef struct NX_MAPPED_INVENTORY_ENTRY {
  HMODULE module;
  NX_MAPPED_IMAGE_PIN pin;
} NX_MAPPED_INVENTORY_ENTRY;
typedef struct NX_MAPPED_INVENTORY_CUSTODY NX_MAPPED_INVENTORY_CUSTODY;
NX_MAPPED_INVENTORY_CUSTODY *nx_mapped_inventory_open(const NX_MAPPED_INVENTORY_ENTRY *approved,DWORD count);
BOOL nx_mapped_inventory_checkpoint(NX_MAPPED_INVENTORY_CUSTODY *session);
BOOL nx_mapped_inventory_close(NX_MAPPED_INVENTORY_CUSTODY **slot);
#endif
