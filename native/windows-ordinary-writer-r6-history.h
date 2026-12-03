/* R6 historical settlement: local custody only, never a writer/effect permit.
 * Include after accepted custody.c and writer-fence.h in a protected TU.
 * Enrollment, archived evidence, permanent fence, independent current consent
 * and request/principal authenticity MUST be verified by the protected caller
 * and the existing R6 authority. A new OS lock does not prove old quiescence.
 * Context is private, serialized, zero-initialized and single-use. */
#ifndef NEXOWIRE_WINDOWS_ORDINARY_WRITER_R6_HISTORY_H
#define NEXOWIRE_WINDOWS_ORDINARY_WRITER_R6_HISTORY_H
#define NX_R6_HISTORY_STAGES 10U
typedef enum NX_R6_HISTORY_PHASE {
  NX_R6_HISTORY_EMPTY=0,NX_R6_HISTORY_ACTIVE,NX_R6_HISTORY_COMPLETE,
  NX_R6_HISTORY_UNKNOWN,NX_R6_HISTORY_CLOSED
} NX_R6_HISTORY_PHASE;
typedef struct NX_R6_HISTORY_BINDING {
  BYTE scope[32],operation_nonce[32],intent[32],reservation[32],
       file_identity[32],terminal_archive[32],registration[32],
       request[32],principal[32];
  DWORD outcome; /* 1 NO_EFFECT, 2 APPLIED; not an observation or permit. */
} NX_R6_HISTORY_BINDING;
typedef struct NX_R6_HISTORY_CONTEXT {
  NX_LOCAL_WRITER_FENCE fence;
  HANDLE original_handle;
  FILE_ID_INFO enrolled;
  BYTE descriptor[32];
  NX_R6_HISTORY_BINDING binding;
  DWORD next_stage;
  NX_R6_HISTORY_PHASE phase;
} NX_R6_HISTORY_CONTEXT;

static BOOL nx_r6_history_nonzero(const BYTE b[32]){
  BYTE v=0;for(size_t i=0;i<32;++i)v=(BYTE)(v|b[i]);return v!=0;
}
static BOOL nx_r6_history_valid(const NX_R6_HISTORY_BINDING *b){
  return b&&nx_r6_history_nonzero(b->scope)&&
    !memcmp(b->scope,b->reservation,32)&&nx_r6_history_nonzero(b->operation_nonce)&&
    nx_r6_history_nonzero(b->intent)&&nx_r6_history_nonzero(b->file_identity)&&
    nx_r6_history_nonzero(b->terminal_archive)&&nx_r6_history_nonzero(b->registration)&&
    nx_r6_history_nonzero(b->request)&&nx_r6_history_nonzero(b->principal)&&
    (b->outcome==1||b->outcome==2);
}
static BOOL nx_r6_history_equal(const NX_R6_HISTORY_BINDING *a,const NX_R6_HISTORY_BINDING *b){
  return a&&b&&!memcmp(a->scope,b->scope,32)&&
    !memcmp(a->operation_nonce,b->operation_nonce,32)&&!memcmp(a->intent,b->intent,32)&&
    !memcmp(a->reservation,b->reservation,32)&&!memcmp(a->file_identity,b->file_identity,32)&&
    !memcmp(a->terminal_archive,b->terminal_archive,32)&&!memcmp(a->registration,b->registration,32)&&
    !memcmp(a->request,b->request,32)&&!memcmp(a->principal,b->principal,32)&&a->outcome==b->outcome;
}
static BOOL nx_r6_history_fail(NX_R6_HISTORY_CONTEXT *c){
  if(c)c->phase=NX_R6_HISTORY_UNKNOWN;
  return FALSE;
}
static BOOL nx_r6_history_begin(NX_R6_HISTORY_CONTEXT *c,const wchar_t *path,
    const BYTE descriptor[32],const FILE_ID_INFO *enrolled,const NX_R6_HISTORY_BINDING *b){
  if(!c||c->phase!=NX_R6_HISTORY_EMPTY||!descriptor||!enrolled||!nx_r6_history_valid(b))
    return nx_r6_history_fail(c);
  if(!nx_v6_try_enrolled_local_writer_fence(path,descriptor,enrolled,&c->fence))
    return nx_r6_history_fail(c);
  c->original_handle=c->fence.held.file;c->enrolled=*enrolled;
  memcpy(c->descriptor,descriptor,32);c->binding=*b;c->next_stage=0;
  c->phase=NX_R6_HISTORY_ACTIVE;return TRUE;
}
static BOOL nx_r6_history_live(NX_R6_HISTORY_CONTEXT *c,const NX_R6_HISTORY_BINDING *b){
  if(!c||c->phase!=NX_R6_HISTORY_ACTIVE||!nx_r6_history_equal(&c->binding,b)||
    c->fence.held.file!=c->original_handle||
    c->fence.held.id.VolumeSerialNumber!=c->enrolled.VolumeSerialNumber||
    memcmp(c->fence.held.id.FileId.Identifier,c->enrolled.FileId.Identifier,16)||
    memcmp(c->fence.held.sha256,c->descriptor,32)||!nx_v6_recheck_local_writer_fence(&c->fence))
    return nx_r6_history_fail(c);
  return TRUE;
}
/* Ordered provider stages: BEFORE_JOURNAL, BEFORE_LOCAL_LOCK, AFTER_ACQUIRE,
 * BEFORE_HISTORICAL_SETTLEMENT, BEFORE_PREPARE, BEFORE_COMMIT, BEFORE_CONFIRM,
 * AFTER_CONFIRM, AFTER_RESPONSE_SIGN, AFTER_RELEASE. Any mismatch is sticky. */
static BOOL nx_r6_history_assert(NX_R6_HISTORY_CONTEXT *c,DWORD stage,const NX_R6_HISTORY_BINDING *b){
  if(!c||stage>=NX_R6_HISTORY_STAGES||stage!=c->next_stage||!nx_r6_history_live(c,b))
    return nx_r6_history_fail(c);
  ++c->next_stage;return TRUE;
}
/* Completion means only that local custody observations finished, NOT that
 * the remote response arrived, nor that effect/settlement is authorized. */
static BOOL nx_r6_history_end(NX_R6_HISTORY_CONTEXT *c,const NX_R6_HISTORY_BINDING *b){
  if(!c||c->next_stage!=NX_R6_HISTORY_STAGES||!nx_r6_history_live(c,b))
    return nx_r6_history_fail(c);
  c->phase=NX_R6_HISTORY_COMPLETE;return TRUE;
}
static void nx_r6_history_close(NX_R6_HISTORY_CONTEXT *c){
  if(!c)return;
  BOOL complete=c->phase==NX_R6_HISTORY_COMPLETE;
  nx_v6_close_local_writer_fence(&c->fence);c->original_handle=NULL;
  c->phase=complete?NX_R6_HISTORY_CLOSED:NX_R6_HISTORY_UNKNOWN;
  /* Never reset to EMPTY. No authority release, expiry, replay or thaw. */
}
#endif
