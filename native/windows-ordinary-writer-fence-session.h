/* Native custody lifecycle for a single ordinary-writer reservation.
 * Include after accepted custody.c and writer-fence.h.
 * This object owns the actual Windows handle; it is NOT an effect permit.
 * Signed R4 replies are checked by the independent protected transport,
 * not by these local status transitions. No effect/launch entrypoint. */
#ifndef NEXOWIRE_ORDINARY_WRITER_FENCE_SESSION_H
#define NEXOWIRE_ORDINARY_WRITER_FENCE_SESSION_H
typedef enum NX_ORDINARY_PHASE {
  NX_ORDINARY_EMPTY=0,NX_ORDINARY_HELD,NX_ORDINARY_RESERVE_SENT,
  NX_ORDINARY_PENDING,NX_ORDINARY_SETTLE_SENT,NX_ORDINARY_SETTLED,NX_ORDINARY_UNKNOWN
} NX_ORDINARY_PHASE;
typedef struct NX_ORDINARY_BINDING {
  BYTE scope[32],operation_nonce[32],intent[32];
} NX_ORDINARY_BINDING;
typedef enum NX_ORDINARY_OUTCOME {
  NX_ORDINARY_NO_EFFECT=1,NX_ORDINARY_APPLIED=2
} NX_ORDINARY_OUTCOME;
typedef struct NX_ORDINARY_TERMINAL {
  NX_ORDINARY_OUTCOME outcome;
  BYTE evidence[32];
} NX_ORDINARY_TERMINAL;
typedef struct NX_ORDINARY_SESSION {
  NX_LOCAL_WRITER_FENCE fence;
  NX_ORDINARY_BINDING binding;
  NX_ORDINARY_TERMINAL terminal;
  NX_ORDINARY_PHASE phase;
} NX_ORDINARY_SESSION;

static BOOL nx_ordinary_nonzero(const BYTE x[32]){
  BYTE v=0;for(size_t i=0;i<32;++i)v=(BYTE)(v|x[i]);return v!=0;
}
static BOOL nx_ordinary_begin(NX_ORDINARY_SESSION *s,const wchar_t *path,
    const BYTE sha[32],const FILE_ID_INFO *enrolled,const NX_ORDINARY_BINDING *b){
  if(!s||s->phase!=NX_ORDINARY_EMPTY||!b||!nx_ordinary_nonzero(b->scope)||
     !nx_ordinary_nonzero(b->operation_nonce)||!nx_ordinary_nonzero(b->intent))return FALSE;
  if(!nx_v6_try_enrolled_local_writer_fence(path,sha,enrolled,&s->fence))return FALSE;
  s->binding=*b;s->phase=NX_ORDINARY_HELD;return TRUE;
}
static BOOL nx_ordinary_match(NX_ORDINARY_SESSION *s,const NX_ORDINARY_BINDING *b){
  if(!s||!b||s->phase==NX_ORDINARY_EMPTY||s->phase==NX_ORDINARY_UNKNOWN)return FALSE;
  if(memcmp(&s->binding,b,sizeof(*b))||!nx_v6_recheck_local_writer_fence(&s->fence)){
    s->phase=NX_ORDINARY_UNKNOWN;return FALSE;
  }
  return TRUE;
}
static BOOL nx_ordinary_terminal_valid(const NX_ORDINARY_TERMINAL *t){
  return t&&(t->outcome==NX_ORDINARY_NO_EFFECT||t->outcome==NX_ORDINARY_APPLIED)&&nx_ordinary_nonzero(t->evidence);
}
/* Native binding is supplementary to independent terminal proof verification.
 * The bytes and outcome cannot change between submission and readback. */
static BOOL nx_ordinary_terminal_match(NX_ORDINARY_SESSION *s,const NX_ORDINARY_BINDING *b,
    const NX_ORDINARY_TERMINAL *t){
  if(!nx_ordinary_match(s,b))return FALSE;
  if((s->phase!=NX_ORDINARY_SETTLE_SENT&&s->phase!=NX_ORDINARY_SETTLED)||
     !nx_ordinary_terminal_valid(t)||s->terminal.outcome!=t->outcome||
     memcmp(s->terminal.evidence,t->evidence,32)){
    s->phase=NX_ORDINARY_UNKNOWN;return FALSE;
  }
  return TRUE;
}
/* Call BEFORE sending any potentially mutating RPC. Terminal evidence must
 * already have been independently verified; native comparison alone is
 * never evidence that APPLIED/NO_EFFECT actually occurred. */
static BOOL nx_ordinary_sent(NX_ORDINARY_SESSION *s,const NX_ORDINARY_BINDING *b,
    const NX_ORDINARY_TERMINAL *t){
  if(!nx_ordinary_match(s,b))return FALSE;
  if(s->phase!=(t?NX_ORDINARY_PENDING:NX_ORDINARY_HELD)||
     (t&&!nx_ordinary_terminal_valid(t))){
    s->phase=NX_ORDINARY_UNKNOWN;return FALSE;
  }
  if(t)s->terminal=*t;
  s->phase=t?NX_ORDINARY_SETTLE_SENT:NX_ORDINARY_RESERVE_SENT;return TRUE;
}
/* Local bookkeeping ONLY after authenticated R4 exact reply verification.
 * No positive effect grant or lease release. */
static BOOL nx_ordinary_observed(NX_ORDINARY_SESSION *s,const NX_ORDINARY_BINDING *b,
    const NX_ORDINARY_TERMINAL *t){
  if(t?!nx_ordinary_terminal_match(s,b,t):!nx_ordinary_match(s,b))return FALSE;
  if(s->phase!=(t?NX_ORDINARY_SETTLE_SENT:NX_ORDINARY_RESERVE_SENT)){
    s->phase=NX_ORDINARY_UNKNOWN;return FALSE;
  }
  s->phase=t?NX_ORDINARY_SETTLED:NX_ORDINARY_PENDING;return TRUE;
}
/* Native handle cleanup is NOT settlement or external thaw. Do not reset
 * this context to EMPTY. After ambiguous transport, even a new process
 * must obtain independent durable admission; no local retry authority. */
static void nx_ordinary_close(NX_ORDINARY_SESSION *s){
  if(!s)return;
  if(s->phase!=NX_ORDINARY_SETTLED)s->phase=NX_ORDINARY_UNKNOWN;
  nx_v6_close_local_writer_fence(&s->fence);
}
#endif
