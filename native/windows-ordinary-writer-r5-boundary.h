/* Additive R5 request custody for a future protected supervisor.
 * Include AFTER the accepted ordinary writer session implementation.
 * This binds the already-held handle, independent enrolled identity,
 * operation and authenticated request/principal through R5 live checks.
 * It never creates a process, grants effect, settles or releases authority.
 * Only a protected verifier may call observed_verified after authenticating
 * the exact R5 response. Local digest/handle checks alone are NOT authority.
 */
#ifndef NEXOWIRE_ORDINARY_WRITER_R5_BOUNDARY_H
#define NEXOWIRE_ORDINARY_WRITER_R5_BOUNDARY_H
#define NX_R5_STAGE_COUNT 9U
typedef struct NX_R5_WRITER_BOUNDARY {
  NX_ORDINARY_SESSION *session;
  HANDLE file;
  FILE_ID_INFO id;
  BYTE descriptor[32],request[32],principal[32];
  NX_ORDINARY_BINDING operation;
  NX_ORDINARY_TERMINAL terminal;
  NX_ORDINARY_PHASE phase;
  DWORD next_stage;
  BOOL active,complete;
} NX_R5_WRITER_BOUNDARY;
static BOOL nx_r5_unknown(NX_R5_WRITER_BOUNDARY *g,NX_ORDINARY_SESSION *s){
  if(s)s->phase=NX_ORDINARY_UNKNOWN;
  if(g){
    if(g->session)g->session->phase=NX_ORDINARY_UNKNOWN;
    g->active=FALSE;g->complete=FALSE;
  }
  return FALSE;
}
static BOOL nx_r5_match(NX_R5_WRITER_BOUNDARY *g,NX_ORDINARY_SESSION *s,
    const BYTE request[32],const BYTE principal[32]){
  if(!g||!s||g->session!=s||(!g->active&&!g->complete)||
     !request||!principal||memcmp(request,g->request,32)||memcmp(principal,g->principal,32)||
     s->phase!=g->phase||s->fence.held.file!=g->file||
     s->fence.held.id.VolumeSerialNumber!=g->id.VolumeSerialNumber||
     memcmp(s->fence.held.id.FileId.Identifier,g->id.FileId.Identifier,16)||
     memcmp(s->fence.held.sha256,g->descriptor,32)||
     !nx_ordinary_match(s,&g->operation))return nx_r5_unknown(g,s);
  if(g->phase==NX_ORDINARY_SETTLE_SENT&&!nx_ordinary_terminal_match(s,&g->operation,&g->terminal))
    return nx_r5_unknown(g,s);
  return TRUE;
}
/* Exact request digest and authenticated peer certificate identity come
 * from the independently protected channel, not a user path or boolean. */
static BOOL nx_r5_begin(NX_R5_WRITER_BOUNDARY *g,NX_ORDINARY_SESSION *s,
    const BYTE request[32],const BYTE principal[32]){
  if(!g||!s||g->session||g->active||g->complete||!request||!principal||
     !nx_ordinary_nonzero(request)||!nx_ordinary_nonzero(principal)||
     (s->phase!=NX_ORDINARY_RESERVE_SENT&&s->phase!=NX_ORDINARY_SETTLE_SENT)||
     !nx_ordinary_match(s,&s->binding)||
     (s->phase==NX_ORDINARY_SETTLE_SENT&&!nx_ordinary_terminal_valid(&s->terminal)))
    return nx_r5_unknown(g,s);
  g->session=s;g->file=s->fence.held.file;g->id=s->fence.held.id;
  memcpy(g->descriptor,s->fence.held.sha256,32);memcpy(g->request,request,32);
  memcpy(g->principal,principal,32);g->operation=s->binding;g->terminal=s->terminal;
  g->phase=s->phase;g->next_stage=0;g->active=TRUE;return TRUE;
}
/* Stages 0..8, in exact R5 server order. Any gap/replay/substitution
 * permanently invalidates this session. No reopen, retry or TTL thaw. */
static BOOL nx_r5_assert(NX_R5_WRITER_BOUNDARY *g,NX_ORDINARY_SESSION *s,DWORD stage,
    const BYTE request[32],const BYTE principal[32]){
  if(!g||!g->active||g->complete||stage>=NX_R5_STAGE_COUNT||stage!=g->next_stage||
     !nx_r5_match(g,s,request,principal))return nx_r5_unknown(g,s);
  ++g->next_stage;return TRUE;
}
static BOOL nx_r5_end(NX_R5_WRITER_BOUNDARY *g,NX_ORDINARY_SESSION *s,
    const BYTE request[32],const BYTE principal[32]){
  if(!g||!g->active||g->complete||g->next_stage!=NX_R5_STAGE_COUNT||
     !nx_r5_match(g,s,request,principal))return nx_r5_unknown(g,s);
  g->active=FALSE;g->complete=TRUE;return TRUE;
}
/* This is status bookkeeping after external authenticated verification,
 * never an effect capability. Cannot be called before final live check.
 * Do not call after a cancelled/unknown transport outcome. */
static BOOL nx_r5_observed_verified(NX_R5_WRITER_BOUNDARY *g,NX_ORDINARY_SESSION *s,
    const NX_ORDINARY_BINDING *b,const NX_ORDINARY_TERMINAL *t){
  if(!g||g->active||!g->complete||g->next_stage!=NX_R5_STAGE_COUNT||
     !nx_r5_match(g,s,g->request,g->principal)||
     !nx_ordinary_observed(s,b,t))return nx_r5_unknown(g,s);
  SecureZeroMemory(g,sizeof(*g));return TRUE;
}
#endif
