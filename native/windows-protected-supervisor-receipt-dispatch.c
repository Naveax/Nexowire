/* AI01 V8: private versioned original receipt dispatch. Include after
 * common owner and composition. This is NOT a wire parser, signer, grant,
 * or public callable ABI. The existing authenticated producer session
 * must parse the exact request, bind its independently enrolled identity,
 * and obtain a separately signed delivery ACK. A TRUE below is LOCAL
 * custody status only; never serialize it as an ACK.
 */
typedef enum NX_HOST_RECEIPT_STEP {
  NX_HOST_RECEIPT_CAPTURE=1,NX_HOST_RECEIPT_ADOPT=2,NX_HOST_RECEIPT_FINISH=3
} NX_HOST_RECEIPT_STEP;
typedef struct NX_HOST_RECEIPT_DISPATCHER {
  struct NX_HOST_RECEIPT_DISPATCHER *self;
  NX_HOST_RELAY_COMPOSITION *composition;
  DWORD thread;
  BYTE operation[32],session[32],nonces[3][32],request_sha[3][32],bytes_sha[32];
  ULONGLONG extent;
  DWORD completed;
  BOOL busy,unknown;
} NX_HOST_RECEIPT_DISPATCHER;
/* Single retained dispatch context for the sole native service owner. */
static NX_HOST_RECEIPT_DISPATCHER nx_host_service_receipt_dispatcher={0};

static BOOL nx_host_receipt_dispatch_live(NX_HOST_RECEIPT_DISPATCHER *d){
  return d&&d->self==d&&d->thread==GetCurrentThreadId()&&!d->busy&&!d->unknown&&
    nx_host_composition_live(d->composition)&&!d->composition->failed&&
    !memcmp(d->operation,d->composition->owner->operation_sha,32);
}
static BOOL nx_host_receipt_dispatch_unknown(NX_HOST_RECEIPT_DISPATCHER *d){
  if(d&&d->self==d&&d->thread==GetCurrentThreadId()){
    d->busy=FALSE;d->unknown=TRUE;
    nx_host_composition_fail(d->composition);
  }
  return FALSE;
}
static BOOL nx_host_receipt_dispatch_bind(NX_HOST_RECEIPT_DISPATCHER *d,
    NX_HOST_RELAY_COMPOSITION *c,DWORD version,const BYTE operation[32],const BYTE session[32]){
  if(d!=&nx_host_service_receipt_dispatcher||d->self||!nx_host_composition_live(c)||c->failed||
     version!=NX_HOST_RECEIPT_CONTRACT_VERSION||!operation||!session||
     !nx_ordinary_nonzero(operation)||!nx_ordinary_nonzero(session)||
     memcmp(c->owner->operation_sha,operation,32)||
     !nx_host_runtime_paths_live(c->owner,TRUE)||!nx_scm_runtime_owner_live(&c->owner->runtime))return FALSE;
  d->self=d;d->thread=GetCurrentThreadId();d->composition=c;
  memcpy(d->operation,operation,32);memcpy(d->session,session,32);return TRUE;
}
static BOOL nx_host_receipt_dispatch_preflight(NX_HOST_RECEIPT_DISPATCHER *d,DWORD version,
    NX_HOST_RECEIPT_STEP step,const BYTE operation[32],const BYTE session[32],
    const BYTE nonce[32],const BYTE request_sha[32],ULONGLONG extent,const BYTE bytes_sha[32]){
  if(!nx_host_receipt_dispatch_live(d)||version!=NX_HOST_RECEIPT_CONTRACT_VERSION||
     step<NX_HOST_RECEIPT_CAPTURE||step>NX_HOST_RECEIPT_FINISH||(DWORD)step!=d->completed+1||
     !operation||!session||!nonce||!request_sha||!bytes_sha||
     memcmp(operation,d->operation,32)||memcmp(session,d->session,32)||
     !nx_ordinary_nonzero(nonce)||!nx_ordinary_nonzero(request_sha))
    return nx_host_receipt_dispatch_unknown(d);
  for(DWORD n=0;n<d->completed;n++)
    if(!memcmp(nonce,d->nonces[n],32)||!memcmp(request_sha,d->request_sha[n],32))
      return nx_host_receipt_dispatch_unknown(d);
  if(step==NX_HOST_RECEIPT_CAPTURE){
    if(extent||nx_ordinary_nonzero(bytes_sha))return nx_host_receipt_dispatch_unknown(d);
  }else if(!nx_host_receipt_v1_extent(version,extent)||!nx_ordinary_nonzero(bytes_sha)||
    (step==NX_HOST_RECEIPT_FINISH&&(extent!=d->extent||memcmp(bytes_sha,d->bytes_sha,32))))
    return nx_host_receipt_dispatch_unknown(d);
  return TRUE;
}
/* Exact producer identity comes from the existing authenticated session.
 * independent_terminal comes ONLY from the independent settlement
 * continuation, not a request field. Failure after any local action is
 * sticky and retains original custody, including when ACK is lost. */
static BOOL nx_host_receipt_dispatch(NX_HOST_RECEIPT_DISPATCHER *d,DWORD version,
    NX_HOST_RECEIPT_STEP step,const BYTE operation[32],const BYTE session[32],
    const BYTE nonce[32],const BYTE request_sha[32],HANDLE remote,DWORD pid,
    ULONGLONG creation,DWORD session_id,const FILE_ID_INFO *id,ULONGLONG extent,
    const BYTE bytes_sha[32],const BYTE independent_terminal[32]){
  if(!nx_host_receipt_dispatch_preflight(d,version,step,operation,session,nonce,request_sha,extent,bytes_sha)||
     !remote||!pid||!creation||!id)return nx_host_receipt_dispatch_unknown(d);
  NX_HOST_RELAY_COMPOSITION *c=d->composition;NX_HOST_OWNER *o=c->owner;
  if(!nx_host_runtime_paths_live(o,TRUE)||!nx_scm_runtime_owner_live(&o->runtime))
    return nx_host_receipt_dispatch_unknown(d);
  BYTE n[32],q[32],b[32],t[32]={0};FILE_ID_INFO identity=*id;
  memcpy(n,nonce,32);memcpy(q,request_sha,32);memcpy(b,bytes_sha,32);
  if(step==NX_HOST_RECEIPT_FINISH){
    if(!independent_terminal||!nx_ordinary_nonzero(independent_terminal))
      return nx_host_receipt_dispatch_unknown(d);
    memcpy(t,independent_terminal,32);
  }else if(independent_terminal)return nx_host_receipt_dispatch_unknown(d);
  d->busy=TRUE;
  BOOL ok=FALSE;
  if(step==NX_HOST_RECEIPT_CAPTURE)
    ok=nx_host_composition_writer_capture(c,o->original_node_process,o->original_node_job,
      remote,pid,creation,session_id,&identity);
  else if(step==NX_HOST_RECEIPT_ADOPT)
    ok=nx_host_receipt_v1_file(o->pending_writer,version,extent)&&
      nx_host_composition_writer_adopt(c,remote,pid,creation,session_id,&identity,extent,b);
  else
    ok=nx_host_receipt_v1_file(o->receipt.original_writer,version,extent)&&
      nx_host_composition_writer_finish(c,remote,pid,creation,session_id,&identity,b,t);
  d->busy=FALSE;
  if(!ok||!nx_host_receipt_dispatch_live(d)||!nx_host_runtime_paths_live(o,TRUE)||
     !nx_scm_runtime_owner_live(&o->runtime)||memcmp(n,nonce,32)||memcmp(q,request_sha,32)||
     memcmp(b,bytes_sha,32)||!nx_r6_archive_same_id(&identity,id)||
     (step==NX_HOST_RECEIPT_FINISH&&memcmp(t,independent_terminal,32)))
    return nx_host_receipt_dispatch_unknown(d);
  memcpy(d->nonces[d->completed],n,32);memcpy(d->request_sha[d->completed],q,32);
  if(step==NX_HOST_RECEIPT_ADOPT){d->extent=extent;memcpy(d->bytes_sha,b,32);}
  d->completed++;
  return TRUE; /* LOCAL_CUSTODY_STATUS_ONLY, not signed acknowledgement */
}
/* The existing authenticated session invokes this on lost delivery or
 * peer death. It is not a rollback or automatic terminal transition. */
static void nx_host_receipt_dispatch_delivery_lost(NX_HOST_RECEIPT_DISPATCHER *d){
  (void)nx_host_receipt_dispatch_unknown(d);
}
