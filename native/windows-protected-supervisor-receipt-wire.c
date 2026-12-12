/* AI01 V9 private canonical receipt parser and dispatch adapter.
 * The only accepted representation is the existing sorted V1 JSON emitted
 * by VerifiedOriginalReceiptHostSession. No public listener or authority
 * from parsing. Caller must be the independently authenticated provider
 * composition and supply the independently verified terminal proof digest.
 * Shared NX_HOST_AUTHORITY_V1 / owner header remains AI02-owned. */
typedef struct NX_HOST_RECEIPT_REQUEST {
  BYTE binding[32],intent[32],nonce[32],operation[32],session[32],bytes_sha[32],request_sha[32];
  HANDLE remote;
  DWORD pid,session_id;
  ULONGLONG creation,extent;
  FILE_ID_INFO id;
  NX_HOST_RECEIPT_STEP step;
} NX_HOST_RECEIPT_REQUEST;
typedef struct NX_HOST_RECEIPT_PARSE_CURSOR {
  const BYTE *p,*end;
} NX_HOST_RECEIPT_PARSE_CURSOR;
static BOOL nx_host_receipt_literal(NX_HOST_RECEIPT_PARSE_CURSOR *c,const char *s){
  size_t n=strlen(s);
  if((size_t)(c->end-c->p)<n||memcmp(c->p,s,n))return FALSE;
  c->p+=n;return TRUE;
}
static BOOL nx_host_receipt_hex_field(NX_HOST_RECEIPT_PARSE_CURSOR *c,BYTE *out,size_t n){
  if((size_t)(c->end-c->p)<n*2)return FALSE;
  for(size_t i=0;i<n;i++){
    unsigned value=0;
    for(size_t j=0;j<2;j++){
      BYTE ch=*c->p++;unsigned x;
      if(ch>='0'&&ch<='9')x=(unsigned)(ch-'0');
      else if(ch>='a'&&ch<='f')x=(unsigned)(ch-'a')+10u;
      else return FALSE;
      value=value*16u+x;
    }
    out[i]=(BYTE)value;
  }
  return TRUE;
}
static BOOL nx_host_receipt_uint(NX_HOST_RECEIPT_PARSE_CURSOR *c,ULONGLONG limit,ULONGLONG *out){
  if(c->p==c->end||*c->p<'0'||*c->p>'9')return FALSE;
  ULONGLONG value=0;
  if(*c->p=='0'){
    c->p++;
    if(c->p<c->end&&*c->p>='0'&&*c->p<='9')return FALSE;
    *out=0;return TRUE;
  }
  while(c->p<c->end&&*c->p>='0'&&*c->p<='9'){
    ULONGLONG digit=(ULONGLONG)(*c->p-'0');
    if(digit>limit||value>(limit-digit)/10ULL)return FALSE;
    value=value*10ULL+digit;c->p++;
  }
  *out=value;return TRUE;
}
static BOOL nx_host_receipt_parse_canonical(const BYTE *raw,DWORD bytes,NX_HOST_RECEIPT_REQUEST *out){
  if(!raw||!out||bytes<1||bytes>2048)return FALSE;
  NX_HOST_RECEIPT_PARSE_CURSOR c={raw,raw+bytes};
  NX_HOST_RECEIPT_REQUEST r={0};ULONGLONG slot=0,pid=0,session=0;
  const ULONGLONG u64max=0xffffffffffffffffULL;
  if(!nx_host_receipt_literal(&c,"{\"bindingSha256\":\"")||
     !nx_host_receipt_hex_field(&c,r.binding,32)||
     !nx_host_receipt_literal(&c,"\",\"domain\":\"nexowire.transfer.original-receipt.v1\",\"intentSha256\":\"")||
     !nx_host_receipt_hex_field(&c,r.intent,32)||
     !nx_host_receipt_literal(&c,"\",\"nonce\":\"")||
     !nx_host_receipt_hex_field(&c,r.nonce,32)||
     !nx_host_receipt_literal(&c,"\",\"operationSha256\":\"")||
     !nx_host_receipt_hex_field(&c,r.operation,32)||
     !nx_host_receipt_literal(&c,"\",\"producer\":{\"creation100ns\":\"")||
     !nx_host_receipt_uint(&c,u64max,&r.creation)||
     !nx_host_receipt_literal(&c,"\",\"fileId\":\"")||
     !nx_host_receipt_hex_field(&c,r.id.FileId.Identifier,16)||
     !nx_host_receipt_literal(&c,"\",\"handle\":\"")||
     !nx_host_receipt_uint(&c,(ULONGLONG)(ULONG_PTR)~(ULONG_PTR)0,&slot)||
     !nx_host_receipt_literal(&c,"\",\"pid\":")||
     !nx_host_receipt_uint(&c,0xffffffffULL,&pid)||
     !nx_host_receipt_literal(&c,",\"session\":")||
     !nx_host_receipt_uint(&c,0xffffffffULL,&session)||
     !nx_host_receipt_literal(&c,",\"volumeSerial\":\"")||
     !nx_host_receipt_uint(&c,u64max,&r.id.VolumeSerialNumber)||
     !nx_host_receipt_literal(&c,"\"},\"receiptBytes\":")||
     !nx_host_receipt_uint(&c,NX_HOST_RECEIPT_CONTRACT_MAX,&r.extent)||
     !nx_host_receipt_literal(&c,",\"receiptBytesSha256\":\"")||
     !nx_host_receipt_hex_field(&c,r.bytes_sha,32)||
     !nx_host_receipt_literal(&c,"\",\"receiptLimit\":8192,\"sessionBinding\":\"")||
     !nx_host_receipt_hex_field(&c,r.session,32)||
     !nx_host_receipt_literal(&c,"\",\"step\":\""))return FALSE;
  if(nx_host_receipt_literal(&c,"CAPTURE\"}"))r.step=NX_HOST_RECEIPT_CAPTURE;
  else if(nx_host_receipt_literal(&c,"ADOPT\"}"))r.step=NX_HOST_RECEIPT_ADOPT;
  else if(nx_host_receipt_literal(&c,"FINISH\"}"))r.step=NX_HOST_RECEIPT_FINISH;
  else return FALSE;
  if(c.p!=c.end||!slot||!pid||!r.creation||
     !nx_ordinary_nonzero(r.binding)||!nx_ordinary_nonzero(r.intent)||
     !nx_ordinary_nonzero(r.nonce)||!nx_ordinary_nonzero(r.operation)||!nx_ordinary_nonzero(r.session)||
     (r.step==NX_HOST_RECEIPT_CAPTURE?(r.extent||nx_ordinary_nonzero(r.bytes_sha)):
       (!nx_host_receipt_v1_extent(1,r.extent)||!nx_ordinary_nonzero(r.bytes_sha))))return FALSE;
  r.remote=(HANDLE)(ULONG_PTR)slot;r.pid=(DWORD)pid;r.session_id=(DWORD)session;
  if(!nx_installer_sha256(raw,bytes,r.request_sha)||!nx_ordinary_nonzero(r.request_sha))return FALSE;
  *out=r;return TRUE;
}
typedef struct NX_HOST_RECEIPT_WIRE_OWNER {
  struct NX_HOST_RECEIPT_WIRE_OWNER *self;
  DWORD thread;
  NX_HOST_RECEIPT_DISPATCHER *dispatcher;
  BYTE binding[32],intent[32];
} NX_HOST_RECEIPT_WIRE_OWNER;
static NX_HOST_RECEIPT_WIRE_OWNER nx_host_service_receipt_wire={0};
/* Called only by independently enrolled private composition, never by a
 * request. Operation/session are retained by the existing singleton native
 * dispatcher. The new adapter does not establish the provider's authority. */
static BOOL nx_host_receipt_wire_bind(NX_HOST_RECEIPT_WIRE_OWNER *w,
    NX_HOST_RECEIPT_DISPATCHER *d,const BYTE binding[32],const BYTE intent[32]){
  if(w!=&nx_host_service_receipt_wire||w->self||
     d!=&nx_host_service_receipt_dispatcher||!nx_host_receipt_dispatch_live(d)||d->completed||
     !binding||!intent||!nx_ordinary_nonzero(binding)||!nx_ordinary_nonzero(intent))return FALSE;
  w->self=w;w->thread=GetCurrentThreadId();w->dispatcher=d;
  memcpy(w->binding,binding,32);memcpy(w->intent,intent,32);return TRUE;
}
static BOOL nx_host_receipt_wire_dispatch(NX_HOST_RECEIPT_WIRE_OWNER *w,const BYTE *raw,DWORD bytes,
    const BYTE verified_request_sha[32],const BYTE independently_verified_terminal[32]){
  if(w!=&nx_host_service_receipt_wire||w->self!=w||w->thread!=GetCurrentThreadId()||
     !nx_host_receipt_dispatch_live(w->dispatcher))return FALSE;
  NX_HOST_RECEIPT_REQUEST r={0};
  if(!verified_request_sha||!nx_host_receipt_parse_canonical(raw,bytes,&r)||
     memcmp(r.request_sha,verified_request_sha,32)||memcmp(r.binding,w->binding,32)||
     memcmp(r.intent,w->intent,32))
    return nx_host_receipt_dispatch_unknown(w->dispatcher);
  /* Existing owner callbacks still independently authenticate the original
   * writer/receiver and terminal fence under AI02's callback guard.
   * TRUE is local status only; issuer must separately verify provider proof. */
  return nx_host_receipt_dispatch(w->dispatcher,1,r.step,r.operation,r.session,r.nonce,r.request_sha,
    r.remote,r.pid,r.creation,r.session_id,&r.id,r.extent,r.bytes_sha,independently_verified_terminal);
}
