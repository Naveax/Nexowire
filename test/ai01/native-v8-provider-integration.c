/* V8 delta: actual common AI02 header; native file extent and callback
 * lifecycle checks. No SYSTEM install, provider signer or effect. */
#define NX_HOST_UNIT_TEST 1
#include "../../native/windows-protected-supervisor-host.c"
#include <stdio.h>
static int cases=0;
#define CHECK(x,n) do{if(!(x)){fprintf(stderr,"NX_V8_NATIVE_FAIL %s\n",n);goto done;}printf("NX_V8_NATIVE_PASS %s\n",n);++cases;}while(0)
static BOOL f_pre(void *p,const NX_SCM_RUNTIME_MEASUREMENT *m,const BYTE a[32],const BYTE b[32]){
  (void)p;(void)m;(void)a;(void)b;return FALSE;
}
static BOOL f_dispatch(void *p,const NX_ORDINARY_BINDING *b,const NX_SUPERVISOR_ENROLLED_FILE *e,NX_SUPERVISOR_WRITER role,const wchar_t *path,const BYTE op[32]){
  (void)p;(void)b;(void)e;(void)role;(void)path;(void)op;return FALSE;
}
static BOOL f_receiver(void *p,const BYTE op[32],const FILE_ID_INFO *a,const FILE_ID_INFO *b){
  (void)p;(void)op;(void)a;(void)b;return FALSE;
}
static BOOL f_peer(void *p,HANDLE h,const BYTE m[32]){(void)p;(void)h;(void)m;return FALSE;}
static BOOL f_terminal(void *p,const BYTE a[32],const BYTE b[32]){(void)p;(void)a;(void)b;return FALSE;}
static BOOL f_terminal_other(void *p,const BYTE a[32],const BYTE b[32]){(void)p;(void)a;(void)b;return TRUE;}
static BOOL f_writer(void *p,const BYTE op[32],HANDLE a,HANDLE b,HANDLE c,HANDLE d,const FILE_ID_INFO *id,const BYTE *sha){
  (void)p;(void)op;(void)a;(void)b;(void)c;(void)d;(void)id;(void)sha;return FALSE;
}
static BOOL f_stage(void *p,const BYTE op[32],const NX_STAGE_RETIREMENT *s,DWORD i,HANDLE h,BOOL directory){
  (void)p;(void)op;(void)s;(void)i;(void)h;(void)directory;return FALSE;
}
static BOOL f_fence(void *p,const BYTE op[32],const BYTE t[32],const NX_STAGE_RETIREMENT *s){
  (void)p;(void)op;(void)t;(void)s;return FALSE;
}
static BOOL set_extent(HANDLE f,ULONGLONG n){
  LARGE_INTEGER x;x.QuadPart=(LONGLONG)n;
  return SetFilePointerEx(f,x,NULL,FILE_BEGIN)&&SetEndOfFile(f)&&FlushFileBuffers(f);
}
static void seed_dispatch(NX_HOST_RECEIPT_DISPATCHER *d,NX_HOST_RELAY_COMPOSITION *c,NX_HOST_OWNER *o,const BYTE op[32],const BYTE session[32]){
  /* Fixture only: exercise preflight without falsely authenticating SCM. */
  ZeroMemory(d,sizeof(*d));ZeroMemory(c,sizeof(*c));
  c->self=c;c->thread=GetCurrentThreadId();c->owner=o;
  o->phase=NX_HOST_ADMITTED;o->deferred=FALSE;o->retirement_quarantined=FALSE;
  memcpy(o->operation_sha,op,32);
  d->self=d;d->thread=GetCurrentThreadId();d->composition=c;
  memcpy(d->operation,op,32);memcpy(d->session,session,32);
}
int wmain(void){
  int result=1;HANDLE f=NULL;
  wchar_t temp[MAX_PATH]={0},path[MAX_PATH]={0};DWORD len=GetTempPathW(MAX_PATH,temp);
  NX_HOST_OWNER *o=nx_host_owner_create();
  NX_HOST_RELAY_COMPOSITION *c=&nx_host_service_composition;
  NX_HOST_RECEIPT_DISPATCHER d={0};
  NX_HOST_PROVIDER_LIFETIME p={0},bad={0};
  NX_HOST_PRESTART_ENROLLMENT e={0};
  BYTE op[32]={1},session[32]={2},nonce[32]={3},req[32]={4},hash[32]={5},zero[32]={0},other[32]={6};
  NX_HOST_AUTHORITY_V1 a={0};
  if(!o||!len||len>=MAX_PATH||!GetTempFileNameW(temp,L"nx8",0,path))goto done;
  f=CreateFileW(path,GENERIC_READ|GENERIC_WRITE,0,NULL,OPEN_EXISTING,FILE_ATTRIBUTE_TEMPORARY,NULL);
  if(f==INVALID_HANDLE_VALUE){f=NULL;goto done;}
  CHECK(set_extent(f,8191)&&nx_host_receipt_v1_file(f,1,8191),"actual_file_8191");
  CHECK(set_extent(f,8192)&&nx_host_receipt_v1_file(f,1,8192),"actual_file_8192");
  CHECK(!nx_host_receipt_v1_file(f,1,8191),"declared_extent_mismatch");
  CHECK(set_extent(f,8193)&&!nx_host_receipt_v1_file(f,1,8193),"actual_file_8193_denied");
  CHECK(set_extent(f,16384)&&!nx_host_receipt_v1_file(f,1,16384),"legacy_16384_not_admitted");
  CHECK(set_extent(f,16385)&&!nx_host_receipt_v1_file(f,1,16385),"actual_file_16385_denied");
  CHECK(!nx_host_receipt_v1_extent(2,8192)&&!nx_host_receipt_v1_extent(1,0),"unknown_version_and_empty_denied");
  a.abi=NX_HOST_AUTHORITY_ABI;a.size=sizeof(a);a.prestart=f_pre;a.dispatch=f_dispatch;a.receiver=f_receiver;
  a.peer=f_peer;a.terminal=f_terminal;a.writer_origin=f_writer;a.stage_creation=f_stage;a.stage_fence=f_fence;
  CHECK(!nx_host_provider_lifetime_bind(&bad,&a,NULL),"no_provider_context_denied");
  a.size--;
  CHECK(!nx_host_provider_lifetime_bind(&bad,&a,&bad),"old_abi_size_denied");
  a.size=sizeof(a);a.writer_origin=NULL;
  CHECK(!nx_host_provider_lifetime_bind(&bad,&a,&bad),"missing_writer_callback_denied");
  a.writer_origin=f_writer;
  CHECK(nx_host_provider_lifetime_bind(&p,&a,&p)&&nx_host_provider_lifetime_live(&p),"exact_common_abi_snapshot");
  CHECK(!nx_host_provider_lifetime_prestart(&p,o,&e)&&!p.admitted,"shape_not_runtime_admission");
  a.terminal=f_terminal_other;
  CHECK(!nx_host_provider_lifetime_live(&p)&&p.failed,"provider_callback_mutation_sticky_denial");
  a.terminal=f_terminal;
  CHECK(!nx_host_provider_lifetime_live(&p),"provider_no_reactivation_after_mutation");
  seed_dispatch(&d,c,o,op,session);
  CHECK(!nx_host_receipt_dispatch_bind(&d,c,1,op,session),"dispatcher_rebind_denied");
  CHECK(nx_host_receipt_dispatch_preflight(&d,1,NX_HOST_RECEIPT_CAPTURE,op,session,nonce,req,0,zero),"exact_capture_shape_only");
  CHECK(!nx_host_receipt_dispatch(&d,1,NX_HOST_RECEIPT_CAPTURE,op,session,nonce,req,(HANDLE)(ULONG_PTR)1,1,1,0,&o->writer_id,0,zero,NULL)&&d.unknown,"no_authenticated_runtime_no_dispatch");
  seed_dispatch(&d,c,o,op,session);
  CHECK(!nx_host_receipt_dispatch_preflight(&d,1,NX_HOST_RECEIPT_ADOPT,op,session,nonce,req,8192,hash)&&d.unknown,"out_of_order_adopt_denied");
  seed_dispatch(&d,c,o,op,session);
  d.completed=1;memcpy(d.nonces[0],nonce,32);
  CHECK(!nx_host_receipt_dispatch_preflight(&d,1,NX_HOST_RECEIPT_ADOPT,op,session,nonce,req,8192,hash),"duplicate_nonce_denied");
  seed_dispatch(&d,c,o,op,session);d.completed=1;
  CHECK(!nx_host_receipt_dispatch_preflight(&d,1,NX_HOST_RECEIPT_ADOPT,op,other,nonce,req,8192,hash),"wrong_session_denied");
  seed_dispatch(&d,c,o,op,session);d.completed=1;
  CHECK(!nx_host_receipt_dispatch_preflight(&d,1,NX_HOST_RECEIPT_ADOPT,op,session,nonce,req,8193,hash),"oversize_adopt_sticky_denial");
  seed_dispatch(&d,c,o,op,session);d.completed=2;d.extent=8192;memcpy(d.bytes_sha,hash,32);
  CHECK(!nx_host_receipt_dispatch_preflight(&d,1,NX_HOST_RECEIPT_FINISH,op,session,nonce,req,8192,other),"finish_byte_digest_mismatch");
  seed_dispatch(&d,c,o,op,session);d.completed=2;d.extent=8192;memcpy(d.bytes_sha,hash,32);
  CHECK(nx_host_receipt_dispatch_preflight(&d,1,NX_HOST_RECEIPT_FINISH,op,session,nonce,req,8192,hash),"finish_exact_shape_only");
  nx_host_receipt_dispatch_delivery_lost(&d);
  CHECK(d.unknown&&o->phase==NX_HOST_DEFERRED&&!nx_host_composition_release_ready(o),"lost_ack_retains_owner");
  seed_dispatch(&d,c,o,op,session);
  CHECK(nx_host_callback_begin(o,FALSE,TRUE)&&!nx_host_address_live(o),"common_callback_reentry_denied");
  o->operation_sha[0]^=1;
  CHECK(!nx_host_callback_end(o,TRUE)&&o->phase==NX_HOST_DEFERRED,"common_callback_operation_mutation_denied");
  printf("NX_V8_NATIVE_TOTAL %d\n",cases);result=cases==26?0:2;
done:
  if(f)CloseHandle(f);if(path[0])DeleteFileW(path);
  if(o)HeapFree(GetProcessHeap(),0,o);
  return result;
}
