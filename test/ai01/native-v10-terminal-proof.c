/* Actual product raw-proof helper and loss-quarantine delta. The seeded
 * owner is a NEGATIVE fixture, not admitted SCM or positive wire dispatch. */
#define NX_HOST_UNIT_TEST 1
#include "../../native/windows-protected-supervisor-host.c"
#include <stdio.h>
static int checks=0;
#define CHECK(x,name) do{if(!(x)){fprintf(stderr,"NX10_NATIVE_FAIL %s\n",name);goto done;}printf("NX10_NATIVE_PASS %s\n",name);++checks;}while(0)
static BOOL hex_decode(const char *s,BYTE *out,size_t bytes){
  if(strlen(s)!=bytes*2)return FALSE;
  for(size_t i=0;i<bytes;i++){
    unsigned n=0;for(size_t j=0;j<2;j++){
      char ch=s[i*2+j];unsigned v;
      if(ch>='0'&&ch<='9')v=(unsigned)(ch-'0');else if(ch>='a'&&ch<='f')v=(unsigned)(ch-'a')+10u;else return FALSE;
      n=n*16+v;
    }out[i]=(BYTE)n;
  }return TRUE;
}
int wmain(int argc,wchar_t **argv){
  int rc=1;FILE *f=NULL;BYTE proof[64],sha[32],digest[32],mutated[64],maxproof[8192]={1},maxsha[32];
  char sha_text[65]={0};NX_HOST_OWNER *o=NULL;HANDLE file=NULL,guard=NULL;FILE_ID_INFO id={0};
  wchar_t tmp[MAX_PATH]={0},path[MAX_PATH]={0};DWORD n=0;
  if(argc!=3||_wfopen_s(&f,argv[1],L"rb")||!f)goto done;
  if(fread(proof,1,sizeof(proof),f)!=sizeof(proof)||fgetc(f)!=EOF)goto done;
  fclose(f);f=NULL;
  if(_wfopen_s(&f,argv[2],L"rb")||!f||fread(sha_text,1,64,f)!=64||fgetc(f)!=EOF||!hex_decode(sha_text,sha,32))goto done;
  fclose(f);f=NULL;
  CHECK(nx_host_receipt_wire_proof(NX_HOST_RECEIPT_FINISH,proof,64,sha,digest)&&!memcmp(sha,digest,32),"actual_original_proof_hash");
  memcpy(mutated,proof,64);mutated[0]^=1;
  CHECK(!nx_host_receipt_wire_proof(NX_HOST_RECEIPT_FINISH,mutated,64,sha,digest),"raw_byte_substitution_denied");
  CHECK(!nx_host_receipt_wire_proof(NX_HOST_RECEIPT_FINISH,NULL,0,sha,digest),"digest_only_finish_denied");
  CHECK(!nx_host_receipt_wire_proof(NX_HOST_RECEIPT_FINISH,proof,31,sha,digest),"short_proof_denied");
  CHECK(!nx_host_receipt_wire_proof(NX_HOST_RECEIPT_FINISH,proof,8193,sha,digest),"oversize_proof_denied");
  CHECK(!nx_host_receipt_wire_proof(NX_HOST_RECEIPT_FINISH,proof,64,NULL,digest),"missing_independent_digest_denied");
  CHECK(nx_installer_sha256(maxproof,sizeof(maxproof),maxsha)&&nx_host_receipt_wire_proof(NX_HOST_RECEIPT_FINISH,maxproof,sizeof(maxproof),maxsha,digest),"exact_max_proof_bound");
  CHECK(nx_host_receipt_wire_proof(NX_HOST_RECEIPT_CAPTURE,NULL,0,NULL,digest)&&nx_host_receipt_wire_proof(NX_HOST_RECEIPT_ADOPT,NULL,0,NULL,digest),"nonterminal_empty_proof_only");
  CHECK(!nx_host_receipt_wire_proof(NX_HOST_RECEIPT_ADOPT,proof,64,sha,digest),"premature_terminal_proof_denied");
  CHECK(!nx_host_receipt_wire_dispatch(&nx_host_service_receipt_wire,NULL,0,NULL,proof,64,sha),"unbound_native_wire_denied");
  o=nx_host_owner_create();if(!o)goto done;
  if(!GetTempPathW(MAX_PATH,tmp)||!GetTempFileNameW(tmp,L"n10",0,path))goto done;
  file=CreateFileW(path,GENERIC_READ|GENERIC_WRITE,FILE_SHARE_READ,NULL,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,NULL);
  if(file==INVALID_HANDLE_VALUE){file=NULL;goto done;}
  if(!WriteFile(file,proof,64,&n,NULL)||n!=64||!FlushFileBuffers(file)||
     !GetFileInformationByHandleEx(file,FileIdInfo,&id,sizeof(id))||
     !DuplicateHandle(GetCurrentProcess(),file,GetCurrentProcess(),&guard,0,FALSE,DUPLICATE_SAME_ACCESS))goto done;
  /* Seed only loss path, do not call positive admission with fake runtime. */
  o->phase=NX_HOST_LAUNCHED;o->pending_writer=file;o->writer_guard=guard;o->writer_id=id;o->writer_captured=TRUE;
  NX_HOST_RELAY_COMPOSITION *c=&nx_host_service_composition;c->self=c;c->owner=o;c->thread=GetCurrentThreadId();
  NX_HOST_RECEIPT_DISPATCHER *d=&nx_host_service_receipt_dispatcher;d->self=d;d->thread=GetCurrentThreadId();d->composition=c;
  NX_HOST_RECEIPT_WIRE_OWNER *w=&nx_host_service_receipt_wire;w->self=w;w->thread=GetCurrentThreadId();w->dispatcher=d;
  memcpy(w->terminal_proof,proof,64);memcpy(w->terminal_proof_sha,sha,32);w->terminal_proof_bytes=64;
  nx_host_receipt_wire_delivery_lost(w);nx_host_receipt_wire_delivery_lost(w);
  CHECK(w->delivery_unknown&&d->unknown&&c->failed&&o->phase==NX_HOST_DEFERRED&&o->retirement_quarantined,"lost_ack_sticky_quarantine");
  CHECK(o->pending_writer==file&&o->writer_guard==guard&&nx_host_writer_same(file,guard,&id),"lost_ack_retains_actual_kernel_object");
  CHECK(w->terminal_proof_bytes==64&&!memcmp(w->terminal_proof,proof,64)&&!memcmp(w->terminal_proof_sha,sha,32),"lost_ack_retains_exact_raw_proof");
  CHECK(!nx_host_receipt_wire_dispatch(w,NULL,0,NULL,proof,64,sha)&&!nx_host_composition_release_ready(o),"lost_ack_no_dispatch_or_release");
  printf("NX10_NATIVE_TOTAL %d\n",checks);rc=checks==14?0:2;
done:
  if(f)fclose(f);if(file)CloseHandle(file);if(guard)CloseHandle(guard);
  if(o)HeapFree(GetProcessHeap(),0,o);
  if(path[0])DeleteFileW(path);return rc;
}
