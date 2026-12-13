/* V11 LAB ONLY. Actual raw terminal proof hashing and loss retention. Actual original producer process/Job and file object.
 * The isolated launcher transfers its original handles explicitly. This
 * executable is NOT the installed host, a signed NX_HOST_AUTHORITY_V1
 * adapter, or a production dispatcher. No path reopen or PID lookup. */
#define NX_HOST_UNIT_TEST 1
#include "../../native/windows-protected-supervisor-host.c"
#include <stdio.h>
static BOOL hex_bytes(const char *s,BYTE *out,size_t n){
  if(strlen(s)!=n*2)return FALSE;
  for(size_t i=0;i<n;i++){
    unsigned value=0;
    for(size_t j=0;j<2;j++){
      unsigned char c=(unsigned char)s[i*2+j];unsigned x;
      if(c>='0'&&c<='9')x=c-'0';else if(c>='a'&&c<='f')x=c-'a'+10u;else return FALSE;
      value=value*16u+x;
    }
    out[i]=(BYTE)value;
  }return TRUE;
}
static BOOL proc_live(HANDLE p,HANDLE j,DWORD pid,ULONGLONG born,DWORD session){
  FILETIME a,b,c,d;DWORD ss=0;BOOL member=FALSE;
  return p&&j&&nx_noninheritable(p)&&nx_noninheritable(j)&&
    WaitForSingleObject(p,0)==WAIT_TIMEOUT&&GetProcessId(p)==pid&&
    GetProcessTimes(p,&a,&b,&c,&d)&&(((ULONGLONG)a.dwHighDateTime<<32)|a.dwLowDateTime)==born&&
    ProcessIdToSessionId(pid,&ss)&&ss==session&&IsProcessInJob(p,j,&member)&&member;
}
static BOOL bytes_live(HANDLE f,ULONGLONG n,const BYTE sha[32]){
  LARGE_INTEGER at={0};BYTE bytes[8192],actual[32];DWORD got=0;
  return nx_host_receipt_v1_file(f,1,n)&&SetFilePointerEx(f,at,NULL,FILE_BEGIN)&&
    ReadFile(f,bytes,(DWORD)n,&got,NULL)&&got==n&&
    nx_installer_sha256(bytes,got,actual)&&!memcmp(sha,actual,32);
}
static void digest_hex(const BYTE d[32],char out[65]){
  const char alphabet[]="0123456789abcdef";
  for(size_t i=0;i<32;i++){out[i*2]=alphabet[d[i]>>4];out[i*2+1]=alphabet[d[i]&15];}
  out[64]=0;
}
static DWORD line_bytes(char *line){
  size_t n=strlen(line);
  if(!n||line[n-1]!='\n')return 0;
  line[--n]=0;return (DWORD)n;
}
int wmain(int argc,wchar_t **argv){
  char line[2050],terminal[66],proof_hex[130],request[65],enrolled[4][65];
  if(argc==2&&!wcscmp(argv[1],L"--parse-only")){
    while(fgets(line,sizeof(line),stdin)){
      NX_HOST_RECEIPT_REQUEST r={0};DWORD n=line_bytes(line);
      if(n&&nx_host_receipt_parse_canonical((const BYTE*)line,n,&r)){
        if(nx_host_receipt_wire_dispatch(&nx_host_service_receipt_wire,(const BYTE*)line,n,r.request_sha,NULL,0,NULL))return 9;
        digest_hex(r.request_sha,request);printf("PARSED %s UNBOUND_DENIED\n",request);
      }else puts("DENIED");
      fflush(stdout);
    }return 0;
  }
  if(argc!=1)return 64;
  ULONGLONG pslot=0,jslot=0,last_extent=0;
  HANDLE p=NULL,j=NULL,original=NULL,guard=NULL;FILE_ID_INFO id={0};
  BYTE t[32],last_sha[32]={0},pins[4][32],raw_proof[64]={0},retained_sha[32]={0},recomputed[32];int rc=1,phase=0;BOOL unknown=FALSE,proof_retained=FALSE;
  if(!fgets(line,sizeof(line),stdin)||sscanf_s(line,"%llu %llu",&pslot,&jslot)!=2)goto done;
  p=(HANDLE)(ULONG_PTR)pslot;j=(HANDLE)(ULONG_PTR)jslot;
  if(!fgets(line,sizeof(line),stdin)||
     sscanf_s(line,"%64s %64s %64s %64s",enrolled[0],(unsigned)sizeof(enrolled[0]),
       enrolled[1],(unsigned)sizeof(enrolled[1]),enrolled[2],(unsigned)sizeof(enrolled[2]),
       enrolled[3],(unsigned)sizeof(enrolled[3]))!=4)goto done;
  for(size_t i=0;i<4;i++)if(!hex_bytes(enrolled[i],pins[i],32)||!nx_ordinary_nonzero(pins[i]))goto done;
  while(phase<3){
    NX_HOST_RECEIPT_REQUEST r={0};DWORD n=0;
    if(!fgets(line,sizeof(line),stdin))goto done;
    if(!strcmp(line,"UNKNOWN\n")){unknown=TRUE;break;}
    if(!(n=line_bytes(line))||
       !nx_host_receipt_parse_canonical((const BYTE*)line,n,&r)||
       !fgets(terminal,sizeof(terminal),stdin)||line_bytes(terminal)!=64||!hex_bytes(terminal,t,32)||
       !fgets(proof_hex,sizeof(proof_hex),stdin)||!line_bytes(proof_hex)||
       memcmp(r.operation,pins[0],32)||memcmp(r.session,pins[1],32)||
       memcmp(r.binding,pins[2],32)||memcmp(r.intent,pins[3],32)||
       !proc_live(p,j,r.pid,r.creation,r.session_id))goto done;
    if(r.step==NX_HOST_RECEIPT_FINISH){
      if(!hex_bytes(proof_hex,raw_proof,64)||!nx_host_receipt_wire_proof(r.step,raw_proof,64,t,recomputed))goto done;
      memcpy(retained_sha,t,32);proof_retained=TRUE;
    }else if(strcmp(proof_hex,"-")||nx_ordinary_nonzero(t)||!nx_host_receipt_wire_proof(r.step,NULL,0,NULL,recomputed))goto done;
    if(phase==0){
      LARGE_INTEGER size={0};
      if(r.step!=NX_HOST_RECEIPT_CAPTURE||nx_ordinary_nonzero(t)||
         !DuplicateHandle(p,r.remote,GetCurrentProcess(),&original,0,FALSE,DUPLICATE_SAME_ACCESS)||
         !DuplicateHandle(GetCurrentProcess(),original,GetCurrentProcess(),&guard,0,FALSE,DUPLICATE_SAME_ACCESS)||
         !nx_host_writer_same(original,guard,&r.id)||!nx_host_writer_remote_same(p,r.remote,original,&r.id)||
         !GetFileSizeEx(original,&size)||size.QuadPart!=0)goto done;
      id=r.id;
    }else{
      if(!nx_r6_archive_same_id(&id,&r.id)||!nx_host_writer_same(original,guard,&id)||
         !nx_host_writer_remote_same(p,r.remote,original,&id)||!bytes_live(original,r.extent,r.bytes_sha))goto done;
      if(phase==1){
        if(r.step!=NX_HOST_RECEIPT_ADOPT||nx_ordinary_nonzero(t))goto done;
        last_extent=r.extent;memcpy(last_sha,r.bytes_sha,32);
      }else if(r.step!=NX_HOST_RECEIPT_FINISH||!nx_ordinary_nonzero(t)||r.extent!=last_extent||memcmp(last_sha,r.bytes_sha,32))goto done;
    }
    /* Digest is computed from original canonical request bytes inside native
     * host, never copied from a caller-supplied status string. */
    digest_hex(r.request_sha,request);printf("LOCAL_CUSTODY_STATUS_ONLY %s\n",request);fflush(stdout);phase++;
  }
  /* Keep original object across producer close/death; no terminal authority
   * inferred. Only isolated harness shutdown releases the fixture copies. */
  if(!unknown){
    if(!fgets(line,sizeof(line),stdin))goto done;
    if(!strcmp(line,"UNKNOWN\n"))unknown=TRUE;
  }
  if(unknown){
    if(phase<2||!nx_host_writer_same(original,guard,&id)||!bytes_live(original,last_extent,last_sha)||
       (proof_retained&&(!nx_host_receipt_wire_proof(NX_HOST_RECEIPT_FINISH,raw_proof,64,retained_sha,recomputed))))goto done;
    printf("LAB_UNKNOWN_RETAINED %s\n",proof_retained?"PROOF":"NO_FINISH");fflush(stdout);
    if(!fgets(line,sizeof(line),stdin))goto done;
  }
  if(strcmp(line,"DRAIN\n")||
     !nx_owned_receiver_drained(p,j)||!nx_host_writer_same(original,guard,&id)||
     !bytes_live(original,last_extent,last_sha)||
     (proof_retained&&!nx_host_receipt_wire_proof(NX_HOST_RECEIPT_FINISH,raw_proof,64,retained_sha,recomputed)))goto done;
  puts("LAB_DRAIN_AND_RETAINED_BYTES");fflush(stdout);rc=0;
done:
  if(original)CloseHandle(original);if(guard)CloseHandle(guard);
  if(p)CloseHandle(p);if(j)CloseHandle(j);return rc;
}
