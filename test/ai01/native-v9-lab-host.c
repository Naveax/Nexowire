/* V9 LAB ONLY. Actual original producer process/Job and file object.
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
int wmain(void){
  char line[1024],step[16],fid[33],hash[65],request[65],terminal[65];
  ULONGLONG pslot=0,jslot=0,remote=0,born=0,volume=0,extent=0;
  unsigned long pid=0,session=0;
  HANDLE p=NULL,j=NULL,original=NULL,guard=NULL;FILE_ID_INFO id={0};
  BYTE sha[32],q[32],t[32],last_sha[32]={0};ULONGLONG last_extent=0;
  int rc=1,phase=0;
  if(!fgets(line,sizeof(line),stdin)||sscanf_s(line,"%llu %llu",&pslot,&jslot)!=2)goto done;
  p=(HANDLE)(ULONG_PTR)pslot;j=(HANDLE)(ULONG_PTR)jslot;
  while(phase<3){
    if(!fgets(line,sizeof(line),stdin)||
       sscanf_s(line,"%15s %llu %lu %llu %lu %llu %32s %llu %64s %64s %64s",
       step,(unsigned)sizeof(step),&remote,&pid,&born,&session,&volume,fid,(unsigned)sizeof(fid),&extent,
       hash,(unsigned)sizeof(hash),request,(unsigned)sizeof(request),terminal,(unsigned)sizeof(terminal))!=11)goto done;
    FILE_ID_INFO observed={0};observed.VolumeSerialNumber=volume;
    if(!hex_bytes(fid,observed.FileId.Identifier,16)||!hex_bytes(hash,sha,32)||
       !hex_bytes(request,q,32)||!nx_ordinary_nonzero(q)||!hex_bytes(terminal,t,32)||
       !proc_live(p,j,pid,born,session))goto done;
    HANDLE r=(HANDLE)(ULONG_PTR)remote;
    if(phase==0){
      LARGE_INTEGER size={0};
      if(strcmp(step,"CAPTURE")||extent||nx_ordinary_nonzero(sha)||nx_ordinary_nonzero(t)||
         !DuplicateHandle(p,r,GetCurrentProcess(),&original,0,FALSE,DUPLICATE_SAME_ACCESS)||
         !DuplicateHandle(GetCurrentProcess(),original,GetCurrentProcess(),&guard,0,FALSE,DUPLICATE_SAME_ACCESS)||
         !nx_host_writer_same(original,guard,&observed)||!nx_host_writer_remote_same(p,r,original,&observed)||
         !GetFileSizeEx(original,&size)||size.QuadPart!=0)goto done;
      id=observed;
    }else{
      if(!nx_r6_archive_same_id(&id,&observed)||!nx_host_writer_same(original,guard,&id)||
         !nx_host_writer_remote_same(p,r,original,&id)||!bytes_live(original,extent,sha))goto done;
      if(phase==1){
        if(strcmp(step,"ADOPT")||nx_ordinary_nonzero(t))goto done;
        last_extent=extent;memcpy(last_sha,sha,32);
      }else if(strcmp(step,"FINISH")||!nx_ordinary_nonzero(t)||extent!=last_extent||memcmp(last_sha,sha,32))goto done;
    }
    printf("LOCAL_CUSTODY_STATUS_ONLY %s\n",request);fflush(stdout);phase++;
  }
  /* Keep original object across producer close/death; no terminal authority
   * inferred. Only isolated harness shutdown releases the fixture copies. */
  if(!fgets(line,sizeof(line),stdin)||strcmp(line,"DRAIN\n")||
     !nx_owned_receiver_drained(p,j)||!nx_host_writer_same(original,guard,&id)||
     !bytes_live(original,last_extent,last_sha))goto done;
  puts("LAB_DRAIN_AND_RETAINED_BYTES");fflush(stdout);rc=0;
done:
  if(original)CloseHandle(original);if(guard)CloseHandle(guard);
  if(p)CloseHandle(p);if(j)CloseHandle(j);return rc;
}
