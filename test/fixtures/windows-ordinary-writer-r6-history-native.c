/* Acceptance-only private stdio; no production authority, process launch or effect. */
#include "../../native/windows-scheduled-v6-custody.c"
#include "../../native/windows-scheduled-v6-writer-fence.h"
#include "../../native/windows-ordinary-writer-r6-history.h"
#include <stdio.h>
static int nibble(wchar_t c){
  if(c>=L'0'&&c<=L'9')return (int)(c-L'0');
  if(c>=L'a'&&c<=L'f')return (int)(c-L'a')+10;
  return -1;
}
static BOOL decode(const wchar_t *s,BYTE *p,size_t n){
  if(wcslen(s)!=2*n)return FALSE;
  for(size_t i=0;i<n;++i){int a=nibble(s[2*i]),b=nibble(s[2*i+1]);if(a<0||b<0)return FALSE;p[i]=(BYTE)(16*a+b);}
  return TRUE;
}
static BOOL volume(const wchar_t *s,ULONGLONG *v){
  if(wcslen(s)!=16)return FALSE;
  *v=0;for(size_t i=0;i<16;++i){int a=nibble(s[i]);if(a<0)return FALSE;*v=(*v<<4)|(ULONGLONG)a;}
  return TRUE;
}
static void reply(const char *p){puts(p);fflush(stdout);}
int wmain(int argc,wchar_t **argv){
  BYTE sha[32]={0};
  if(argc==4&&!wcscmp(argv[1],L"--identity")&&decode(argv[3],sha,32)){
    NX_HELD_FILE f={0};if(!nx_v6_hold_file(argv[2],sha,&f))return 2;
    printf("%016llx ",(unsigned long long)f.id.VolumeSerialNumber);
    for(size_t i=0;i<16;++i)printf("%02x",(unsigned)f.id.FileId.Identifier[i]);
    puts("");nx_v6_close_file(&f);return 0;
  }
  if(argc==3&&!wcscmp(argv[1],L"--compete")){
    HANDLE h=CreateFileW(argv[2],GENERIC_READ,FILE_SHARE_READ,NULL,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT,NULL);
    if(h==INVALID_HANDLE_VALUE)return 3;
    OVERLAPPED region={0};
    BOOL acquired=LockFileEx(h,LOCKFILE_EXCLUSIVE_LOCK|LOCKFILE_FAIL_IMMEDIATELY,0,1,0,&region);
    DWORD err=acquired?ERROR_SUCCESS:GetLastError();
    if(!CloseHandle(h))return 4;
    return acquired?0:err==ERROR_LOCK_VIOLATION?2:5;
  }
  if(argc!=16||wcscmp(argv[1],L"--historical")||!decode(argv[3],sha,32))return 6;
  FILE_ID_INFO id={0};NX_R6_HISTORY_BINDING b={0};NX_R6_HISTORY_CONTEXT c={0};
  if(!volume(argv[4],&id.VolumeSerialNumber)||!decode(argv[5],id.FileId.Identifier,16)||
     !decode(argv[6],b.scope,32)||!decode(argv[7],b.operation_nonce,32)||
     !decode(argv[8],b.intent,32)||!decode(argv[9],b.reservation,32)||
     !decode(argv[10],b.file_identity,32)||!decode(argv[11],b.terminal_archive,32)||
     !decode(argv[12],b.registration,32)||!decode(argv[13],b.request,32)||
     !decode(argv[14],b.principal,32))return 7;
  if(!wcscmp(argv[15],L"NO_EFFECT"))b.outcome=1;
  else if(!wcscmp(argv[15],L"APPLIED"))b.outcome=2;
  else return 7;
  if(!nx_r6_history_begin(&c,argv[2],sha,&id,&b)){reply("DENIED_UNKNOWN");return 8;}
  reply("HELD_STATUS_ONLY");
  wchar_t line[256],op[16],req[65],principal[65],extra[2];
  while(fgetws(line,256,stdin)){
    if(!wcscmp(line,L"CLOSE\n")){
      BOOL complete=c.phase==NX_R6_HISTORY_COMPLETE;
      nx_r6_history_close(&c);reply(complete?"OS_CLOSED_STATUS_ONLY":"OS_CLOSED_UNKNOWN");return 0;
    }
    NX_R6_HISTORY_BINDING check=b;DWORD stage=0;BOOL ok=FALSE;
    int n=swscanf_s(line,L"%15ls %lu %64ls %64ls %1ls",op,(unsigned)16,&stage,
      req,(unsigned)65,principal,(unsigned)65,extra,(unsigned)2);
    if(wcschr(line,L'\n')&&n==4&&decode(req,check.request,32)&&decode(principal,check.principal,32)){
      if(!wcscmp(op,L"STEP"))ok=nx_r6_history_assert(&c,stage,&check);
      else if(!wcscmp(op,L"END")&&stage==NX_R6_HISTORY_STAGES)ok=nx_r6_history_end(&c,&check);
    }
    if(!ok){nx_r6_history_close(&c);reply("DENIED_UNKNOWN");return 10;}
    reply("MATCHED_STATUS_ONLY");
  }
  nx_r6_history_close(&c);return 11;
}
