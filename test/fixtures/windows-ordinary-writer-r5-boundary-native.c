/* Acceptance-only process, private inherited stdio from disposable lab.
 * No scheduler, service, production effect, signing or arbitrary launch. */
#include "../../native/windows-scheduled-v6-custody.c"
#include "../../native/windows-scheduled-v6-writer-fence.h"
#include "../../native/windows-ordinary-writer-fence-session.h"
#include "../../native/windows-ordinary-writer-r5-boundary.h"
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
  *v=0;for(size_t i=0;i<16;++i){int a=nibble(s[i]);if(a<0)return FALSE;*v=(*v<<4)|(ULONGLONG)a;}return TRUE;
}
static void reply(const char *p){puts(p);fflush(stdout);}
static BOOL binding(const wchar_t *s,const wchar_t *n,const wchar_t *i,NX_ORDINARY_BINDING *b){
  return decode(s,b->scope,32)&&decode(n,b->operation_nonce,32)&&decode(i,b->intent,32);
}
static BOOL r5_command(NX_R5_WRITER_BOUNDARY *g,NX_ORDINARY_SESSION *s,const wchar_t *line){
  static const wchar_t *const stages[NX_R5_STAGE_COUNT]={
    L"BEFORE_JOURNAL",L"BEFORE_LOCAL_LOCK",L"BEFORE_RESERVATION",L"BEFORE_PREPARE",
    L"BEFORE_COMMIT",L"BEFORE_CONFIRM",L"AFTER_CONFIRM",L"AFTER_RESPONSE_SIGN",L"AFTER_RELEASE"};
  wchar_t op[32],a[65],b[65],c[65],extra[2];BYTE request[32],principal[32];
  int fields=swscanf_s(line,L"%31ls %64ls %64ls %64ls %1ls",op,(unsigned)32,
    a,(unsigned)65,b,(unsigned)65,c,(unsigned)65,extra,(unsigned)2);
  if(!wcschr(line,L'\n'))return FALSE;
  if(fields==3&&decode(a,request,32)&&decode(b,principal,32)){
    if(!wcscmp(op,L"R5_BEGIN"))return nx_r5_begin(g,s,request,principal);
    if(!wcscmp(op,L"R5_END"))return nx_r5_end(g,s,request,principal);
  }
  if(fields==4&&!wcscmp(op,L"R5_STAGE")&&decode(b,request,32)&&decode(c,principal,32)){
    for(DWORD i=0;i<NX_R5_STAGE_COUNT;++i)
      if(!wcscmp(a,stages[i]))return nx_r5_assert(g,s,i,request,principal);
  }
  return FALSE;
}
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
  if(argc!=9||wcscmp(argv[1],L"--hold")||!decode(argv[3],sha,32))return 6;
  FILE_ID_INFO id={0};NX_ORDINARY_BINDING b={0};
  if(!volume(argv[4],&id.VolumeSerialNumber)||!decode(argv[5],id.FileId.Identifier,16)||
     !binding(argv[6],argv[7],argv[8],&b))return 7;
  NX_ORDINARY_SESSION session={0};NX_R5_WRITER_BOUNDARY guard={0};
  if(!nx_ordinary_begin(&session,argv[2],sha,&id,&b))return 8;
  reply("HELD");
  wchar_t line[352],op[32],scope[65],nonce[65],intent[65],outcome[16],evidence[65],extra[2];
  while(fgetws(line,352,stdin)){
    if(!wcscmp(line,L"CLOSE\n")){
      BOOL settled=session.phase==NX_ORDINARY_SETTLED;
      nx_ordinary_close(&session);
      reply(settled?"OS_CLOSED_SETTLED_STATUS_ONLY":"OS_CLOSED_UNKNOWN");
      return 0;
    }
    if(!wcsncmp(line,L"R5_",3)){
      if(!r5_command(&guard,&session,line)){nx_ordinary_close(&session);reply("DENIED_UNKNOWN");return 10;}
      reply("MATCHED_STATUS_ONLY");continue;
    }
    int fields=swscanf_s(line,L"%31ls %64ls %64ls %64ls %15ls %64ls %1ls",op,(unsigned)32,
      scope,(unsigned)65,nonce,(unsigned)65,intent,(unsigned)65,outcome,(unsigned)16,evidence,(unsigned)65,extra,(unsigned)2);
    if((fields!=4&&fields!=6)||!wcschr(line,L'\n')){
      nx_ordinary_close(&session);reply("DENIED_UNKNOWN");return 9;
    }
    NX_ORDINARY_BINDING check={0};NX_ORDINARY_TERMINAL term={0};
    BOOL ok=binding(scope,nonce,intent,&check);
    if(fields==6){
      if(!wcscmp(outcome,L"NO_EFFECT"))term.outcome=NX_ORDINARY_NO_EFFECT;
      else if(!wcscmp(outcome,L"APPLIED"))term.outcome=NX_ORDINARY_APPLIED;
      else ok=FALSE;
      ok=ok&&decode(evidence,term.evidence,32);
    }
    if(ok){
      if(fields==4&&!wcscmp(op,L"CHECK"))ok=nx_ordinary_match(&session,&check);
      else if(fields==4&&!wcscmp(op,L"RESERVE_SENT"))ok=nx_ordinary_sent(&session,&check,NULL);
      else if(fields==4&&!wcscmp(op,L"RESERVE_STATUS"))ok=nx_r5_observed_verified(&guard,&session,&check,NULL);
      else if(fields==6&&!wcscmp(op,L"SETTLE_SENT"))ok=nx_ordinary_sent(&session,&check,&term);
      else if(fields==6&&!wcscmp(op,L"SETTLE_STATUS"))ok=nx_r5_observed_verified(&guard,&session,&check,&term);
      else if(fields==6&&!wcscmp(op,L"CHECK_TERMINAL"))ok=nx_ordinary_terminal_match(&session,&check,&term);
      else ok=FALSE;
    }
    if(!ok){nx_ordinary_close(&session);reply("DENIED_UNKNOWN");return 10;}
    reply("MATCHED_STATUS_ONLY");
  }
  nx_ordinary_close(&session);return 11;
}
