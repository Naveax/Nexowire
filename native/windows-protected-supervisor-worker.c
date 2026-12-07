/* Private child of the protected supervisor service. No public pipe, service
 * listener, effect execution, signer or caller-supplied command launch.
 * The service provisions the exact executable and enrolled descriptor.
 * Only the protected parent verifies authenticated external receipts.
 */
#include "windows-scheduled-v6-custody.c"
#include "windows-scheduled-v6-writer-fence.h"
#include "windows-ordinary-writer-fence-session.h"
#include "windows-ordinary-writer-r5-boundary.h"
#include "windows-ordinary-writer-r6-history.h"
#include "windows-ordinary-writer-r6-archive.h"
#include "windows-protected-supervisor.h"
#include "windows-installer-lifecycle-custody.h"
#include "windows-installer-supervisor-binding.h"
#include <stdio.h>
static int hex_digit(wchar_t c){
  if(c>=L'0'&&c<=L'9')return (int)(c-L'0');
  if(c>=L'a'&&c<=L'f')return (int)(c-L'a')+10;
  return -1;
}
static BOOL decode(const wchar_t *s,BYTE *p,size_t n){
  if(wcslen(s)!=2*n)return FALSE;
  for(size_t i=0;i<n;++i){int a=hex_digit(s[2*i]),b=hex_digit(s[2*i+1]);if(a<0||b<0)return FALSE;p[i]=(BYTE)(16*a+b);}
  return TRUE;
}
static BOOL volume(const wchar_t *s,ULONGLONG *v){
  if(wcslen(s)!=16)return FALSE;
  *v=0;for(size_t i=0;i<16;++i){int a=hex_digit(s[i]);if(a<0)return FALSE;*v=(*v<<4)|(ULONGLONG)a;}return TRUE;
}
static BOOL pipe_io(void){
  HANDLE in=GetStdHandle(STD_INPUT_HANDLE),out=GetStdHandle(STD_OUTPUT_HANDLE);
  return in&&out&&in!=INVALID_HANDLE_VALUE&&out!=INVALID_HANDLE_VALUE&&
    GetFileType(in)==FILE_TYPE_PIPE&&GetFileType(out)==FILE_TYPE_PIPE;
}
static void reply(const char *s){puts(s);fflush(stdout);}
static BOOL parse_terminal(const wchar_t *outcome,const wchar_t *digest,NX_ORDINARY_TERMINAL *t){
  if(!wcscmp(outcome,L"NO_EFFECT"))t->outcome=NX_ORDINARY_NO_EFFECT;
  else if(!wcscmp(outcome,L"APPLIED"))t->outcome=NX_ORDINARY_APPLIED;
  else return FALSE;
  return decode(digest,t->evidence,32)&&nx_ordinary_terminal_valid(t);
}
static BOOL live(NX_PROTECTED_SUPERVISOR *s){
  return s->mode==NX_SUPERVISOR_ORDINARY&&nx_ordinary_match(&s->ordinary,&s->ordinary.binding)&&
    nx_supervisor_enrollment_live(&s->enrollment,&s->ordinary.fence.held);
}
/* R9 local observer and one-use response slot, NOT an issuer. The protected
 * parent authenticates both exact signed envelopes before OBSERVED/TAKE.
 * No effect command, process launch, alternate lock, or slot reconstruction. */
typedef struct NX_R9_SLOT {
  DWORD phase,next_stage;
  HANDLE original;
  BYTE principal[32],reserve_request[32],request[32],receipt[32];
} NX_R9_SLOT;
static BOOL effect_observe(NX_PROTECTED_SUPERVISOR *s,NX_R9_SLOT *g,const wchar_t *line){
  wchar_t op[24],a[65],b[65],c[65],extra[2];
  int n=swscanf_s(line,L"%23ls %64ls %64ls %64ls %1ls",op,(unsigned)24,
    a,(unsigned)65,b,(unsigned)65,c,(unsigned)65,extra,(unsigned)2);
  if(!live(s)||s->ordinary.phase!=NX_ORDINARY_PENDING||!g->original||
     g->original!=s->ordinary.fence.held.file)return FALSE;
  BYTE request[32],principal[32];
  if(n==4&&(!wcscmp(op,L"EFFECT_BEGIN")||!wcscmp(op,L"EFFECT_STAGE"))){
    if(!decode(b,request,32)||!decode(c,principal,32)||memcmp(principal,g->principal,32)||
       !nx_ordinary_nonzero(request)||!memcmp(request,g->reserve_request,32))return FALSE;
    if(!wcscmp(op,L"EFFECT_BEGIN")){
      if((g->phase==0&&wcscmp(a,L"ISSUE"))||(g->phase==3&&wcscmp(a,L"CONSUME"))||
         (g->phase!=0&&g->phase!=3)||!memcmp(request,g->request,32))return FALSE;
      memcpy(g->request,request,32);g->next_stage=0;g->phase=g->phase==0?1:4;return TRUE;
    }
    wchar_t *end=NULL;unsigned long stage=wcstoul(a,&end,10);
    if(!a[0]||!end||*end||(g->phase!=1&&g->phase!=4)||stage>=12||stage!=g->next_stage||
       memcmp(request,g->request,32))return FALSE;
    ++g->next_stage;return TRUE;
  }
  if(n==4&&(!wcscmp(op,L"EFFECT_OBSERVED")||!wcscmp(op,L"EFFECT_DELIVERY")||!wcscmp(op,L"EFFECT_TAKE_DELIVERED"))){
    BYTE receipt[32];
    if(!decode(a,request,32)||!decode(b,principal,32)||!decode(c,receipt,32)||
       memcmp(request,g->request,32)||memcmp(principal,g->principal,32)||!nx_ordinary_nonzero(receipt))return FALSE;
    if(!wcscmp(op,L"EFFECT_OBSERVED")&&g->phase==5){
      memcpy(g->receipt,receipt,32);g->phase=6;return TRUE;
    }
    if(memcmp(receipt,g->receipt,32))return FALSE;
    if(!wcscmp(op,L"EFFECT_DELIVERY")&&g->phase==6){g->phase=7;return TRUE;}
    if(!wcscmp(op,L"EFFECT_TAKE_DELIVERED")&&g->phase==7){g->phase=8;return TRUE;}
    return FALSE;
  }
  if(n!=3||!decode(a,request,32)||!decode(b,principal,32)||
     memcmp(request,g->request,32)||memcmp(principal,g->principal,32))return FALSE;
  if(!wcscmp(op,L"EFFECT_END")&&g->next_stage==12&&(g->phase==1||g->phase==4)){
    ++g->phase;return TRUE;
  }
  if(!wcscmp(op,L"EFFECT_OBSERVED")&&(g->phase==2||g->phase==5)){
    ++g->phase;return TRUE;
  }
  /* Direct historical LAB ABI only. Protected relay rejects this command. */
  if(!wcscmp(op,L"EFFECT_TAKE")&&g->phase==6&&!nx_ordinary_nonzero(g->receipt)){g->phase=8;return TRUE;}
  return FALSE;
}
static BOOL ordinary(NX_PROTECTED_SUPERVISOR *s,NX_R9_SLOT *g,const wchar_t *line){
  wchar_t op[24],a[65],b[65],c[65],d[65],extra[2];
  int n=swscanf_s(line,L"%23ls %64ls %64ls %64ls %64ls %1ls",op,(unsigned)24,
    a,(unsigned)65,b,(unsigned)65,c,(unsigned)65,d,(unsigned)65,extra,(unsigned)2);
  if(!wcschr(line,L'\n')||!live(s))return FALSE;
  if(n==1&&!wcscmp(op,L"CHECK"))return TRUE;
  if(n>0&&!wcsncmp(op,L"EFFECT_",7))return effect_observe(s,g,line);
  if(g->phase)return FALSE;
  if(n==3||n==5){
    BYTE request[32],principal[32];NX_ORDINARY_TERMINAL terminal={0};
    if(!decode(a,request,32)||!decode(b,principal,32))return FALSE;
    if(!wcscmp(op,L"BEGIN")){
      if(n==5&&!parse_terminal(c,d,&terminal))return FALSE;
      if(!nx_supervisor_begin_rpc(s,&s->ordinary.binding,n==5?&terminal:NULL,request,principal))return FALSE;
      if(n==3){g->original=s->ordinary.fence.held.file;memcpy(g->principal,principal,32);
        memcpy(g->reserve_request,request,32);}
      return TRUE;
    }
    if(n==3&&!wcscmp(op,L"END"))return nx_supervisor_rpc_end(s,request,principal);
  }
  if(n==4&&!wcscmp(op,L"STAGE")){
    wchar_t *end=NULL;unsigned long stage=wcstoul(a,&end,10);BYTE request[32],principal[32];
    return a[0]&&end&&!*end&&stage<NX_R5_STAGE_COUNT&&decode(b,request,32)&&decode(c,principal,32)&&
      nx_supervisor_rpc_stage(s,stage,request,principal);
  }
  if(n==1&&!wcscmp(op,L"OBSERVED")){
    const NX_ORDINARY_TERMINAL *t=s->ordinary.phase==NX_ORDINARY_SETTLE_SENT?&s->ordinary.terminal:NULL;
    return nx_r5_observed_verified(&s->r5,&s->ordinary,&s->ordinary.binding,t);
  }
  return FALSE;
}
static BOOL history_live(NX_PROTECTED_SUPERVISOR *s){
  NX_R6_HISTORY_ARCHIVE *h=&s->history;
  return s->mode==NX_SUPERVISOR_HISTORICAL&&
    nx_supervisor_enrollment_live(&s->enrollment,&h->history.fence.held)&&
    nx_supervisor_protected_file_acl(h->archive.file)&&
    nx_r6_archive_live(h,&h->history.binding)&&
    nx_v6_recheck_local_writer_fence(&h->history.fence);
}
static BOOL historical(NX_PROTECTED_SUPERVISOR *s,const wchar_t *line,BOOL *observed){
  wchar_t op[24],a[65],b[65],c[65],extra[2];
  int n=swscanf_s(line,L"%23ls %64ls %64ls %64ls %1ls",op,(unsigned)24,
    a,(unsigned)65,b,(unsigned)65,c,(unsigned)65,extra,(unsigned)2);
  if(!wcschr(line,L'\n')||!history_live(s)||*observed)return FALSE;
  NX_R6_HISTORY_BINDING binding=s->history.history.binding;
  if(n==1&&!wcscmp(op,L"CHECK"))return TRUE;
  if(n==1&&!wcscmp(op,L"OBSERVED")&&s->history.history.phase==NX_R6_HISTORY_COMPLETE){
    *observed=TRUE;return TRUE; /* parent independently verifies signed receipt */
  }
  if(n==4&&!wcscmp(op,L"STAGE")){
    wchar_t *end=NULL;unsigned long stage=wcstoul(a,&end,10);
    return a[0]&&end&&!*end&&stage<NX_R6_HISTORY_STAGES&&decode(b,binding.request,32)&&
      decode(c,binding.principal,32)&&nx_supervisor_history_stage(s,stage,&binding);
  }
  if(n==3&&!wcscmp(op,L"END")&&decode(a,binding.request,32)&&decode(b,binding.principal,32))
    return nx_supervisor_history_end(s,&binding);
  return FALSE;
}
/* Private installer composition, no effect executor. Hold the exact 13
 * approved artifacts in the SAME worker as the enrolled descriptor. Never
 * reopen from an HTTP request or turn the local slot into a product permit. */
typedef struct NX_R9_INSTALLER_FILES {
  NX_HELD_FILE held[NX_INSTALLER_RELEASE_FILES];
  NX_HELD_FILE *refs[NX_INSTALLER_RELEASE_FILES];
  NX_INSTALLER_RELEASE_CUSTODY custody;
  NX_INSTALLER_ORIGINAL_INTENT intent;
  HANDLE descriptor;
} NX_R9_INSTALLER_FILES;
static void installer_files_close(NX_R9_INSTALLER_FILES *i){
  for(DWORD n=0;n<NX_INSTALLER_RELEASE_FILES;n++)nx_v6_close_file(&i->held[n]);
}
static BOOL installer_files_live(NX_R9_INSTALLER_FILES *i,NX_PROTECTED_SUPERVISOR *s){
  return live(s)&&s->role==NX_SUPERVISOR_MANUAL&&
    i->descriptor==s->ordinary.fence.held.file&&
    nx_installer_release_live(&i->custody,FALSE)&&
    nx_installer_original_match(&i->custody,&i->intent,s->ordinary.binding.operation_nonce,s->ordinary.binding.intent)&&
    !memcmp(i->intent.registration,s->enrollment.registration_sha256,32);
}
static BOOL installer_files_open(NX_R9_INSTALLER_FILES *i,NX_PROTECTED_SUPERVISOR *s,wchar_t **argv){
  if(s->role!=NX_SUPERVISOR_MANUAL||wcslen(argv[11])!=1||argv[11][0]<L'1'||argv[11][0]>L'3'||wcslen(argv[12])!=36)return FALSE;
  i->intent.action=(BYTE)(argv[11][0]-L'0');
  for(size_t n=0;n<36;n++){if(argv[12][n]>127)return FALSE;i->intent.attempt_id[n]=(char)argv[12][n];}
  memcpy(i->intent.nonce,s->ordinary.binding.operation_nonce,32);
  memcpy(i->intent.registration,s->enrollment.registration_sha256,32);
  if(!decode(argv[13],i->intent.file_identity,32)||!decode(argv[14],i->intent.ledger_evidence,32)||
     !decode(argv[15],i->intent.policy,32)||!decode(argv[16],i->intent.release_set,32))return FALSE;
  for(DWORD n=0;n<NX_INSTALLER_RELEASE_FILES;n++){
    BYTE sha[32];if(!decode(argv[18+n*2],sha,32)||!nx_ordinary_nonzero(sha)||
      !nx_v6_hold_file(argv[17+n*2],sha,&i->held[n]))return FALSE;
    i->refs[n]=&i->held[n];
  }
  i->descriptor=s->ordinary.fence.held.file;
  return nx_installer_release_attach(&i->custody,i->refs)&&installer_files_live(i,s);
}
/* Fresh rollback-only session. The same descriptor stays held, but no
 * ordinary reservation/ticket can initialize or consume this slot. The
 * protected parent authenticates the separate provider response and exact
 * delivery. The durable rollback tombstone remains the provider's authority. */
typedef struct NX_R9_ROLLBACK_SLOT {
  DWORD phase,next;
  BOOL settlement;
  HANDLE descriptor;
  BYTE principal[32],request[32],receipt[32];
} NX_R9_ROLLBACK_SLOT;
static BOOL rollback_observe(NX_PROTECTED_SUPERVISOR *s,NX_R9_ROLLBACK_SLOT *g,const wchar_t *line){
  wchar_t op[32],a[65],b[65],c[65],extra[2];
  int n=swscanf_s(line,L"%31ls %64ls %64ls %64ls %1ls",op,(unsigned)32,
    a,(unsigned)65,b,(unsigned)65,c,(unsigned)65,extra,(unsigned)2);
  BYTE request[32],principal[32],receipt[32];
  if(!wcschr(line,L'\n')||!live(s)||s->role!=NX_SUPERVISOR_MANUAL||
     s->ordinary.phase!=NX_ORDINARY_HELD||g->descriptor!=s->ordinary.fence.held.file)return FALSE;
  if(n==1&&!wcscmp(op,L"CHECK"))return TRUE;
  if(n==3&&!wcscmp(op,g->settlement?L"ROLLBACK_SETTLE_BEGIN":L"ROLLBACK_BEGIN")&&g->phase==0){
    if(!decode(a,request,32)||!decode(b,principal,32)||!nx_ordinary_nonzero(request)||
       !nx_ordinary_nonzero(principal))return FALSE;
    memcpy(g->request,request,32);memcpy(g->principal,principal,32);g->phase=1;return TRUE;
  }
  if(n==4&&!wcscmp(op,g->settlement?L"ROLLBACK_SETTLE_STAGE":L"ROLLBACK_STAGE")&&g->phase==1){
    wchar_t *end=NULL;unsigned long stage=wcstoul(a,&end,10);
    if(!a[0]||!end||*end||stage!=g->next||stage>=(g->settlement?10UL:12UL)||
       !decode(b,request,32)||!decode(c,principal,32)||
       memcmp(request,g->request,32)||memcmp(principal,g->principal,32))return FALSE;
    ++g->next;return TRUE;
  }
  if((n!=3&&n!=4)||!decode(a,request,32)||!decode(b,principal,32)||
     memcmp(request,g->request,32)||memcmp(principal,g->principal,32))return FALSE;
  if(n==3&&!wcscmp(op,g->settlement?L"ROLLBACK_SETTLE_END":L"ROLLBACK_END")&&g->phase==1&&g->next==(g->settlement?10UL:12UL)){g->phase=2;return TRUE;}
  if(n!=4||!decode(c,receipt,32)||!nx_ordinary_nonzero(receipt))return FALSE;
  if(g->settlement){
    if(!wcscmp(op,L"ROLLBACK_SETTLE_OBSERVED")&&g->phase==2){memcpy(g->receipt,receipt,32);g->phase=6;return TRUE;}
    return FALSE; /* no delivery, TAKE, or forward commands in settlement */
  }
  if(!wcscmp(op,L"ROLLBACK_OBSERVED")&&g->phase==2){memcpy(g->receipt,receipt,32);g->phase=3;return TRUE;}
  if(memcmp(receipt,g->receipt,32))return FALSE;
  if(!wcscmp(op,L"ROLLBACK_DELIVERY")&&g->phase==3){g->phase=4;return TRUE;}
  if(!wcscmp(op,L"ROLLBACK_TAKE_DELIVERED")&&g->phase==4){g->phase=5;return TRUE;}
  return FALSE;
}

int wmain(int argc,wchar_t **argv){
  if(!pipe_io()||argc<2)return 64;
  BOOL history=argc==20&&!wcscmp(argv[1],L"--historical");
  BOOL installer=argc==43&&!wcscmp(argv[1],L"--ordinary-installer");
  BOOL rollback_settle=argc==11&&!wcscmp(argv[1],L"--installer-rollback-settle");
  BOOL rollback=rollback_settle||(argc==11&&!wcscmp(argv[1],L"--installer-rollback"));
  if(!history&&!installer&&!rollback&&(argc!=11||wcscmp(argv[1],L"--ordinary")))return 64;
  wchar_t *end=NULL;unsigned long role=wcstoul(argv[2],&end,10);
  if(!argv[2][0]||!end||*end||role<1||role>6)return 64;
  if(rollback&&role!=NX_SUPERVISOR_MANUAL)return 64;
  NX_SUPERVISOR_ENROLLED_FILE e={0};NX_ORDINARY_BINDING b={0};
  if(!decode(argv[4],e.descriptor_sha256,32)||!volume(argv[5],&e.id.VolumeSerialNumber)||
     !decode(argv[6],e.id.FileId.Identifier,16)||!decode(argv[7],e.registration_sha256,32)||
     !decode(argv[8],b.scope,32)||!decode(argv[9],b.operation_nonce,32)||!decode(argv[10],b.intent,32))return 64;
  NX_PROTECTED_SUPERVISOR s={0};
  if(history){
    NX_R6_HISTORY_BINDING h={0};FILE_ID_INFO archive_id={0};
    memcpy(h.scope,b.scope,32);memcpy(h.operation_nonce,b.operation_nonce,32);
    memcpy(h.intent,b.intent,32);memcpy(h.registration,e.registration_sha256,32);
    if(!decode(argv[11],h.reservation,32)||!decode(argv[12],h.file_identity,32)||
       !decode(argv[13],h.terminal_archive,32)||!decode(argv[14],h.request,32)||
       !decode(argv[15],h.principal,32)||!volume(argv[17],&archive_id.VolumeSerialNumber)||
       !decode(argv[18],archive_id.FileId.Identifier,16))return 64;
    if(!wcscmp(argv[19],L"NO_EFFECT"))h.outcome=1;
    else if(!wcscmp(argv[19],L"APPLIED"))h.outcome=2;
    else return 64;
    if(!nx_supervisor_open_history(&s,(NX_SUPERVISOR_WRITER)role,argv[3],&e,argv[16],&archive_id,&h))return 65;
  }else if(!nx_supervisor_open_ordinary(&s,(NX_SUPERVISOR_WRITER)role,argv[3],&e,&b))return 65;
  NX_R9_INSTALLER_FILES installer_files={0};
  if(installer&&!installer_files_open(&installer_files,&s,argv)){
    nx_supervisor_fail(&s);nx_supervisor_close(&s);installer_files_close(&installer_files);return 65;
  }
  BOOL observed=FALSE;NX_R9_SLOT effect={0};NX_R9_ROLLBACK_SLOT rb={0};
  if(rollback){rb.descriptor=s.ordinary.fence.held.file;rb.settlement=rollback_settle;}
  reply("HELD_STATUS_ONLY");
  wchar_t line[384];
  while(fgetws(line,384,stdin)){
    if(!wcscmp(line,L"CLOSE\n")){
      BOOL settled=history?observed&&history_live(&s):rollback_settle?(rb.phase==6&&live(&s)):s.ordinary.phase==NX_ORDINARY_SETTLED;
      if(installer&&!installer_files_live(&installer_files,&s))settled=FALSE;
      nx_supervisor_close(&s);installer_files_close(&installer_files);reply(settled?"CLOSED_SETTLED_STATUS_ONLY":"CLOSED_UNKNOWN");return 0;
    }
    if((installer&&!installer_files_live(&installer_files,&s))||
       !(history?historical(&s,line,&observed):rollback?rollback_observe(&s,&rb,line):ordinary(&s,&effect,line))||
       (installer&&!installer_files_live(&installer_files,&s))){
      nx_supervisor_fail(&s);nx_supervisor_close(&s);installer_files_close(&installer_files);reply("DENIED_UNKNOWN");return 66;
    }
    reply("MATCHED_STATUS_ONLY");
  }
  nx_supervisor_close(&s);installer_files_close(&installer_files);return 67;
}
