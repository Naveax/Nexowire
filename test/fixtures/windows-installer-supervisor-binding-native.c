/* Test-only composition of the actual AI01 native supervisor + installer
 * intent. No IPC, signed effect permit, mutation or fabricated receipt. */
#include "../../native/windows-scheduled-v6-custody.c"
#include "../../native/windows-scheduled-v6-writer-fence.h"
#include "../../native/windows-ordinary-writer-fence-session.h"
#include "../../native/windows-ordinary-writer-r5-boundary.h"
#include "../../native/windows-ordinary-writer-r6-history.h"
#include "../../native/windows-ordinary-writer-r6-archive.h"
#include "../../native/windows-installer-lifecycle-custody.h"
#include "../../native/windows-protected-supervisor.h"
#include "../../native/windows-installer-supervisor-binding.h"
#include <sddl.h>
#include <stdio.h>
static int nibble(wchar_t c){
  if(c>=L'0'&&c<=L'9')return (int)(c-L'0');
  if(c>=L'a'&&c<=L'f')return (int)(c-L'a'+10);
  return -1;
}
static BOOL decode(const wchar_t *p,BYTE out[32]){
  if(wcslen(p)!=64)return FALSE;
  for(size_t i=0;i<32;i++){int a=nibble(p[i*2]),b=nibble(p[i*2+1]);if(a<0||b<0)return FALSE;out[i]=(BYTE)(16*a+b);}return TRUE;
}
static BOOL protected_fixture(const wchar_t *p,NX_SUPERVISOR_ENROLLED_FILE *enrolled){
  PSECURITY_DESCRIPTOR sd=NULL;
  if(!ConvertStringSecurityDescriptorToSecurityDescriptorW(
    L"O:BAG:BAD:P(A;;FA;;;BA)(A;;FA;;;SY)",SDDL_REVISION_1,&sd,NULL))return FALSE;
  SECURITY_ATTRIBUTES sa={sizeof(sa),sd,FALSE};
  HANDLE h=CreateFileW(p,GENERIC_READ|GENERIC_WRITE,0,&sa,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,NULL);
  LocalFree(sd);if(h==INVALID_HANDLE_VALUE)return FALSE;
  const char bytes[]="disposable protected installer descriptor";
  DWORD n=0;
  BOOL ok=WriteFile(h,bytes,(DWORD)sizeof(bytes),&n,NULL)&&n==sizeof(bytes)&&FlushFileBuffers(h)&&
    GetFileInformationByHandleEx(h,FileIdInfo,&enrolled->id,sizeof(enrolled->id))&&
    nx_hash_file(h,enrolled->descriptor_sha256)&&nx_supervisor_protected_file_acl(h);
  CloseHandle(h);return ok;
}
int wmain(int argc,wchar_t **argv){
  if(argc==4&&!wcscmp(argv[1],L"--size")){
    BYTE hash[32];NX_HELD_FILE f={0};if(!decode(argv[3],hash))return 2;
    if(!nx_v6_hold_file(argv[2],hash,&f))return 3;
    BOOL ok=nx_v6_recheck_file(&f);nx_v6_close_file(&f);return ok?0:4;
  }
  if(argc!=47||wcscmp(argv[1],L"--review-lifecycle"))return 2;
  NX_INSTALLER_ORIGINAL_INTENT b={0};
  NX_HELD_FILE files[13]={0};NX_HELD_FILE *refs[13]={0};
  NX_INSTALLER_RELEASE_CUSTODY c={0};
  NX_PROTECTED_SUPERVISOR s={0};
  NX_SUPERVISOR_ENROLLED_FILE enrolled={0},terminal={0};
  NX_ORDINARY_BINDING op={0};NX_R6_HISTORY_BINDING hist={0};
  wchar_t descriptor[4096],archive[4096];BYTE expected[32],actual[32],req[32],principal[32],hash[32];
  int rc=3;
  if(wcslen(argv[38])!=1||argv[38][0]<L'1'||argv[38][0]>L'3'||wcslen(argv[39])!=36)return 2;
  b.action=(BYTE)(argv[38][0]-L'0');
  for(size_t i=0;i<36;i++){if(argv[39][i]>127)return 2;b.attempt_id[i]=(char)argv[39][i];}
  if(!decode(argv[40],b.nonce)||!decode(argv[41],b.registration)||!decode(argv[42],b.file_identity)||
     !decode(argv[43],b.ledger_evidence)||!decode(argv[44],b.policy)||!decode(argv[45],b.release_set)||!decode(argv[46],expected))return 2;
  for(DWORD i=0;i<13;i++){
    const wchar_t *p=i==0?argv[36]:i==1?argv[6]:i==2?argv[11]:argv[16+(i-3)*2];
    const wchar_t *d=i==0?argv[2]:i==1?argv[7]:i==2?argv[12]:argv[17+(i-3)*2];
    if(!decode(d,hash)||!nx_v6_hold_file(p,hash,&files[i]))goto done;refs[i]=&files[i];
  }
  if(!nx_installer_release_attach(&c,refs)||!nx_installer_release_digest(&c,actual)||memcmp(actual,b.release_set,32)||
     !nx_installer_intent_digest(&b,actual)||memcmp(actual,expected,32))goto done;
  puts("PASS installer_cross_language_intent_exact");
  if(swprintf_s(descriptor,4096,L"%ls\\supervisor-descriptor",argv[37])<1||
     swprintf_s(archive,4096,L"%ls\\original-terminal",argv[37])<1||
     !protected_fixture(descriptor,&enrolled)||!protected_fixture(archive,&terminal))goto done;
  memcpy(enrolled.registration_sha256,b.registration,32);
  memset(op.scope,1,32);memcpy(op.operation_nonce,b.nonce,32);memcpy(op.intent,expected,32);
  memset(req,4,32);memset(principal,5,32);
  if(!nx_supervisor_open_ordinary(&s,NX_SUPERVISOR_MANUAL,descriptor,&enrolled,&op)||
     !nx_supervisor_begin_rpc(&s,&op,NULL,req,principal))goto done;
  for(DWORD stage=0;stage<=NX_R5_STAGE_COUNT;stage++)
    if(!nx_installer_supervisor_ordinary(&c,&s,&b,stage,req,principal,FALSE))goto done;
  if(s.ordinary.phase!=NX_ORDINARY_RESERVE_SENT||!c.complete)goto done;
  nx_supervisor_close(&s);if(s.mode!=NX_SUPERVISOR_UNKNOWN)goto done;
  puts("PASS installer_protected_supervisor_ordinary_observation_only");
  SecureZeroMemory(&s,sizeof(s));SecureZeroMemory(&c,sizeof(c));
  if(!nx_installer_release_attach(&c,refs)||!nx_supervisor_open_ordinary(&s,NX_SUPERVISOR_MANUAL,descriptor,&enrolled,&op)||
     !nx_supervisor_begin_rpc(&s,&op,NULL,req,principal)||
     !nx_installer_supervisor_ordinary(&c,&s,&b,0,req,principal,FALSE))goto done;
  NX_INSTALLER_ORIGINAL_INTENT changed=b;changed.ledger_evidence[0]^=1;
  if(nx_installer_supervisor_ordinary(&c,&s,&changed,1,req,principal,FALSE)||
     s.mode!=NX_SUPERVISOR_UNKNOWN||nx_installer_supervisor_ordinary(&c,&s,&b,1,req,principal,FALSE))goto done;
  nx_supervisor_close(&s);puts("PASS installer_changed_original_intent_sticky_unknown");
  SecureZeroMemory(&s,sizeof(s));SecureZeroMemory(&c,sizeof(c));
  memset(&hist,6,sizeof(hist));hist.outcome=1;
  memcpy(hist.operation_nonce,b.nonce,32);memcpy(hist.intent,expected,32);
  memcpy(hist.terminal_archive,terminal.descriptor_sha256,32);
  /* Simulate the different CURRENT registration after recovery enrollment;
   * original registration stays in the original intent, no rebind. */
  enrolled.registration_sha256[0]^=1;memcpy(hist.registration,enrolled.registration_sha256,32);
  if(!nx_installer_release_attach(&c,refs)||
     !nx_supervisor_open_history(&s,NX_SUPERVISOR_MANUAL,descriptor,&enrolled,archive,&terminal.id,&hist))goto done;
  for(DWORD stage=0;stage<=NX_R6_HISTORY_STAGES;stage++)
    if(!nx_installer_supervisor_history(&c,&s,&b,stage,&hist,FALSE))goto done;
  if(s.history.history.phase!=NX_R6_HISTORY_COMPLETE||!c.complete)goto done;
  nx_supervisor_close(&s);puts("PASS installer_historical_original_registration_preserved_status_only");
  SecureZeroMemory(&s,sizeof(s));SecureZeroMemory(&c,sizeof(c));
  if(!nx_installer_release_attach(&c,refs)||
     !nx_supervisor_open_history(&s,NX_SUPERVISOR_MANUAL,descriptor,&enrolled,archive,&terminal.id,&hist))goto done;
  if(nx_installer_supervisor_history(&c,&s,&b,0,&hist,TRUE)||s.mode!=NX_SUPERVISOR_UNKNOWN||
     nx_installer_supervisor_history(&c,&s,&b,0,&hist,FALSE))goto done;
  nx_supervisor_close(&s);puts("PASS installer_protected_supervisor_cancellation_sticky_unknown");
  rc=0;
done:
  nx_supervisor_close(&s);
  for(DWORD i=0;i<13;i++)nx_v6_close_file(&files[i]);
  return rc;
}
