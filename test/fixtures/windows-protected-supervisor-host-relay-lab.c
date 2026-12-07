/* Acceptance only. Real Windows launcher/Job/pipe and held installer
 * artifacts. Unsigned exact CI worker admitted ONLY in this test TU after
 * hash/ACL/identity checks; never an alternative production signer or host.
 */
#define wmain nx_installer_review_entry_not_called
#include "windows-native-installer.c"
#undef wmain
#include "windows-recovery-precise-clock-load-custody.h"
#include "../../native/windows-protected-supervisor-worker-launch.h"
static BOOL lab_decode(const wchar_t *s,BYTE b[32]){
  if(!hex_pin(s,64))return FALSE;
  for(size_t i=0;i<32;++i){
    wchar_t a=s[2*i],z=s[2*i+1];
    b[i]=(BYTE)(((a<=L'9'?a-L'0':a-L'a'+10)<<4)|(z<=L'9'?z-L'0':z-L'a'+10));
  }
  return TRUE;
}
static BOOL lab_image(NX_WORKER_LAUNCH *s,const wchar_t *path,const BYTE hash[32]){
  wchar_t dir[PATH_CAP];
  if(!plain_path(path)||wcscpy_s(s->path,PATH_CAP,path)||wcscpy_s(dir,PATH_CAP,path))return FALSE;
  wchar_t *slash=wcsrchr(dir,L'\\');if(!slash||slash<=dir+2)return FALSE;*slash=0;
  if(!nx_v6_hold_file(path,hash,&s->image))return FALSE;
  s->parent_acl=CreateFileW(dir,READ_CONTROL|FILE_LIST_DIRECTORY|FILE_READ_ATTRIBUTES,
     FILE_SHARE_READ|FILE_SHARE_WRITE,NULL,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,NULL);
  if(!nx_noninheritable(s->parent_acl)||!nx_no_reparse(s->parent_acl)||
     !GetFileInformationByHandleEx(s->parent_acl,FileIdInfo,&s->parent_id,sizeof(s->parent_id))||
     !nx_worker_image_live(s))return FALSE;
  s->signature_verified=TRUE; /* isolated exact unsigned LAB image, NOT Authenticode */
  return TRUE;
}
int wmain(int argc,wchar_t **argv){
  if(argc!=40&&argc!=45&&argc!=50)return 64;
  deadline=GetTickCount64()+60000;
  NX_WORKER_LAUNCH launch={0};
  NX_HELD_FILE descriptor={0},artifacts[13]={0},ledger={0},archive={0},terminal={0};NX_HELD_FILE *refs[13]={0};
  NX_INSTALLER_RELEASE_CUSTODY release={0};
  NX_INSTALLER_ORIGINAL_INTENT intent={0};NX_ORDINARY_BINDING binding={0};
  NX_SUPERVISOR_ENROLLED_FILE e={0};BYTE image_hash[32],actual[32];
  HANDLE peer=NULL;int rc=65;wchar_t *end=NULL;
  unsigned long parent=wcstoul(argv[13],&end,10);
  if(!parent||!end||*end||!lab_decode(argv[2],image_hash)||!lab_decode(argv[4],e.descriptor_sha256)||
     !lab_decode(argv[5],binding.scope)||!lab_decode(argv[6],binding.operation_nonce)||
     !lab_decode(argv[7],binding.intent)||!lab_decode(argv[8],e.registration_sha256)||
     !lab_decode(argv[10],intent.file_identity)||!lab_decode(argv[11],intent.ledger_evidence)||
     !lab_decode(argv[12],intent.policy)||wcslen(argv[9])!=36)goto done;
  for(size_t i=0;i<36;++i){if(argv[9][i]>127)goto done;intent.attempt_id[i]=(char)argv[9][i];}
  intent.action=2;memcpy(intent.nonce,binding.operation_nonce,32);
  memcpy(intent.registration,e.registration_sha256,32);
  for(DWORD i=0;i<13;++i){
    BYTE hash[32];if(!lab_decode(argv[15+2*i],hash)||!nx_v6_hold_file(argv[14+2*i],hash,&artifacts[i]))goto done;
    refs[i]=&artifacts[i];
  }
  if(!nx_installer_release_attach(&release,refs)||!nx_installer_release_digest(&release,intent.release_set)||
     !nx_installer_intent_digest(&intent,actual)||memcmp(actual,binding.intent,32)||
     !nx_worker_attach_installer(&launch,&release,&intent,&binding)||
     !nx_v6_hold_file(argv[3],e.descriptor_sha256,&descriptor))goto done;
  e.id=descriptor.id;nx_v6_close_file(&descriptor);
  if(argc==45||argc==50){BYTE ld[32],ad[32],fd[32];
    if(!lab_decode(argv[41],ld)||!lab_decode(argv[43],ad)||!lab_decode(argv[44],fd)||
       !nx_v6_hold_file(argv[40],ld,&ledger)||!nx_v6_hold_file(argv[42],ad,&archive)||
       !nx_worker_attach_rollback(&launch,&ledger,&archive,fd))goto done;
  }
  if(argc==50){BYTE td[32],cd[32],sd[32];
    NX_ORDINARY_OUTCOME outcome=0;
    if(!wcscmp(argv[49],L"APPLIED"))outcome=NX_ORDINARY_APPLIED;
    else if(!wcscmp(argv[49],L"NO_EFFECT"))outcome=NX_ORDINARY_NO_EFFECT;
    if(!outcome||!lab_decode(argv[46],td)||!lab_decode(argv[47],cd)||!lab_decode(argv[48],sd)||
       !nx_v6_hold_file(argv[45],td,&terminal)||
       !nx_worker_attach_rollback_settlement(&launch,&terminal,cd,sd,outcome))goto done;
  }
  if(!lab_image(&launch,argv[1],image_hash)||
     !nx_worker_start_ordinary(&launch,NX_SUPERVISOR_MANUAL,argv[3],&e,&binding))goto done;
  peer=OpenProcess(SYNCHRONIZE|PROCESS_QUERY_LIMITED_INFORMATION,FALSE,(DWORD)parent);
  HANDLE in=GetStdHandle(STD_INPUT_HANDLE),out=GetStdHandle(STD_OUTPUT_HANDLE);
  if(!peer||!SetHandleInformation(in,HANDLE_FLAG_INHERIT,0)||!SetHandleInformation(out,HANDLE_FLAG_INHERIT,0))goto done;
  fputs("NX_HOST_LAB thirteen_original_handles_attached_to_live_worker\n",stderr);fflush(stderr);
  (void)nx_worker_serve_relay(&launch,in,out,peer);
  /* Owner abort closes the worker Job. No authority or effect success. */
  rc=0;
done:
  nx_worker_launch_close(&launch);nx_v6_close_file(&descriptor);nx_v6_close_file(&ledger);nx_v6_close_file(&archive);nx_v6_close_file(&terminal);
  for(DWORD i=0;i<13;++i)nx_v6_close_file(&artifacts[i]);
  if(peer)CloseHandle(peer);
  return rc;
}
