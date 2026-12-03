/* New installer-specific custody composition tests only. No issuer/effect. */
#include "../../native/windows-scheduled-v6-custody.c"
#include "../../native/windows-scheduled-v6-writer-fence.h"
#include "../../native/windows-ordinary-writer-fence-session.h"
#include "../../native/windows-ordinary-writer-r5-boundary.h"
#include "../../native/windows-ordinary-writer-r6-history.h"
#include "../../native/windows-ordinary-writer-r6-archive.h"
#include "../../native/windows-installer-lifecycle-custody.h"
#include <stdio.h>
static int nibble(wchar_t c){
  if(c>=L'0'&&c<=L'9')return (int)(c-L'0');
  if(c>=L'a'&&c<=L'f')return (int)(c-L'a')+10;
  return -1;
}
static BOOL decode(const wchar_t *s,BYTE *p){
  if(wcslen(s)!=64)return FALSE;
  for(size_t i=0;i<32;i++){int a=nibble(s[2*i]),b=nibble(s[2*i+1]);if(a<0||b<0)return FALSE;p[i]=(BYTE)(16*a+b);}return TRUE;
}
static BOOL get_id(const wchar_t *p,const BYTE sha[32],FILE_ID_INFO *id){
  NX_HELD_FILE f={0};if(!nx_v6_hold_file(p,sha,&f))return FALSE;
  *id=f.id;nx_v6_close_file(&f);return TRUE;
}
static BOOL join(wchar_t *dest,const wchar_t *root,const wchar_t *name){
  return swprintf_s(dest,4096,L"%ls\\%ls",root,name)>0;
}
int wmain(int argc,wchar_t **argv){
  if(argc!=3)return 2;
  BYTE digest[32]={0};if(!decode(argv[2],digest))return 2;
  NX_HELD_FILE files[NX_INSTALLER_RELEASE_FILES]={0};
  NX_HELD_FILE *refs[NX_INSTALLER_RELEASE_FILES]={0};
  NX_INSTALLER_RELEASE_CUSTODY c={0};
  NX_ORDINARY_SESSION s={0};NX_R5_WRITER_BOUNDARY g={0};NX_R6_HISTORY_ARCHIVE a={0};
  NX_ORDINARY_BINDING op={0};NX_R6_HISTORY_BINDING hist={0};
  FILE_ID_INFO did={0},aid={0};
  wchar_t descriptor[4096],archive[4096],p[4096],name[32];
  BYTE request[32],principal[32];memset(request,11,32);memset(principal,12,32);
  memset(&op,1,sizeof(op));
  memset(&hist,2,sizeof(hist));hist.outcome=1;memcpy(hist.terminal_archive,digest,32);
  int rc=3;
  if(!join(descriptor,argv[1],L"descriptor")||!join(archive,argv[1],L"terminal")||
     !get_id(descriptor,digest,&did)||!get_id(archive,digest,&aid))goto done;
  for(DWORD i=0;i<NX_INSTALLER_RELEASE_FILES;i++){
    if(swprintf_s(name,32,L"file-%lu",(unsigned long)i)<1||!join(p,argv[1],name)||!nx_v6_hold_file(p,digest,&files[i]))goto done;
    refs[i]=&files[i];
  }
  /* Ordinary reservation: the actual R5 stage adapter observes custody,
   * never fabricates a signed response or an effect acknowledgement. */
  if(!nx_installer_release_attach(&c,refs)||!nx_ordinary_begin(&s,descriptor,digest,&did,&op)||
     !nx_ordinary_sent(&s,&op,NULL)||!nx_r5_begin(&g,&s,request,principal))goto done;
  for(DWORD stage=0;stage<NX_R5_STAGE_COUNT;stage++)if(!nx_installer_ordinary_stage(&c,&g,&s,stage,request,principal,FALSE))goto done;
  if(!nx_installer_ordinary_end(&c,&g,&s,request,principal,FALSE)||s.phase!=NX_ORDINARY_RESERVE_SENT)goto done;
  puts("PASS installer_r5_all_stages_status_only");nx_ordinary_close(&s);
  /* R6 original terminal archive held through AFTER_RELEASE, not a
   * substitute for the signed complete rollback distribution archive. */
  SecureZeroMemory(&c,sizeof(c));
  if(!nx_installer_release_attach(&c,refs)||!nx_r6_archive_begin(&a,descriptor,digest,&did,archive,&aid,&hist))goto done;
  for(DWORD stage=0;stage<NX_R6_HISTORY_STAGES;stage++)if(!nx_installer_history_stage(&c,&a,stage,&hist,FALSE))goto done;
  if(!nx_installer_history_end(&c,&a,&hist,FALSE)||a.history.phase!=NX_R6_HISTORY_COMPLETE)goto done;
  puts("PASS installer_r6_original_archive_all_stages_status_only");nx_r6_archive_close(&a);
  SecureZeroMemory(&c,sizeof(c));SecureZeroMemory(&a,sizeof(a));
  if(!nx_installer_release_attach(&c,refs)||!nx_r6_archive_begin(&a,descriptor,digest,&did,archive,&aid,&hist)||
     !nx_installer_history_stage(&c,&a,0,&hist,FALSE))goto done;
  nx_v6_close_file(&a.archive); /* fixture-only loss */
  if(nx_installer_history_stage(&c,&a,1,&hist,FALSE)||a.history.phase!=NX_R6_HISTORY_UNKNOWN||
     nx_installer_history_stage(&c,&a,1,&hist,FALSE))goto done;
  puts("PASS installer_r6_lost_terminal_archive_sticky_unknown");nx_r6_archive_close(&a);
  SecureZeroMemory(&c,sizeof(c));SecureZeroMemory(&a,sizeof(a));
  if(!nx_installer_release_attach(&c,refs)||!nx_r6_archive_begin(&a,descriptor,digest,&did,archive,&aid,&hist))goto done;
  if(nx_installer_history_stage(&c,&a,0,&hist,TRUE)||a.history.phase!=NX_R6_HISTORY_UNKNOWN||
     nx_installer_history_stage(&c,&a,0,&hist,FALSE))goto done;
  puts("PASS installer_r6_cancel_sticky_unknown");nx_r6_archive_close(&a);
  SecureZeroMemory(&c,sizeof(c));SecureZeroMemory(&s,sizeof(s));SecureZeroMemory(&g,sizeof(g));
  if(!nx_installer_release_attach(&c,refs)||!nx_ordinary_begin(&s,descriptor,digest,&did,&op)||
     !nx_ordinary_sent(&s,&op,NULL)||!nx_r5_begin(&g,&s,request,principal))goto done;
  if(!nx_installer_ordinary_stage(&c,&g,&s,0,request,principal,FALSE))goto done;
  NX_ORDINARY_SESSION alias_s=s;NX_R5_WRITER_BOUNDARY alias_g=g;alias_g.session=&alias_s;
  if(nx_installer_ordinary_stage(&c,&alias_g,&alias_s,1,request,principal,FALSE)||s.phase!=NX_ORDINARY_UNKNOWN||
     alias_s.phase!=NX_ORDINARY_UNKNOWN||nx_installer_ordinary_stage(&c,&g,&s,1,request,principal,FALSE))goto done;
  puts("PASS installer_r5_context_substitution_sticky_unknown");nx_ordinary_close(&s);
  /* Alias copies borrow handles; only original owning context closes them. */
  SecureZeroMemory(&c,sizeof(c));SecureZeroMemory(&a,sizeof(a));
  if(!nx_installer_release_attach(&c,refs)||!nx_r6_archive_begin(&a,descriptor,digest,&did,archive,&aid,&hist)||
     !nx_installer_history_stage(&c,&a,0,&hist,FALSE))goto done;
  NX_R6_HISTORY_ARCHIVE alias_a=a;
  if(nx_installer_history_stage(&c,&alias_a,1,&hist,FALSE)||a.history.phase!=NX_R6_HISTORY_UNKNOWN||
     alias_a.history.phase!=NX_R6_HISTORY_UNKNOWN||nx_installer_history_stage(&c,&a,1,&hist,FALSE))goto done;
  puts("PASS installer_r6_context_substitution_sticky_unknown");nx_r6_archive_close(&a);
  SecureZeroMemory(&c,sizeof(c));SecureZeroMemory(&s,sizeof(s));SecureZeroMemory(&g,sizeof(g));
  if(!nx_installer_release_attach(&c,refs)||!nx_ordinary_begin(&s,descriptor,digest,&did,&op)||
     !nx_ordinary_sent(&s,&op,NULL)||!nx_r5_begin(&g,&s,request,principal))goto done;
  nx_v6_close_file(&files[12]); /* fixture-only loss of signed inventory */
  if(nx_installer_ordinary_stage(&c,&g,&s,0,request,principal,FALSE)||s.phase!=NX_ORDINARY_UNKNOWN||
     nx_installer_ordinary_stage(&c,&g,&s,0,request,principal,FALSE))goto done;
  puts("PASS installer_r5_lost_release_inventory_sticky_unknown");nx_ordinary_close(&s);
  rc=0;
done:
  nx_r6_archive_close(&a);nx_ordinary_close(&s);
  for(DWORD i=0;i<NX_INSTALLER_RELEASE_FILES;i++)nx_v6_close_file(&files[i]);
  return rc;
}
