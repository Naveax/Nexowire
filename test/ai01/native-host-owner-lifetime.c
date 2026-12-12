/* Real MSVC-linkable negative tests for private native host owner.
 * No service installation, signed issuer, worker launch or remote effects.
 */
#define NX_HOST_UNIT_TEST 1
#include "../../native/windows-protected-supervisor-host.c"
#include <stdio.h>

static int checks=0;
static int check(BOOL ok,const char *name){
  if(!ok){fprintf(stderr,"NX_HOST_FAIL %s\n",name);return 0;}
  printf("NX_HOST_PASS %s\n",name);checks++;return 1;
}
static BOOL test_terminal(void *ctx,const BYTE operation[32],const BYTE signed_sha[32]){
  const BYTE *expected=(const BYTE*)ctx;
  return operation[0]==0xa5&&signed_sha[0]==expected[0];
}
/* Actual disposable NTFS HANDLE chain; no production image, signer, or
 * provider is supplied and no process is launched. */
static BOOL test_retained_path_chain(void){
  wchar_t tmp[PATH_CAP]={0},created[PATH_CAP]={0},actual[PATH_CAP+4]={0},wrong[PATH_CAP]={0};
  NX_HELD_FILE held={0};
  HANDLE f=INVALID_HANDLE_VALUE;
  const BYTE bytes[]={0x4e,0x58,0x30,0x34};
  BYTE digest[32]={0};DWORD written=0;BOOL ok=FALSE;
  DWORD n=GetTempPathW(PATH_CAP,tmp);
  if(!n||n>=PATH_CAP||!GetTempFileNameW(tmp,L"n4p",0,created))goto done;
  f=CreateFileW(created,GENERIC_READ|GENERIC_WRITE,0,NULL,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,NULL);
  if(f==INVALID_HANDLE_VALUE||!WriteFile(f,bytes,sizeof(bytes),&written,NULL)||
     written!=sizeof(bytes)||
     !nx_scm_held_path(f,actual,(DWORD)(sizeof(actual)/sizeof(actual[0])))||
     !nx_installer_sha256(bytes,(DWORD)sizeof(bytes),digest))goto done;
  CloseHandle(f);f=INVALID_HANDLE_VALUE;
  if(!nx_v6_hold_file(actual+4,digest,&held)||held.ancestor_count<2||
     wcscpy_s(wrong,PATH_CAP,actual+4)||wcscat_s(wrong,PATH_CAP,L".wrong"))goto done;
  if(!check(nx_host_path_chain_live(&held,actual+4),"actual_held_file_and_ancestor_chain_match"))goto done;
  if(!check(!nx_host_path_chain_live(&held,wrong),"expected_file_path_mismatch_denied"))goto done;
  NX_HELD_FILE altered=held;
  altered.ancestor_count--;
  if(!check(!nx_host_path_chain_live(&altered,actual+4),"truncated_ancestor_chain_denied"))goto done;
  altered=held;
  HANDLE first=altered.ancestors[0];
  altered.ancestors[0]=altered.ancestors[1];altered.ancestors[1]=first;
  if(!check(!nx_host_path_chain_live(&altered,actual+4),"reordered_actual_ancestor_handles_denied"))goto done;
  ok=TRUE;
done:
  if(f!=INVALID_HANDLE_VALUE)CloseHandle(f);
  nx_v6_close_file(&held);
  if(created[0]&&!DeleteFileW(created))ok=FALSE;
  return ok;
}
typedef struct NX_TEST_CALLBACK_STATE {NX_HOST_OWNER *owner;BOOL reentry_denied,drift;} NX_TEST_CALLBACK_STATE;
static BOOL test_callback_state(void *opaque,const BYTE op[32],const BYTE signed_sha[32]){
  NX_TEST_CALLBACK_STATE *v=(NX_TEST_CALLBACK_STATE*)opaque;
  NX_HOST_OWNER *slot=v->owner;
  v->reentry_denied=!nx_host_owner_cancel_unarmed(&slot)&&slot==v->owner;
  if(v->drift)v->owner->phase=NX_HOST_ADMITTED;
  return op[0]==0xa5&&signed_sha[0]==0x71;
}
int wmain(void){
  NX_HOST_OWNER *owner=nx_host_owner_create();
  BYTE op[32]={0},terminal[32]={0},sha[32]={0};
  NX_HOST_AUTHORITY_V1 authority={0};
  HANDLE writer=GetCurrentProcess(),proc=GetCurrentProcess(),job=GetCurrentProcess();
  FILE_ID_INFO id={0};
  if(!check(owner!=NULL&&nx_host_address_live(owner),"address_stable_heap_owner"))return 1;
  if(!check(!nx_host_owner_prestart(owner,NULL,NULL,NULL)&&owner->phase==NX_HOST_EMPTY,
      "unsigned_prestart_denied"))return 2;
  if(!check(!nx_host_dispatch_ordinary(owner,NX_SUPERVISOR_MANUAL,NULL,NULL,NULL,op),
      "untrusted_dispatch_denied"))return 3;
  if(!check(!nx_host_receipt_writer_adopt(owner,&writer,&id,7,sha)&&
      writer==GetCurrentProcess(),"original_writer_not_stolen"))return 4;
  if(!check(!nx_host_transfer_stage_adopt(owner,&proc,&job,NULL,&id,&id,7,1,1,NULL,op)&&
      proc==GetCurrentProcess()&&job==GetCurrentProcess(),"original_node_handles_not_stolen"))return 5;
  if(!check(!nx_host_terminal_retire(owner,terminal)&&
      !nx_host_owner_release_terminal(&owner),"no_authority_no_retirement"))return 6;
  if(!check(nx_host_owner_cancel_unarmed(&owner)&&owner==NULL,
      "unarmed_owner_explicit_release"))return 7;

  owner=nx_host_owner_create();
  if(!owner)return 8;
  if(!check(!nx_host_transfer_stage_finish(owner,sha),
      "unbound_stage_finish_denied"))return 19;
  NX_HOST_OWNER *deferred_owner=owner;
  if(!check(!nx_host_defer(owner)&&!nx_host_owner_cancel_unarmed(&owner)&&
      owner==deferred_owner,"deferred_unarmed_cleanup_denied"))return 20;
  /* This deferred fixture also remains address-stable. */
  owner=nx_host_owner_create();
  if(!owner)return 8;
  NX_HOST_OWNER *identity=owner;
  owner->worker.observer_cleanup_pending=TRUE;owner->worker_touched=TRUE;
  if(!check(!nx_worker_launch_close(&owner->worker)&&
      !nx_host_owner_cancel_unarmed(&owner)&&owner==identity,
      "deferred_cleanup_keeps_original_address"))return 9;
  if(!check(!nx_host_owner_release_terminal(&owner)&&owner==identity,
      "observer_pending_no_destroy_reuse"))return 10;
  /* Intentionally retain this quarantined fixture through process teardown. */

  owner=nx_host_owner_create();
  if(!owner)return 11;
  identity=owner;owner->worker_touched=TRUE;
  owner->worker.retirement_quarantined=TRUE;
  if(!check(!nx_host_owner_cancel_unarmed(&owner)&&owner==identity,
      "retirement_quarantine_no_unarmed_free"))return 12;
  /* Retained on purpose, no fabricated drain. */

  owner=nx_host_owner_create();
  if(!owner)return 21;
  op[0]=0xa5;terminal[0]=0x71;
  authority.abi=NX_HOST_AUTHORITY_ABI;authority.size=sizeof(authority);authority.terminal=test_terminal;
  owner->authority=&authority;owner->authority_opaque=terminal;
  owner->phase=NX_HOST_LAUNCHED;owner->worker_touched=TRUE;
  owner->worker.observer_cleanup_pending=TRUE;
  memcpy(owner->operation_sha,op,32);
  identity=owner;
  if(!check(!nx_host_terminal_retire(owner,terminal)&&
      owner==identity&&owner->phase==NX_HOST_DEFERRED&&
      !nx_host_owner_release_terminal(&owner),
      "host_checks_worker_close_failure_and_retains_owner"))return 22;
  /* The deliberately deferred original worker context is not freed. */

  owner=nx_host_owner_create();
  if(!owner)return 13;
  op[0]=0xa5;terminal[0]=0x71;sha[0]=0x72;
  owner->phase=NX_HOST_LAUNCHED;
  memcpy(owner->operation_sha,op,32);
  authority.abi=NX_HOST_AUTHORITY_ABI;authority.size=sizeof(authority);authority.terminal=test_terminal;
  owner->authority=&authority;owner->authority_opaque=terminal;
  if(!check(!nx_host_terminal_retire(owner,sha)&&owner->phase==NX_HOST_DEFERRED,
      "terminal_mismatch_deferred"))return 14;
  if(!check(!nx_host_owner_release_terminal(&owner),
      "deferred_terminal_not_released"))return 15;
  if(!check(nx_host_terminal_retire(owner,terminal)&&owner->phase==NX_HOST_TERMINAL,
      "explicit_terminal_mock_contract"))return 16;
  if(!check(nx_host_owner_release_terminal(&owner)&&owner==NULL,
      "explicit_terminal_releases_clean_owner"))return 17;

  owner=nx_host_owner_create();
  if(!owner)return 23;
  HANDLE held_image_parent=CreateEventW(NULL,FALSE,FALSE,NULL);
  if(!held_image_parent)return 24;
  DWORD flags=0;
  owner->worker.parent_acl=held_image_parent;
  owner->phase=NX_HOST_LAUNCHED;owner->authority=&authority;
  owner->authority_opaque=terminal;
  memcpy(owner->operation_sha,op,32);
  if(!check(nx_host_terminal_retire(owner,terminal)&&
      owner->worker.parent_acl==NULL&&
      !GetHandleInformation(held_image_parent,&flags)&&
      GetLastError()==ERROR_INVALID_HANDLE,
      "stage_only_terminal_closes_prestart_worker_guard"))return 25;
  if(!check(nx_host_owner_release_terminal(&owner)&&owner==NULL,
      "stage_only_terminal_frees_after_checked_close"))return 26;

  owner=nx_host_owner_create();
  if(!owner)return 27;
  owner->phase=NX_HOST_ADMITTED;
  BYTE first[32]={0xa1},different[32]={0xa2},zero[32]={0};
  if(!check(!nx_host_operation_match(owner,zero)&&
      !nx_host_bind_operation(owner,zero),"zero_operation_rejected"))return 28;
  if(!check(nx_host_bind_operation(owner,first)&&
      nx_host_operation_match(owner,first),"first_original_operation_bound"))return 29;
  if(!check(nx_host_bind_operation(owner,first)&&
      !memcmp(owner->operation_sha,first,32),"same_operation_join_retains_binding"))return 30;
  if(!check(!nx_host_operation_match(owner,different)&&
      !nx_host_bind_operation(owner,different)&&
      !memcmp(owner->operation_sha,first,32),"different_operation_cannot_replace_terminal_identity"))return 31;
  if(!check(nx_host_owner_cancel_unarmed(&owner)&&owner==NULL,
      "unarmed_binding_fixture_released"))return 32;
  if(!test_retained_path_chain())return 33;
  owner=nx_host_owner_create();
  if(!owner)return 34;
  owner->phase=NX_HOST_LAUNCHED;
  memcpy(owner->operation_sha,op,32);
  NX_TEST_CALLBACK_STATE callback={owner,FALSE,FALSE};
  authority.terminal=test_callback_state;owner->authority=&authority;owner->authority_opaque=&callback;
  if(!check(nx_host_terminal_fence_live(owner,terminal)&&callback.reentry_denied,
      "terminal_callback_cannot_reenter_owner_destruction"))return 35;
  callback.drift=TRUE;
  if(!check(!nx_host_terminal_fence_live(owner,terminal)&&owner->phase==NX_HOST_DEFERRED&&
      owner==callback.owner&&!nx_host_owner_cancel_unarmed(&owner),
      "callback_phase_drift_quarantines_original_owner"))return 36;
  printf("NX_HOST_TOTAL %d\n",checks);
  return checks==30?0:18;
}
