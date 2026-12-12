/* AI01 delta-only disposable Windows kernel tests. The authority fixture
 * is ONLY a test seam. No production SCM, signer, operator or effect grant. */
#define NX_HOST_UNIT_TEST 1
#include "../../native/windows-protected-supervisor-host.c"
#include <stdio.h>
static int checks=0;
static int check(BOOL ok,const char *name){
  if(!ok){fprintf(stderr,"NX_HOST_BIND_FAIL %s\n",name);return 0;}
  printf("NX_HOST_BIND_PASS %s\n",name);checks++;return 1;
}
typedef struct TEST_FENCE {BOOL allowed;DWORD calls;} TEST_FENCE;
static BOOL test_terminal(void *opaque,const BYTE op[32],const BYTE terminal[32]){
  TEST_FENCE *f=(TEST_FENCE*)opaque;f->calls++;
  return f->allowed&&op[0]==0x31&&terminal[0]==0x71;
}
#define CHECK(condition,name) do{if(!check((condition),(name)))goto done;}while(0)
int wmain(int argc,wchar_t **argv){
  (void)argc;(void)argv;
  int result=1;
  NX_HOST_OWNER *o=NULL,*stage_owner=NULL;
  NX_HOST_OWNER *copy=NULL;
  NX_HOST_AUTHORITY_V1 authority={0};
  TEST_FENCE fence={TRUE,0};
  BYTE op[32]={0x31},other[32]={0x32},terminal[32]={0x71};
  FILE_ID_INFO id={0},other_id={0};
  HANDLE file=NULL,reopened=NULL,guard=NULL,job=NULL,remote=NULL,remote_wrong=NULL,dir=NULL;
  PROCESS_INFORMATION child={0};STARTUPINFOW startup={0};
  wchar_t temp[MAX_PATH]={0},path[MAX_PATH]={0},dirpath[MAX_PATH]={0},image[PATH_CAP]={0},cmd[PATH_CAP+32]={0};
  DWORD n=0,flags=0;
  NX_HOST_PRESTART_ENROLLMENT enrollment={0};
  authority.abi=NX_HOST_AUTHORITY_ABI;authority.size=sizeof(authority);authority.terminal=test_terminal;
  o=nx_host_owner_create();if(!o)goto done;
  copy=(NX_HOST_OWNER*)HeapAlloc(GetProcessHeap(),0,sizeof(*copy));if(!copy)goto done;
  *copy=*o;
  CHECK(!nx_host_address_live(copy),"copied_owner_not_live");
  CHECK(!nx_host_owner_prestart(o,&enrollment,&authority,&fence),"incomplete_provider_denied");
  o->phase=NX_HOST_ADMITTED;
  CHECK(nx_host_bind_operation(o,op)&&nx_host_bind_operation(o,op),"one_operation_bound");
  CHECK(!nx_host_bind_operation(o,other)&&!memcmp(o->operation_sha,op,32),"second_operation_cannot_replace_original");

  n=GetTempPathW(MAX_PATH,temp);if(!n||n>=MAX_PATH)goto done;
  if(!GetTempFileNameW(temp,L"nxb",0,path))goto done;
  file=CreateFileW(path,GENERIC_READ|GENERIC_WRITE,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,
    NULL,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,NULL);
  if(file==INVALID_HANDLE_VALUE){file=NULL;goto done;}
  if(!WriteFile(file,"test",4,&n,NULL)||n!=4||!FlushFileBuffers(file)||
     !GetFileInformationByHandleEx(file,FileIdInfo,&id,sizeof(id))||
     !DuplicateHandle(GetCurrentProcess(),file,GetCurrentProcess(),&guard,0,FALSE,DUPLICATE_SAME_ACCESS))goto done;
  reopened=CreateFileW(path,GENERIC_READ|GENERIC_WRITE,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,
    NULL,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,NULL);
  if(reopened==INVALID_HANDLE_VALUE){reopened=NULL;goto done;}
  if(!GetFileInformationByHandleEx(reopened,FileIdInfo,&other_id,sizeof(other_id)))goto done;
  CHECK(nx_host_writer_same(file,guard,&id),"actual_same_kernel_file_object");
  CHECK(nx_r6_archive_same_id(&id,&other_id)&&!nx_host_writer_same(file,reopened,&id),
    "same_file_id_reopen_not_original_object");
  CHECK(!nx_host_receipt_writer_adopt(o,&file,&id,4,op)&&file!=NULL,"uncaptured_writer_not_adopted");

  n=GetModuleFileNameW(NULL,image,PATH_CAP);if(!n||n>=PATH_CAP||
    swprintf_s(cmd,PATH_CAP+32,L"\"%ls\" --fixture-child",image)<0)goto done;
  startup.cb=sizeof(startup);
  if(!CreateProcessW(image,cmd,NULL,NULL,FALSE,CREATE_SUSPENDED|CREATE_NO_WINDOW,
      NULL,NULL,&startup,&child))goto done;
  job=CreateJobObjectW(NULL,NULL);
  if(!job||!AssignProcessToJobObject(job,child.hProcess)||
     !DuplicateHandle(GetCurrentProcess(),file,child.hProcess,&remote,0,FALSE,DUPLICATE_SAME_ACCESS)||
     !DuplicateHandle(GetCurrentProcess(),reopened,child.hProcess,&remote_wrong,0,FALSE,DUPLICATE_SAME_ACCESS))goto done;
  CHECK(nx_host_writer_remote_same(child.hProcess,remote,file,&id),"actual_cross_process_same_object");
  CHECK(!nx_host_writer_remote_same(child.hProcess,remote_wrong,file,&id),"remote_reopened_slot_denied");
  o->authority=&authority;o->authority_opaque=&fence;
  o->pending_writer=file;file=NULL;o->writer_guard=guard;guard=NULL;
  o->writer_captured=TRUE;o->writer_id=id;o->remote_writer=remote;
  o->original_node_process=child.hProcess;o->original_node_job=job;job=NULL;
  o->phase=NX_HOST_LAUNCHED;
  CHECK(!nx_host_terminal_retire(o,terminal)&&o->phase==NX_HOST_DEFERRED&&o->pending_writer&&
    o->writer_guard&&o->original_node_process,"live_receiver_retains_original_context");
  if(!TerminateProcess(child.hProcess,0)||WaitForSingleObject(child.hProcess,2000)!=WAIT_OBJECT_0)goto done;
  for(DWORD i=0;i<200&&!nx_owned_receiver_drained(o->original_node_process,o->original_node_job);++i)Sleep(10);
  CHECK(nx_owned_receiver_drained(o->original_node_process,o->original_node_job)&&
    !nx_host_writer_remote_same(child.hProcess,remote,o->pending_writer,&id)&&
    nx_host_writer_same(o->pending_writer,o->writer_guard,&id),"dead_receiver_retains_local_original");
  fence.allowed=FALSE;
  CHECK(!nx_host_terminal_retire(o,terminal)&&o->pending_writer&&o->writer_guard,
    "cached_terminal_does_not_authorize_cleanup");
  fence.allowed=TRUE;
  HANDLE retired_file=o->pending_writer;
  CHECK(nx_host_terminal_retire(o,terminal)&&o->phase==NX_HOST_TERMINAL&&
    !o->pending_writer&&!o->writer_guard&&!o->original_node_process&&
    !GetHandleInformation(retired_file,&flags)&&GetLastError()==ERROR_INVALID_HANDLE,
    "fresh_fence_and_drain_release_original");
  child.hProcess=NULL; /* closed by the actual host owner */
  fence.allowed=FALSE;
  CHECK(!nx_host_owner_release_terminal(&o)&&o&&o->phase==NX_HOST_DEFERRED,
    "terminal_release_rechecks_external_fence");
  fence.allowed=TRUE;
  CHECK(nx_host_terminal_retire(o,terminal)&&nx_host_owner_release_terminal(&o)&&!o,
    "fresh_terminal_release_after_recheck");

  if(!GetTempFileNameW(temp,L"nxd",0,dirpath)||!DeleteFileW(dirpath)||
     !CreateDirectoryW(dirpath,NULL))goto done;
  dir=CreateFileW(dirpath,FILE_LIST_DIRECTORY|FILE_READ_ATTRIBUTES|READ_CONTROL|DELETE,
    FILE_SHARE_READ|FILE_SHARE_WRITE,NULL,OPEN_EXISTING,
    FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,NULL);
  if(dir==INVALID_HANDLE_VALUE){dir=NULL;goto done;}
  stage_owner=nx_host_owner_create();if(!stage_owner)goto done;
  stage_owner->phase=NX_HOST_ADMITTED;
  CHECK(!nx_host_installer_stage_record(stage_owner,NX_STAGE_CHILDREN,&dir,TRUE,op)&&dir,
    "unprovisioned_stage_creation_not_adopted");
  if(!nx_host_bind_operation(stage_owner,op)||
     !nx_stage_record_original(&stage_owner->installer_stage.root,dir,TRUE))goto done;
  stage_owner->installer_stage_touched=TRUE;
  stage_owner->authority=&authority;stage_owner->authority_opaque=&fence;
  CHECK(!nx_host_installer_stage_retire(stage_owner,terminal)&&
    !stage_owner->installer_stage.root_marked&&nx_stage_live(&stage_owner->installer_stage.root),
    "installer_retirement_requires_independent_stage_fence");
  CHECK(!nx_host_owner_cancel_unarmed(&stage_owner)&&stage_owner&&
    stage_owner->installer_stage.root.original==dir,
    "installer_original_creation_context_retained");
  printf("NX_HOST_BIND_TOTAL %d\n",checks);
  result=checks==18?0:2;
done:
  /* Disposable fixture cleanup only, never a production recovery path. */
  if(child.hProcess){TerminateProcess(child.hProcess,0);WaitForSingleObject(child.hProcess,2000);}
  if(child.hThread)CloseHandle(child.hThread);
  if(o){
    if(o->pending_writer)CloseHandle(o->pending_writer);
    if(o->writer_guard)CloseHandle(o->writer_guard);
    if(o->original_node_process&&o->original_node_process!=child.hProcess)CloseHandle(o->original_node_process);
    if(o->original_node_job)CloseHandle(o->original_node_job);
    HeapFree(GetProcessHeap(),0,o);
  }
  if(child.hProcess)CloseHandle(child.hProcess);
  if(job)CloseHandle(job);
  if(file)CloseHandle(file);
  if(guard)CloseHandle(guard);
  if(reopened)CloseHandle(reopened);
  if(stage_owner){
    if(stage_owner->installer_stage.root.guard)CloseHandle(stage_owner->installer_stage.root.guard);
    HeapFree(GetProcessHeap(),0,stage_owner);
  }
  if(dir)CloseHandle(dir);
  if(copy)HeapFree(GetProcessHeap(),0,copy);
  if(path[0])DeleteFileW(path);
  if(dirpath[0])RemoveDirectoryW(dirpath);
  return result;
}
