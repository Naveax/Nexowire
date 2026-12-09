/* Acceptance-only disposable SCM process. Tests native service identity and
 * complete real held inventory, NOT signed product runtime or product effect. */
#define wmain nx_installer_review_entry_not_called
#include "windows-native-installer.c"
#undef wmain
#include <io.h>
#include <fcntl.h>
#include "windows-recovery-precise-clock-load-custody.h"
#include <sddl.h>
static void lab_parent_inspect(HANDLE,const FILE_ID_INFO *,const FILE_ID_INFO *,BOOL);
#define NX_TRANSFER_PARENT_LAB_INSPECT lab_parent_inspect
#include "../../native/windows-protected-supervisor-worker-launch.h"
#undef NX_TRANSFER_PARENT_LAB_INSPECT
static wchar_t service_name[]=L"NexowireProtectedSupervisorLab";
static SERVICE_STATUS_HANDLE status_handle;
static SERVICE_STATUS service_status={0};
static volatile LONG lab_quarantined=0;
static BOOL lab_is_quarantined(void){return InterlockedCompareExchange(&lab_quarantined,0,0)!=0;}
static void lab_quarantine(void){InterlockedExchange(&lab_quarantined,1);}
static void report_status(DWORD state,DWORD error){
  service_status.dwServiceType=SERVICE_WIN32_OWN_PROCESS;
  service_status.dwCurrentState=state;service_status.dwWin32ExitCode=error;
  service_status.dwControlsAccepted=state==SERVICE_RUNNING?SERVICE_ACCEPT_STOP:0;
  service_status.dwWaitHint=state==SERVICE_START_PENDING?3000:0;
  service_status.dwCheckPoint=state==SERVICE_START_PENDING?1:0;
  SetServiceStatus(status_handle,&service_status);
}
static DWORD WINAPI control_handler(DWORD ctl,DWORD event,LPVOID data,LPVOID context){
  (void)event;(void)data;(void)context;
  if(ctl==SERVICE_CONTROL_STOP){if(lab_is_quarantined())return ERROR_SERVICE_CANNOT_ACCEPT_CTRL;InterlockedExchange(&cancelled,1);return NO_ERROR;}
  return ctl==SERVICE_CONTROL_INTERROGATE?NO_ERROR:ERROR_CALL_NOT_IMPLEMENTED;
}
static BOOL lab_pin(NX_SCM_FILE_PIN *p,const wchar_t *path,const char *expected){
  p->path=path;HANDLE h=CreateFileW(path,FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,NULL,OPEN_EXISTING,0,NULL);
  if(h==INVALID_HANDLE_VALUE)return FALSE;
  BOOL ok=GetFileInformationByHandleEx(h,FileIdInfo,&p->id,sizeof(p->id))&&
    nx_installer_sha256((const BYTE*)expected,(DWORD)strlen(expected),p->sha256);
  CloseHandle(h);return ok;
}
static BOOL lab_write_denied(const wchar_t *path){
  HANDLE h=CreateFileW(path,GENERIC_WRITE,FILE_SHARE_READ|FILE_SHARE_WRITE,NULL,OPEN_EXISTING,0,NULL);
  if(h==INVALID_HANDLE_VALUE)return GetLastError()==ERROR_SHARING_VIOLATION;
  CloseHandle(h);return FALSE;
}
static BOOL lab_write(const wchar_t *path,const char *data){
  HANDLE h=CreateFileW(path,GENERIC_WRITE,0,NULL,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,NULL);
  if(h==INVALID_HANDLE_VALUE)return FALSE;
  DWORD size=(DWORD)strlen(data),written=0;
  BOOL ok=WriteFile(h,data,size,&written,NULL)&&written==size&&FlushFileBuffers(h);
  CloseHandle(h);return ok;
}
/* Positive LOCAL hold over real SCM, inventory, 13 artifacts, ledger and
 * manifest/signature fixture bytes. Never forge a signed runtime owner. */
static BOOL lab_observer_files(NX_SCM_IDENTITY *identity,const wchar_t *root,const wchar_t *parent,
    NX_SCM_FILE_PIN *pins){
  NX_SCM_INVENTORY inv={0};NX_INSTALLER_RELEASE_CUSTODY artifacts={0};
  NX_HELD_FILE *files=HeapAlloc(GetProcessHeap(),HEAP_ZERO_MEMORY,16*sizeof(NX_HELD_FILE));
  NX_HELD_FILE *refs[13]={0};NX_WORKER_LAUNCH owner={0},bad_owner={0};
  NX_INSTALLER_OBSERVER_HOLD hold={0},bad={0};NX_INSTALLER_LOCAL_HELD_MEASUREMENT value={0};
  wchar_t file[PATH_CAP];BYTE digest[32];BOOL ok=FALSE;
  if(!files||!nx_scm_inventory_hold(&inv,root,pins,2))goto done;
  for(DWORD n=0;n<16;n++){
    char raw[32];int len=sprintf_s(raw,sizeof(raw),"observer-fixture-%lu",(unsigned long)n);
    if(len<=0||swprintf_s(file,PATH_CAP,L"%ls\\obs%02lu.bin",parent,(unsigned long)n)<0||
       !nx_installer_sha256((const BYTE*)raw,(DWORD)len,digest)||!nx_v6_hold_file(file,digest,&files[n]))goto done;
    if(n<13)refs[n]=&files[n];
  }
  if(!nx_installer_release_attach(&artifacts,refs))goto done;
  NX_INSTALLER_ORIGINAL_INTENT intent={0};NX_ORDINARY_BINDING binding={0};
  intent.action=2;strcpy_s(intent.attempt_id,sizeof(intent.attempt_id),"12345678-1234-1234-1234-123456789abc");
  memset(intent.nonce,1,32);memset(intent.registration,2,32);memset(intent.file_identity,3,32);
  memset(intent.ledger_evidence,4,32);memset(intent.policy,5,32);memset(binding.scope,6,32);
  memcpy(binding.operation_nonce,intent.nonce,32);
  if(!nx_installer_release_digest(&artifacts,intent.release_set)||!nx_installer_intent_digest(&intent,binding.intent)||
     !nx_worker_attach_installer(&owner,&artifacts,&intent,&binding)||
     !nx_installer_observer_hold_begin_files(&hold,&owner,&files[13],identity,&inv,&files[14],&files[15],2500))goto done;
  if(!memcmp(intent.ledger_evidence,hold.baseline.ledger_sha,32))goto done;
  for(DWORD stage=0;stage<NX_OBSERVER_STAGE_COUNT;stage++){
    if(!owner.observer_active||!nx_installer_observer_hold_stage_files(&hold,(NX_INSTALLER_OBSERVER_STAGE)stage,&value)||
       memcmp(value.ledger_sha,files[13].sha256,32)||memcmp(value.release_set,intent.release_set,32))goto done;
  }
  if(!owner.observer_active||!nx_installer_observer_hold_finish_files(&hold)||owner.observer_active||!hold.finished)goto done;
  /* New hold: early exit after inner sign is denied, cannot return a fifth stage. */
  if(!nx_worker_attach_installer(&bad_owner,&artifacts,&intent,&binding)||
     !nx_installer_observer_hold_begin_files(&bad,&bad_owner,&files[13],identity,&inv,&files[14],&files[15],2500))goto done;
  for(DWORD stage=0;stage<NX_OBSERVER_AFTER_OUTER_SIGN;stage++)
    if(!nx_installer_observer_hold_stage_files(&bad,(NX_INSTALLER_OBSERVER_STAGE)stage,&value))goto done;
  if(nx_installer_observer_hold_finish_files(&bad)||!bad.failed||
     nx_installer_observer_hold_stage_files(&bad,NX_OBSERVER_AFTER_OUTER_SIGN,&value)||nx_ordinary_nonzero(value.ledger_sha))goto done;
  ok=TRUE;
done:
  if(files){for(DWORD n=0;n<16;n++)nx_v6_close_file(&files[n]);HeapFree(GetProcessHeap(),0,files);}
  nx_scm_inventory_close(&inv);return ok;
}
/* Scoped local CRT handoff acceptance, no signed observer session claim. */
static BOOL lab_ledger_view(NX_SCM_IDENTITY *identity,const wchar_t *root,const wchar_t *parent,
    NX_SCM_FILE_PIN *pins){
  NX_SCM_INVENTORY inv={0};NX_INSTALLER_RELEASE_CUSTODY artifacts={0};
  NX_HELD_FILE *files=HeapAlloc(GetProcessHeap(),HEAP_ZERO_MEMORY,16*sizeof(NX_HELD_FILE));
  NX_HELD_FILE *refs[13]={0};NX_WORKER_LAUNCH owner={0};
  NX_INSTALLER_OBSERVER_HOLD hold={0};NX_INSTALLER_LEDGER_VIEW view={0};
  wchar_t file[PATH_CAP];BYTE digest[32];BOOL ok=FALSE;int fd=-1;HANDLE raw_handle=NULL;
  if(!files||!nx_scm_inventory_hold(&inv,root,pins,2))goto done;
  for(DWORD n=0;n<16;n++){
    char raw[32];int len=sprintf_s(raw,sizeof(raw),"observer-fixture-%lu",(unsigned long)n);
    if(len<=0||swprintf_s(file,PATH_CAP,L"%ls\\obs%02lu.bin",parent,(unsigned long)n)<0||
       !nx_installer_sha256((const BYTE*)raw,(DWORD)len,digest)||!nx_v6_hold_file(file,digest,&files[n]))goto done;
    if(n<13)refs[n]=&files[n];
  }
  if(!nx_installer_release_attach(&artifacts,refs))goto done;
  NX_INSTALLER_ORIGINAL_INTENT intent={0};NX_ORDINARY_BINDING binding={0};
  intent.action=2;strcpy_s(intent.attempt_id,sizeof(intent.attempt_id),"12345678-1234-1234-1234-123456789abc");
  memset(intent.nonce,1,32);memset(intent.registration,2,32);memset(intent.file_identity,3,32);
  memset(intent.ledger_evidence,4,32);memset(intent.policy,5,32);memset(binding.scope,6,32);
  memcpy(binding.operation_nonce,intent.nonce,32);
  if(!nx_installer_release_digest(&artifacts,intent.release_set)||!nx_installer_intent_digest(&intent,binding.intent)||
     !nx_worker_attach_installer(&owner,&artifacts,&intent,&binding)||
     !nx_installer_observer_hold_begin_files(&hold,&owner,&files[13],identity,&inv,&files[14],&files[15],2500)||
     !nx_installer_ledger_view_open(&view,&hold,&raw_handle))goto done;
  fd=_open_osfhandle((intptr_t)raw_handle,_O_RDONLY|_O_BINARY|_O_NOINHERIT);
  if(fd<0){CloseHandle(raw_handle);goto done;}
  if(!nx_installer_ledger_view_live(&view,(HANDLE)_get_osfhandle(fd)))goto done;
  char data[64]={0};int got;
  if(_lseeki64(fd,0,SEEK_SET)!=0||(got=_read(fd,data,sizeof(data)))<=0||
     !nx_installer_sha256((const BYTE*)data,(DWORD)got,digest)||
     memcmp(digest,hold.baseline.ledger_sha,32)||
     !nx_installer_ledger_view_live(&view,(HANDLE)_get_osfhandle(fd)))goto done;
  /* Even identical bytes in another file are not the same held object. */
  if(nx_installer_ledger_view_live(&view,files[12].file)||!view.failed||!hold.failed||!owner.unknown)goto done;
  nx_installer_ledger_view_close(&view);_close(fd);fd=-1;
  if(!nx_v6_recheck_file(&files[13]))goto done;
  ok=TRUE;
done:
  if(fd>=0)_close(fd);
  nx_installer_ledger_view_close(&view);
  if(files){for(DWORD n=0;n<16;n++)nx_v6_close_file(&files[n]);HeapFree(GetProcessHeap(),0,files);}
  nx_scm_inventory_close(&inv);return ok;
}
static BOOL lab_process_view(NX_SCM_IDENTITY *identity,const wchar_t *root,const wchar_t *parent,
    NX_SCM_FILE_PIN *pins,DWORD scenario){
  /* Address-stable owner only; old accepted scenarios are not rerun. */
  static NX_SCM_INVENTORY inv;static NX_INSTALLER_RELEASE_CUSTODY artifacts;
  static NX_HELD_FILE *files;
  NX_HELD_FILE *refs[13]={0};static NX_WORKER_LAUNCH owner;
  static NX_INSTALLER_OBSERVER_HOLD hold;static NX_OBSERVER_PROCESS_LEDGER view;
  wchar_t file[PATH_CAP];BYTE digest[32];BOOL ok=FALSE;HANDLE remote=NULL;static HANDLE job;static PROCESS_INFORMATION pi;
  STARTUPINFOEXW si={0};SIZE_T bytes=0;BOOL attrs=FALSE;
  ZeroMemory(&inv,sizeof(inv));ZeroMemory(&artifacts,sizeof(artifacts));ZeroMemory(&owner,sizeof(owner));
  ZeroMemory(&hold,sizeof(hold));ZeroMemory(&view,sizeof(view));ZeroMemory(&pi,sizeof(pi));job=NULL;
  files=HeapAlloc(GetProcessHeap(),HEAP_ZERO_MEMORY,16*sizeof(NX_HELD_FILE));
  LPPROC_THREAD_ATTRIBUTE_LIST list=NULL;JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits={0};
  if(!files||!nx_scm_inventory_hold(&inv,root,pins,2))goto done;
  for(DWORD n=0;n<16;n++){
    char raw[32];int len=sprintf_s(raw,sizeof(raw),"observer-fixture-%lu",(unsigned long)n);
    if(len<=0||swprintf_s(file,PATH_CAP,L"%ls\\obs%02lu.bin",parent,(unsigned long)n)<0||
       !nx_installer_sha256((const BYTE*)raw,(DWORD)len,digest)||!nx_v6_hold_file(file,digest,&files[n]))goto done;
    if(n<13)refs[n]=&files[n];
  }
  if(!nx_installer_release_attach(&artifacts,refs))goto done;
  NX_INSTALLER_ORIGINAL_INTENT intent={0};NX_ORDINARY_BINDING binding={0};
  intent.action=2;strcpy_s(intent.attempt_id,sizeof(intent.attempt_id),"12345678-1234-1234-1234-123456789abc");
  memset(intent.nonce,1,32);memset(intent.registration,2,32);memset(intent.file_identity,3,32);
  memset(intent.ledger_evidence,4,32);memset(intent.policy,5,32);memset(binding.scope,6,32);
  memcpy(binding.operation_nonce,intent.nonce,32);
  if(!nx_installer_release_digest(&artifacts,intent.release_set)||!nx_installer_intent_digest(&intent,binding.intent)||
     !nx_worker_attach_installer(&owner,&artifacts,&intent,&binding)||
     !nx_installer_observer_hold_begin_files(&hold,&owner,&files[13],identity,&inv,&files[14],&files[15],2500))goto done;
  /* Disposable suspended child only: no observer or worker code runs.
   * Exact atomic job assignment, retained process handle and real remote table. */
  job=CreateJobObjectW(NULL,NULL);if(!job)goto done;
  limits.BasicLimitInformation.LimitFlags=JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
  if(!SetInformationJobObject(job,JobObjectExtendedLimitInformation,&limits,sizeof(limits)))goto done;
  InitializeProcThreadAttributeList(NULL,1,0,&bytes);if(!bytes)goto done;
  list=HeapAlloc(GetProcessHeap(),0,bytes);if(!list||!InitializeProcThreadAttributeList(list,1,0,&bytes))goto done;
  attrs=TRUE;
  if(!UpdateProcThreadAttribute(list,0,PROC_THREAD_ATTRIBUTE_JOB_LIST,&job,sizeof(job),NULL,NULL))goto done;
  si.StartupInfo.cb=sizeof(si);si.lpAttributeList=list;
  if(!CreateProcessW(identity->image,NULL,NULL,NULL,FALSE,CREATE_SUSPENDED|CREATE_NO_WINDOW|
     EXTENDED_STARTUPINFO_PRESENT,NULL,NULL,&si.StartupInfo,&pi))goto done;
  if(!nx_observer_process_ledger_open_files(&view,&hold,pi.hProcess,job,identity->image,&remote)||
     !remote||!nx_observer_process_ledger_live_files(&view))goto done;
  if(scenario==0){
    /* Actual wrong kernel object in the receiver table. */
    HANDLE wrong=NULL;
    if(!DuplicateHandle(GetCurrentProcess(),files[12].file,pi.hProcess,&wrong,GENERIC_READ,FALSE,0))goto done;
    HANDLE saved=view.remote;view.remote=wrong;
    if(nx_observer_process_ledger_live_files(&view)||!view.failed||!hold.failed||!owner.unknown)goto done;
    view.remote=saved;
  }else if(scenario==1){
    /* Early close itself must mark the hold UNKNOWN and retain custody. */
    if(nx_observer_process_ledger_close(&view)||!view.failed||!hold.failed||!owner.unknown)goto done;
  }else if(scenario==2){
    /* New coverage: explicit finish while the real remote object is held.
     * These five stages are local measurements, not signed observations. */
    NX_INSTALLER_LOCAL_HELD_MEASUREMENT m={0};
    for(DWORD n=0;n<NX_OBSERVER_STAGE_COUNT;n++)
      if(!nx_observer_process_ledger_live_files(&view)||
         !nx_installer_observer_hold_stage_files(&hold,(NX_INSTALLER_OBSERVER_STAGE)n,&m))goto done;
    if(!nx_observer_process_ledger_finish_files(&view)||!view.finished||!hold.finished||owner.unknown)goto done;
  }else if(scenario==3){
    if(nx_observer_process_ledger_finish_files(&view)||!view.failed||!hold.failed||!owner.unknown)goto done;
  }else if(scenario!=4)goto done;
  if(scenario!=4){
    if(nx_observer_process_ledger_close(&view)||!view.guard||!view.process||!view.job||!view.ancestor_count||
       !owner.observer_cleanup_pending||!nx_installer_same_kernel_file(view.guard,files[13].file)||
       view.ancestor_count!=files[13].ancestor_count||
       swprintf_s(file,PATH_CAP,L"%ls\\obs13.bin",parent)<0||!lab_write_denied(file))goto done;
    for(DWORD n=0;n<view.ancestor_count;n++)
      if(!nx_installer_same_kernel_file(view.ancestors[n],files[13].ancestors[n]))goto done;
    if(nx_observer_process_ledger_close(&view)||!owner.observer_cleanup_pending||!view.guard)goto done;
    if(scenario!=2){nx_worker_launch_close(&owner);if(!owner.observer_cleanup_pending||!view.guard)goto done;}
  }
  if(!nx_owned_receiver_retire_bounded(pi.hProcess,job,1000))goto done;
  if(scenario==4&&(nx_observer_process_ledger_live_files(&view)||!view.failed||!hold.failed||!owner.unknown))goto done;
  if(!nx_observer_process_ledger_close(&view)||view.guard||view.ancestor_count||owner.observer_cleanup_pending)goto done;
  if(!nx_v6_recheck_file(&files[13]))goto done;
  ok=TRUE;
done:
  if((pi.hProcess&&!nx_owned_receiver_retire_bounded(pi.hProcess,job,1000))||
     !nx_observer_process_ledger_close(&view)){lab_quarantine();return FALSE;}
  if(pi.hProcess)CloseHandle(pi.hProcess);
  if(pi.hThread)CloseHandle(pi.hThread);
  if(job)CloseHandle(job);
  if(attrs)DeleteProcThreadAttributeList(list);
  if(list)HeapFree(GetProcessHeap(),0,list);
  if(files){for(DWORD n=0;n<16;n++)nx_v6_close_file(&files[n]);HeapFree(GetProcessHeap(),0,files);}
  nx_scm_inventory_close(&inv);return ok;
}
/* Scoped Windows process readback: no child instructions, no signed peer,
 * no transfer mutation. Actual 4GiB sparse object is supplied by LAB runner. */
static const char *transfer_failure="TRANSFER_SETUP_DENIED";
static char transfer_detail[256];
/* Diagnostics of the exact native ACL handle, no reopen, no decision
 * override. FileIdInfo + full owner/DACL SDDL for disposable LAB objects. */
static char parent_trace[16384];
static size_t parent_trace_len;
static void lab_parent_inspect(HANDLE dir,const FILE_ID_INFO *expected,const FILE_ID_INFO *id,BOOL accepted){
  PSECURITY_DESCRIPTOR sd=NULL;PSID owner=NULL;PACL dacl=NULL;LPWSTR sddl=NULL;
  DWORD rc=GetSecurityInfo(dir,SE_FILE_OBJECT,OWNER_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION,
    &owner,NULL,&dacl,NULL,&sd);
  wchar_t fileid[33],expectedid[33],path[PATH_CAP+4];
  nx_worker_hex(id->FileId.Identifier,16,fileid);
  nx_worker_hex(expected->FileId.Identifier,16,expectedid);
  BOOL path_ok=nx_scm_held_path(dir,path,(DWORD)(sizeof(path)/sizeof(path[0])));
  BOOL sddl_ok=rc==ERROR_SUCCESS&&sd&&ConvertSecurityDescriptorToStringSecurityDescriptorW(sd,SDDL_REVISION_1,
    OWNER_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION,&sddl,NULL);
  if(parent_trace_len<sizeof(parent_trace)-1){
    int n=sprintf_s(parent_trace+parent_trace_len,sizeof(parent_trace)-parent_trace_len,
      "NX_LAB_NATIVE_PARENT accepted=%u acl_rc=%lu volume=%016llx fileid=%ls expected_volume=%016llx expected_fileid=%ls path=%ls sddl=%ls\n",
      (unsigned)accepted,(unsigned long)rc,(unsigned long long)id->VolumeSerialNumber,fileid,
      (unsigned long long)expected->VolumeSerialNumber,expectedid,path_ok?path:L"UNAVAILABLE",sddl_ok?sddl:L"UNAVAILABLE");
    if(n>0)parent_trace_len+=(size_t)n;
  }
  if(sddl)LocalFree(sddl);if(sd)LocalFree(sd);
  /* Independent raw kernel descriptor read on this same HANDLE. Distinguish
   * API projection from actual differing security descriptors. */
  DWORD needed=0,error=0;
  SECURITY_INFORMATION info=OWNER_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION;
  PSECURITY_DESCRIPTOR raw=NULL;LPWSTR raw_sddl=NULL;
  if(GetKernelObjectSecurity(dir,info,NULL,0,&needed)||GetLastError()!=ERROR_INSUFFICIENT_BUFFER||
     !needed||needed>65536){error=GetLastError();}
  else{
    raw=LocalAlloc(LPTR,needed);
    if(!raw)error=ERROR_NOT_ENOUGH_MEMORY;
    else if(!GetKernelObjectSecurity(dir,info,raw,needed,&needed))error=GetLastError();
    else if(!IsValidSecurityDescriptor(raw)||
      !ConvertSecurityDescriptorToStringSecurityDescriptorW(raw,SDDL_REVISION_1,info,&raw_sddl,NULL))
      error=ERROR_INVALID_SECURITY_DESCR;
  }
  if(parent_trace_len<sizeof(parent_trace)-1){
    int n=sprintf_s(parent_trace+parent_trace_len,sizeof(parent_trace)-parent_trace_len,
      "NX_LAB_KERNEL_PARENT rc=%lu volume=%016llx fileid=%ls sddl=%ls\n",
      (unsigned long)error,(unsigned long long)id->VolumeSerialNumber,fileid,raw_sddl?raw_sddl:L"UNAVAILABLE");
    if(n>0)parent_trace_len+=(size_t)n;
  }
  if(raw_sddl)LocalFree(raw_sddl);if(raw)LocalFree(raw);
}
static BOOL lab_transfer_process(NX_SCM_IDENTITY *identity,const wchar_t *parent){
  static NX_TRANSFER_SOURCE_READBACK source={0};static NX_TRANSFER_TARGET_STAGE_READBACK target={0};
  static NX_TRANSFER_READ_OBJECT over={0};static HANDLE job=NULL,target_job=NULL;
  HANDLE remote=NULL,stage_remote=NULL,original=NULL;
  static PROCESS_INFORMATION pi={0},ti={0};STARTUPINFOEXW si={0};SIZE_T bytes=0;BOOL attrs=FALSE,ok=FALSE;
  LPPROC_THREAD_ATTRIBUTE_LIST list=NULL;JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits={0};
  wchar_t path[PATH_CAP],stage[PATH_CAP];FILE_ID_INFO source_id={0},stage_id={0},parent_id={0};
  if(swprintf_s(path,PATH_CAP,L"%ls\\source.bin",parent)<0||
     swprintf_s(stage,PATH_CAP,L"%ls\\stage.part",parent)<0)goto done;
  HANDLE file=CreateFileW(path,FILE_READ_ATTRIBUTES,FILE_SHARE_READ,NULL,OPEN_EXISTING,0,NULL);
  if(file==INVALID_HANDLE_VALUE)goto done;
  BOOL got=GetFileInformationByHandleEx(file,FileIdInfo,&source_id,sizeof(source_id));CloseHandle(file);if(!got)goto done;
  file=CreateFileW(stage,FILE_READ_ATTRIBUTES,FILE_SHARE_READ,NULL,OPEN_EXISTING,0,NULL);
  if(file==INVALID_HANDLE_VALUE)goto done;
  got=GetFileInformationByHandleEx(file,FileIdInfo,&stage_id,sizeof(stage_id));CloseHandle(file);if(!got)goto done;
  file=CreateFileW(parent,FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE,NULL,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS,NULL);
  if(file==INVALID_HANDLE_VALUE)goto done;
  got=GetFileInformationByHandleEx(file,FileIdInfo,&parent_id,sizeof(parent_id));CloseHandle(file);if(!got)goto done;
  /* Independent negative ACL directory: exact identity but untrusted write. */
  wchar_t bad[PATH_CAP],bad_stage[PATH_CAP];FILE_ID_INFO bad_id={0};
  NX_TRANSFER_TARGET_STAGE_READBACK negative={0};
  transfer_failure="TRANSFER_NEGATIVE_ACL_SETUP_DENIED";
  if(swprintf_s(bad,PATH_CAP,L"%ls\\negative-parent",parent)<0||
     swprintf_s(bad_stage,PATH_CAP,L"%ls\\stage.part",bad)<0)goto done;
  file=CreateFileW(bad,FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE,NULL,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS,NULL);
  if(file==INVALID_HANDLE_VALUE)goto done;
  got=GetFileInformationByHandleEx(file,FileIdInfo,&bad_id,sizeof(bad_id));CloseHandle(file);if(!got)goto done;
  transfer_failure="TRANSFER_UNTRUSTED_WRITE_ACE_ACCEPTED_OR_WRONG_REASON";
  if(nx_transfer_target_stage_pin_parent(&negative,bad_stage,&bad_id)){
    nx_transfer_target_stage_readback_close(&negative);goto done;
  }
  if(negative.parent_check!=NX_PARENT_ACL)goto done;
  transfer_failure="TRANSFER_PARENT_PIN_DENIED";
  if(!nx_transfer_target_stage_pin_parent(&target,stage,&parent_id)){
    sprintf_s(transfer_detail,sizeof(transfer_detail),"TRANSFER_PARENT_PIN_DENIED predicate=%u win32=%lu",
      (unsigned)target.parent_check,(unsigned long)target.parent_error);
    transfer_failure=transfer_detail;goto done;
  }
  transfer_failure="TRANSFER_OVER_POLICY_ACCEPTED";
  if(nx_transfer_read_object_open(&over,path,&source_id,NX_TRANSFER_DEFAULT_BYTES+1,NX_TRANSFER_DEFAULT_BYTES))goto done;
  transfer_failure="TRANSFER_SOURCE_LOCAL_HOLD_DENIED";
  if(!nx_transfer_read_object_open(&over,path,&source_id,NX_TRANSFER_DEFAULT_BYTES,NX_TRANSFER_DEFAULT_BYTES))goto done;
  nx_v6_close_file(&over.file);
  transfer_failure="TRANSFER_CHILD_SETUP_DENIED";
  job=CreateJobObjectW(NULL,NULL);target_job=CreateJobObjectW(NULL,NULL);if(!job||!target_job)goto done;
  limits.BasicLimitInformation.LimitFlags=JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
  if(!SetInformationJobObject(job,JobObjectExtendedLimitInformation,&limits,sizeof(limits)))goto done;
  InitializeProcThreadAttributeList(NULL,1,0,&bytes);if(!bytes)goto done;
  list=HeapAlloc(GetProcessHeap(),0,bytes);if(!list||!InitializeProcThreadAttributeList(list,1,0,&bytes))goto done;attrs=TRUE;
  if(!UpdateProcThreadAttribute(list,0,PROC_THREAD_ATTRIBUTE_JOB_LIST,&job,sizeof(job),NULL,NULL))goto done;
  si.StartupInfo.cb=sizeof(si);si.lpAttributeList=list;
  if(!CreateProcessW(identity->image,NULL,NULL,NULL,FALSE,CREATE_SUSPENDED|CREATE_NO_WINDOW|
     EXTENDED_STARTUPINFO_PRESENT,NULL,NULL,&si.StartupInfo,&pi))goto done;
  if(!SetInformationJobObject(target_job,JobObjectExtendedLimitInformation,&limits,sizeof(limits)))goto done;
  DeleteProcThreadAttributeList(list);attrs=FALSE;
  if(!InitializeProcThreadAttributeList(list,1,0,&bytes))goto done;attrs=TRUE;
  if(!UpdateProcThreadAttribute(list,0,PROC_THREAD_ATTRIBUTE_JOB_LIST,&target_job,sizeof(target_job),NULL,NULL)||
     !CreateProcessW(identity->image,NULL,NULL,NULL,FALSE,CREATE_SUSPENDED|CREATE_NO_WINDOW|
     EXTENDED_STARTUPINFO_PRESENT,NULL,NULL,&si.StartupInfo,&ti))goto done;
  transfer_failure="TRANSFER_PROCESS_JOB_OBJECT_COMPARE_DENIED";
  HANDLE process_guard=NULL,job_guard=NULL;
  BOOL compared=DuplicateHandle(GetCurrentProcess(),pi.hProcess,GetCurrentProcess(),&process_guard,0,FALSE,DUPLICATE_SAME_ACCESS)&&
    DuplicateHandle(GetCurrentProcess(),job,GetCurrentProcess(),&job_guard,0,FALSE,DUPLICATE_SAME_ACCESS)&&
    nx_installer_same_kernel_file(pi.hProcess,process_guard)&&nx_installer_same_kernel_file(job,job_guard);
  if(process_guard)CloseHandle(process_guard);if(job_guard)CloseHandle(job_guard);
  if(!compared)goto done;
  ULONGLONG until=GetTickCount64()+5000;
  transfer_failure="TRANSFER_SOURCE_PROCESS_ATTACH_DENIED";
  if(!nx_transfer_process_readback_open(&source.read,identity,&pi.hProcess,&job,identity->image,path,&source_id,
     NX_TRANSFER_DEFAULT_BYTES,NX_TRANSFER_DEFAULT_BYTES,until,&remote))goto done;
  transfer_failure="TRANSFER_TARGET_PROCESS_ATTACH_DENIED";
  if(!nx_transfer_process_readback_open(&target.read,identity,&ti.hProcess,&target_job,identity->image,stage,&stage_id,
     0,NX_TRANSFER_DEFAULT_BYTES,until,&stage_remote))goto done;
  transfer_failure="TRANSFER_TARGET_PARENT_LIVE_DENIED";
  if(!nx_transfer_target_stage_parent_live(&target))goto done;
  transfer_failure="TRANSFER_WRITE_EXCLUSION_DENIED";
  if(!lab_write_denied(path)||!lab_write_denied(stage))goto done;
  transfer_failure="TRANSFER_PROCESS_LIVE_DENIED";
  if(!nx_transfer_process_readback_live(&source.read)||!nx_transfer_process_readback_live(&target.read))goto done;
  transfer_failure="TRANSFER_CROSS_ROLE_SUBSTITUTION_DENIED_SETUP";
  /* Actual cross-role substitution: put the target file object into the
   * source process table. Numeric values are never compared across processes. */
  HANDLE foreign=NULL;
  if(!DuplicateHandle(ti.hProcess,stage_remote,pi.hProcess,&foreign,GENERIC_READ,FALSE,0))goto done;
  HANDLE saved=source.read.identity.remote;source.read.identity.remote=foreign;
  transfer_failure="TRANSFER_CROSS_ROLE_SUBSTITUTION_ACCEPTED";
  if(nx_transfer_process_readback_live(&source.read)||!source.read.failed)goto done;
  source.read.identity.remote=saved;
  /* Original host slot loss is denied despite retained duplicate process. */
  transfer_failure="TRANSFER_ORIGINAL_SLOT_LOSS_ACCEPTED";
  original=ti.hProcess;ti.hProcess=NULL;
  BOOL denied=!nx_transfer_process_readback_live(&target.read)&&target.read.failed;
  ti.hProcess=original;original=NULL;if(!denied)goto done;
  ok=TRUE;
done:
  if(original)ti.hProcess=original;
  if((pi.hProcess&&!nx_owned_receiver_retire_bounded(pi.hProcess,job,2000))||
     (ti.hProcess&&!nx_owned_receiver_retire_bounded(ti.hProcess,target_job,2000))||
     !nx_transfer_process_readback_close(&source.read)||!nx_transfer_target_stage_readback_close(&target)){
    lab_quarantine();transfer_failure="TRANSFER_RETIRE_QUARANTINED";return FALSE;
  }
  nx_v6_close_file(&over.file);
  if(pi.hProcess)CloseHandle(pi.hProcess);if(pi.hThread)CloseHandle(pi.hThread);
  if(ti.hProcess)CloseHandle(ti.hProcess);if(ti.hThread)CloseHandle(ti.hThread);
  if(job)CloseHandle(job);if(target_job)CloseHandle(target_job);
  if(attrs)DeleteProcThreadAttributeList(list);if(list)HeapFree(GetProcessHeap(),0,list);
  return ok;
}
/* LAB ONLY: actual Node receiver, existing private channel and native
 * readback custody. No production signed process/session or effect grant. */
static const char *node_failure="NODE_RECEIVER_SETUP_DENIED";
static char node_trace[32768];static size_t node_trace_len;
static void lab_node_trace(const char *label,const char *raw,DWORD n){
  if(node_trace_len>=sizeof(node_trace)-128)return;
  int k=sprintf_s(node_trace+node_trace_len,sizeof(node_trace)-node_trace_len,"%s ",label);
  if(k<0)return;node_trace_len+=(size_t)k;
  for(DWORD i=0;i<n&&node_trace_len<sizeof(node_trace)-2;i++){
    unsigned char ch=(unsigned char)raw[i];
    node_trace[node_trace_len++]=(char)(ch=='\n'||ch=='\r'||(ch>=32&&ch<=126)?ch:'.');
  }
  node_trace[node_trace_len++]='\n';node_trace[node_trace_len]=0;
}
static void lab_node_drain(HANDLE pipe,const char *label,DWORD *budget){
  if(!pipe)return;
  char b[512];DWORD available=0,got=0;
  while(*budget&&PeekNamedPipe(pipe,NULL,0,NULL,&available,NULL)&&available){
    DWORD n=available<(DWORD)sizeof(b)?available:(DWORD)sizeof(b);
    if(n>*budget)n=*budget;
    if(!ReadFile(pipe,b,n,&got,NULL)||!got)break;
    *budget-=got;lab_node_trace(label,b,got);
  }
}
/* Read only bounded exact frames, drain stderr during wait, preserve the
 * original deadline. Drain buffered stdout before declaring child exit. */
static BOOL lab_node_frame(NX_WORKER_LAUNCH *p,char *out,DWORD cap,ULONGLONG until,DWORD *budget){
  DWORD used=0;out[0]=0;
  while(GetTickCount64()<until&&active()){
    lab_node_drain(p->errors.read_end,"STDERR",budget);
    DWORD available=0,got=0;
    if(!PeekNamedPipe(p->output.read_end,NULL,0,NULL,&available,NULL))break;
    if(!available){if(WaitForSingleObject(p->process,0)!=WAIT_TIMEOUT)break;Sleep(1);continue;}
    if(used>=cap-1||!ReadFile(p->output.read_end,out+used,1,&got,NULL)||got!=1)break;
    if(out[used++]=='\n'){out[used]=0;lab_node_trace("STDOUT_FRAME",out,used);return TRUE;}
  }
  out[used]=0;lab_node_trace("PARTIAL_FRAME",out,used);return FALSE;
}
static BOOL lab_node_receiver(NX_SCM_IDENTITY *identity,const wchar_t *parent,BOOL target){
  /* Static owner slots remain address-stable on quarantine. This fixture
   * is one-shot per role; service will not start another role after failure. */
  static NX_TRANSFER_SOURCE_READBACK source={0};static NX_TRANSFER_TARGET_STAGE_READBACK stage={0};
  NX_TRANSFER_PROCESS_READBACK *read=target?&stage.read:&source.read;
  static NX_WORKER_LAUNCH pipe_owner={0};static HANDLE job=NULL;HANDLE remote=NULL;
  static PROCESS_INFORMATION pi={0};STARTUPINFOEXW si={0};SIZE_T bytes=0;BOOL attrs=FALSE,ok=FALSE;
  LPPROC_THREAD_ATTRIBUTE_LIST list=NULL;JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits={0};
  wchar_t node[PATH_CAP],script[PATH_CAP],data[PATH_CAP],path[PATH_CAP],command[PATH_CAP*3];
  FILE_ID_INFO id={0},parent_id={0};DWORD written=0,exit_code=~0U,budget=8192;char msg[128],reply[128];
  node_failure="NODE_RECEIVER_SETUP_DENIED";
  lab_node_trace("ROLE",target?"TARGET":"SOURCE",6);
  if(swprintf_s(node,PATH_CAP,L"%ls\\node.exe",parent)<0||
     swprintf_s(script,PATH_CAP,L"%ls\\receiver.mjs",parent)<0||
     swprintf_s(data,PATH_CAP,L"%ls\\receiver-data",parent)<0||
     swprintf_s(path,PATH_CAP,L"%ls\\%ls",data,target?L"stage.part":L"source.bin")<0||
     swprintf_s(command,sizeof(command)/sizeof(command[0]),L"\"%ls\" --disable-warning=ExperimentalWarning --experimental-strip-types \"%ls\" %ls",
       node,script,target?L"target":L"source")<0)goto done;
  HANDLE file=CreateFileW(path,FILE_READ_ATTRIBUTES,FILE_SHARE_READ,NULL,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT,NULL);
  if(file==INVALID_HANDLE_VALUE)goto done;
  BOOL got=GetFileInformationByHandleEx(file,FileIdInfo,&id,sizeof(id));CloseHandle(file);if(!got)goto done;
  if(target){
    file=CreateFileW(data,FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE,NULL,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS,NULL);
    if(file==INVALID_HANDLE_VALUE)goto done;
    got=GetFileInformationByHandleEx(file,FileIdInfo,&parent_id,sizeof(parent_id));CloseHandle(file);
    if(!got||!nx_transfer_target_stage_pin_parent(&stage,path,&parent_id))goto done;
  }
  if(!nx_v6_open_channel(&pipe_owner.input)||!nx_v6_open_channel(&pipe_owner.output)||!nx_v6_open_channel(&pipe_owner.errors))goto done;
  HANDLE inherit[3]={pipe_owner.input.read_end,pipe_owner.output.write_end,pipe_owner.errors.write_end};
  for(DWORD n=0;n<3;n++)if(!SetHandleInformation(inherit[n],HANDLE_FLAG_INHERIT,HANDLE_FLAG_INHERIT))goto done;
  job=CreateJobObjectW(NULL,NULL);if(!job)goto done;
  limits.BasicLimitInformation.LimitFlags=JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
  if(!SetInformationJobObject(job,JobObjectExtendedLimitInformation,&limits,sizeof(limits)))goto done;
  InitializeProcThreadAttributeList(NULL,2,0,&bytes);if(!bytes)goto done;
  list=HeapAlloc(GetProcessHeap(),0,bytes);if(!list||!InitializeProcThreadAttributeList(list,2,0,&bytes))goto done;attrs=TRUE;
  if(!UpdateProcThreadAttribute(list,0,PROC_THREAD_ATTRIBUTE_HANDLE_LIST,inherit,sizeof(inherit),NULL,NULL)||
     !UpdateProcThreadAttribute(list,0,PROC_THREAD_ATTRIBUTE_JOB_LIST,&job,sizeof(job),NULL,NULL))goto done;
  si.StartupInfo.cb=sizeof(si);si.StartupInfo.dwFlags=STARTF_USESTDHANDLES;si.lpAttributeList=list;
  si.StartupInfo.hStdInput=inherit[0];si.StartupInfo.hStdOutput=inherit[1];si.StartupInfo.hStdError=inherit[2];
  if(!CreateProcessW(node,command,NULL,NULL,TRUE,CREATE_SUSPENDED|CREATE_NO_WINDOW|EXTENDED_STARTUPINFO_PRESENT,
     NULL,parent,&si.StartupInfo,&pi))goto done;
  pipe_owner.process=pi.hProcess;
  CloseHandle(pipe_owner.input.read_end);pipe_owner.input.read_end=NULL;
  CloseHandle(pipe_owner.output.write_end);pipe_owner.output.write_end=NULL;
  CloseHandle(pipe_owner.errors.write_end);pipe_owner.errors.write_end=NULL;
  node_failure="NODE_RECEIVER_NATIVE_ATTACH_DENIED";
  ULONGLONG until=GetTickCount64()+5000;
  if(!nx_transfer_process_readback_open(read,identity,&pi.hProcess,&job,node,path,&id,
      target?0:6,NX_TRANSFER_DEFAULT_BYTES,until,&remote)||
     (target&&!nx_transfer_target_stage_parent_live(&stage)))goto done;
  node_failure="NODE_RECEIVER_DELIVERY_DENIED";
  int n=sprintf_s(msg,sizeof(msg),"%llu\n",(unsigned long long)(ULONG_PTR)remote);
  if(n<=0||!WriteFile(pipe_owner.input.write_end,msg,(DWORD)n,&written,NULL)||written!=(DWORD)n||
     ResumeThread(pi.hThread)!=1)goto done;
  node_failure=target?"NODE_TARGET_BORROWED_READ_DENIED":"NODE_SOURCE_BORROWED_READ_DENIED";
  const char *common[]={"RECEIVER_LOADED",NULL,"NODE_CRT_ADOPTED","NODE_FSTAT_PASS","NODE_POSITIONAL_READ_PASS","NODE_PATH_CORRESPONDENCE_PASS"};
  for(DWORD k=0;k<sizeof(common)/sizeof(common[0]);k++){
    node_failure=common[k]?common[k]:"NODE_LOCAL_CRT_PROBE_DENIED";
    if(!lab_node_frame(&pipe_owner,reply,sizeof(reply),until,&budget))goto done;
    if(common[k]){
      if(!nx_worker_line_equal(reply,common[k]))goto done;
    }else if(!nx_worker_line_equal(reply,"LOCAL_CRT_SHARED")&&!nx_worker_line_equal(reply,"LOCAL_CRT_SEPARATE"))goto done;
  }
  if(target){
    node_failure="NODE_AI07_TARGET_DENIED";
    if(!lab_node_frame(&pipe_owner,reply,sizeof(reply),until,&budget)||!nx_worker_line_equal(reply,"AI07_TARGET_PASS"))goto done;
  }else{
    node_failure="NODE_AI07_DISCOVERY_DENIED";
    if(!lab_node_frame(&pipe_owner,reply,sizeof(reply),until,&budget)||!nx_worker_line_equal(reply,"AI07_DISCOVERY_PASS"))goto done;
    node_failure="NODE_AI07_RANGE_DENIED";
    if(!lab_node_frame(&pipe_owner,reply,sizeof(reply),until,&budget)||!nx_worker_line_equal(reply,"AI07_RANGE_PASS"))goto done;
  }
  node_failure="NODE_READBACK_FRAME_DENIED";
  if(!lab_node_frame(&pipe_owner,reply,sizeof(reply),until,&budget)||
     !nx_worker_line_equal(reply,target?"TARGET_READBACK_ONLY":"SOURCE_READBACK_ONLY"))goto done;
  node_failure="NODE_RECEIVER_DUPLICATE_BACK_DENIED";
  if(!nx_transfer_process_readback_live(read)||(target&&!nx_transfer_target_stage_parent_live(&stage))||
     !lab_write_denied(path)||GetTickCount64()>=until)goto done;
  /* Receiver awaits host acknowledgement with its own CRT descriptor open.
   * Local readback completion only; never call this signed finish. */
  if(!WriteFile(pipe_owner.input.write_end,"CLOSE\n",6,&written,NULL)||written!=6)goto done;
  CloseHandle(pipe_owner.input.write_end);pipe_owner.input.write_end=NULL;
  node_failure="NODE_RECEIVER_EXIT_DENIED";
  if(!lab_node_frame(&pipe_owner,reply,sizeof(reply),until,&budget)||!nx_worker_line_equal(reply,"RECEIVER_CLOSED")||
     WaitForSingleObject(pi.hProcess,2000)!=WAIT_OBJECT_0||!GetExitCodeProcess(pi.hProcess,&exit_code)||exit_code)goto done;
  ok=TRUE;
done:
  /* Collect exit BEFORE terminating, then drain after actual exit.
   * No return/stack release while an uncertain receiver still runs. */
  if(pi.hProcess){
    DWORD before=~0U,after=~0U;
    GetExitCodeProcess(pi.hProcess,&before);
    BOOL retired=read->identity.remote?nx_transfer_retire_bounded(read,2000):
      nx_owned_receiver_retire_bounded(pi.hProcess,job,2000);
    if(!retired){
      lab_quarantine();node_failure="NODE_RECEIVER_RETIRE_QUARANTINED";
      lab_node_drain(pipe_owner.output.read_end,"STDOUT_TAIL",&budget);
      lab_node_drain(pipe_owner.errors.read_end,"STDERR_TAIL",&budget);
      return FALSE; /* all original owner/pipe/guard slots retained */
    }
    GetExitCodeProcess(pi.hProcess,&after);
    char exit_text[128];int exit_len=sprintf_s(exit_text,sizeof(exit_text),"before=%lu after=%lu result=%s",
      (unsigned long)before,(unsigned long)after,ok?"PASS":node_failure);
    if(exit_len>0)lab_node_trace("CHILD_EXIT",exit_text,(DWORD)exit_len);
  }
  lab_node_drain(pipe_owner.output.read_end,"STDOUT_TAIL",&budget);
  lab_node_drain(pipe_owner.errors.read_end,"STDERR_TAIL",&budget);
  if(!budget)lab_node_trace("OUTPUT_LIMIT","8192",4);
  if(!(target?nx_transfer_target_stage_readback_close(&stage):nx_transfer_process_readback_close(&source.read))){
    lab_quarantine();node_failure="NODE_RECEIVER_CLOSE_QUARANTINED";return FALSE;
  }
  if(pi.hProcess)CloseHandle(pi.hProcess);if(pi.hThread)CloseHandle(pi.hThread);
  if(job)CloseHandle(job);job=NULL;ZeroMemory(&pi,sizeof(pi));
  nx_v6_close_channel(&pipe_owner.input);nx_v6_close_channel(&pipe_owner.output);nx_v6_close_channel(&pipe_owner.errors);
  if(attrs)DeleteProcThreadAttributeList(list);if(list)HeapFree(GetProcessHeap(),0,list);
  return ok;
}
/* New delta only: independently held receipt directory and persisted
 * receipt object, and close after local finish while receiver still lives.
 * No signed runtime, mutation admission or settlement assertion. */
static const char *receipt_failure="RECEIPT_CUSTODY_SETUP_DENIED";
static BOOL lab_receipt_custody(NX_SCM_IDENTITY *identity,const wchar_t *parent){
  static NX_TRANSFER_TARGET_STAGE_READBACK t={0};
  static NX_TRANSFER_RECEIPT_READBACK r={0},alias={0},wrong={0},late={0};
  static HANDLE job=NULL,writer=NULL;HANDLE remote=NULL;static PROCESS_INFORMATION pi={0};STARTUPINFOEXW si={0};
  SIZE_T bytes=0;BOOL attrs=FALSE,ok=FALSE;LPPROC_THREAD_ATTRIBUTE_LIST list=NULL;
  JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits={0};
  wchar_t stage[PATH_CAP],dir[PATH_CAP],receipt_dir[PATH_CAP],receipt[PATH_CAP],same[PATH_CAP],late_path[PATH_CAP];
  FILE_ID_INFO stage_id={0},parent_id={0},receipt_id={0},receipt_parent={0};
  if(swprintf_s(dir,PATH_CAP,L"%ls\\new-stage",parent)<0||
     swprintf_s(receipt_dir,PATH_CAP,L"%ls\\new-receipts",parent)<0||
     swprintf_s(stage,PATH_CAP,L"%ls\\stage.part",dir)<0||
     swprintf_s(receipt,PATH_CAP,L"%ls\\original.json",receipt_dir)<0||
     swprintf_s(same,PATH_CAP,L"%ls\\alias.json",dir)<0||
     swprintf_s(late_path,PATH_CAP,L"%ls\\late.json",receipt_dir)<0)goto done;
  HANDLE file=CreateFileW(stage,FILE_READ_ATTRIBUTES,FILE_SHARE_READ,NULL,OPEN_EXISTING,0,NULL);
  if(file==INVALID_HANDLE_VALUE)goto done;
  BOOL got=GetFileInformationByHandleEx(file,FileIdInfo,&stage_id,sizeof(stage_id));CloseHandle(file);if(!got)goto done;
  file=CreateFileW(dir,FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE,NULL,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS,NULL);
  if(file==INVALID_HANDLE_VALUE)goto done;
  got=GetFileInformationByHandleEx(file,FileIdInfo,&parent_id,sizeof(parent_id));CloseHandle(file);if(!got)goto done;
  file=CreateFileW(receipt_dir,FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE,NULL,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS,NULL);
  if(file==INVALID_HANDLE_VALUE)goto done;
  got=GetFileInformationByHandleEx(file,FileIdInfo,&receipt_parent,sizeof(receipt_parent));CloseHandle(file);if(!got)goto done;
  if(!nx_transfer_target_stage_pin_parent(&t,stage,&parent_id))goto done;
  job=CreateJobObjectW(NULL,NULL);if(!job)goto done;
  limits.BasicLimitInformation.LimitFlags=JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
  if(!SetInformationJobObject(job,JobObjectExtendedLimitInformation,&limits,sizeof(limits)))goto done;
  InitializeProcThreadAttributeList(NULL,1,0,&bytes);if(!bytes)goto done;
  list=HeapAlloc(GetProcessHeap(),0,bytes);if(!list||!InitializeProcThreadAttributeList(list,1,0,&bytes))goto done;attrs=TRUE;
  if(!UpdateProcThreadAttribute(list,0,PROC_THREAD_ATTRIBUTE_JOB_LIST,&job,sizeof(job),NULL,NULL))goto done;
  si.StartupInfo.cb=sizeof(si);si.lpAttributeList=list;
  if(!CreateProcessW(identity->image,NULL,NULL,NULL,FALSE,CREATE_SUSPENDED|CREATE_NO_WINDOW|
     EXTENDED_STARTUPINFO_PRESENT,NULL,NULL,&si.StartupInfo,&pi))goto done;
  ULONGLONG until=GetTickCount64()+5000;
  if(!nx_transfer_process_readback_open(&t.read,identity,&pi.hProcess,&job,identity->image,stage,&stage_id,
    0,NX_TRANSFER_DEFAULT_BYTES,until,&remote))goto done;
  receipt_failure="RECEIPT_NAMESPACE_ALIAS_OR_WRONG_ID_ACCEPTED";
  if(nx_transfer_receipt_directory_open(&alias,&t,same,&parent_id)||
     nx_transfer_receipt_directory_open(&wrong,&t,receipt,&stage_id))goto done;
  receipt_failure="RECEIPT_NAMESPACE_OR_ABSENT_READBACK_DENIED";
  if(!nx_transfer_receipt_directory_open(&r,&t,receipt,&receipt_parent)||
     !nx_transfer_receipt_absent_readback(&r)||
     !nx_transfer_receipt_directory_open(&late,&t,late_path,&receipt_parent)||
     !nx_transfer_receipt_absent_readback(&late))goto done;
  /* Trusted LAB writer can still create a name. Absence is only readback.
   * The late observation must poison; removing the name cannot heal it. */
  receipt_failure="RECEIPT_LATE_NAME_NOT_STICKY";
  if(!lab_write(late_path,"late")||nx_transfer_receipt_absent_readback(&late)||!late.failed||
     !DeleteFileW(late_path)||nx_transfer_receipt_absent_readback(&late))goto done;
  receipt_failure="RECEIPT_OBJECT_HOLD_DENIED";
  /* Fixture-only explicit protected DACL, matching existing native policy.
   * Inherited-only receipt DACL would not prove the production verifier. */
  PSECURITY_DESCRIPTOR receipt_sd=NULL;
  if(!ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:P(A;;FA;;;SY)(A;;FA;;;BA)",
    SDDL_REVISION_1,&receipt_sd,NULL))goto done;
  SECURITY_ATTRIBUTES sa={sizeof(sa),receipt_sd,FALSE};DWORD written=0;
  writer=CreateFileW(receipt,GENERIC_READ|GENERIC_WRITE,FILE_SHARE_READ,&sa,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,NULL);
  LocalFree(receipt_sd);
  if(writer==INVALID_HANDLE_VALUE){writer=NULL;goto done;}
  BOOL wrote=WriteFile(writer,"receipt",7,&written,NULL)&&written==7&&FlushFileBuffers(writer);
  BYTE bytes_sha[32];HANDLE original_guard=NULL;
  if(!wrote||!GetFileInformationByHandleEx(writer,FileIdInfo,&receipt_id,sizeof(receipt_id))||
     !nx_installer_sha256((const BYTE*)"receipt",7,bytes_sha)||
     !DuplicateHandle(GetCurrentProcess(),writer,GetCurrentProcess(),&original_guard,GENERIC_READ,FALSE,0))goto done;
  /* No original close before handoff: compare the original kernel object,
   * and move the CREATE_NEW writer slot into host custody. */
  BOOL handed=nx_transfer_receipt_original_handoff(&r,&writer,&receipt_id,7,bytes_sha)&&!writer&&
     nx_installer_same_kernel_file(original_guard,r.original_writer)&&
     nx_installer_same_kernel_file(original_guard,r.receipt.file.file);
  CloseHandle(original_guard);if(!handed||!nx_transfer_receipt_combined_retained(&r)||
     !lab_write_denied(receipt)||!lab_write_denied(stage))goto done;
  receipt_failure="RECEIPT_EARLY_RELEASE_ACCEPTED";
  if(nx_transfer_receipt_readback_close(&r)||nx_transfer_target_stage_readback_close(&t)||
     !r.receipt.file.file||!r.directory.file||!t.read.identity.guard||!t.parent_acl||
     !nx_transfer_process_readback_live(&t.read))goto done;
  /* Explicit failed retirement observation: actual suspended receiver has
   * not exited. Sticky quarantine must preserve combined original custody. */
  receipt_failure="RECEIPT_RETIRE_QUARANTINE_DENIED";
  if(nx_transfer_retirement_observed(&t.read)||!t.read.quarantined||!t.read.failed||
     !nx_transfer_receipt_combined_retained(&r)||!lab_write_denied(stage)||!lab_write_denied(receipt))goto done;
  HANDLE foreign_job=CreateJobObjectW(NULL,NULL);
  if(!foreign_job)goto done;
  HANDLE saved_job=job;job=foreign_job;
  BOOL wrong_denied=!nx_transfer_retire_bounded(&t.read,0);
  job=saved_job;CloseHandle(foreign_job);
  if(!wrong_denied||WaitForSingleObject(pi.hProcess,0)!=WAIT_TIMEOUT||
     !nx_transfer_receipt_combined_retained(&r))goto done;
  receipt_failure="RECEIPT_BOUNDED_RETIRE_OR_COMBINED_HOLD_DENIED";
  if(!nx_transfer_retire_bounded(&t.read,2000)||!nx_transfer_retirement_observed(&t.read)||
     !t.read.quarantined||nx_transfer_target_stage_readback_close(&t)||
     !nx_transfer_receipt_combined_retained(&r)||!lab_write_denied(stage)||!lab_write_denied(receipt))goto done;
  /* LAB explicit owner cleanup only, not a settlement or permanent fence.
   * Release receipt dependents first; original stage and Job last. */
  if(!nx_transfer_receipt_readback_close(&late)||!nx_transfer_receipt_readback_close(&r)||
     r.receipt.file.file||r.directory.file||r.original_writer||
     !nx_transfer_target_stage_readback_close(&t)||t.parent_acl||t.read.identity.remote)goto done;
  ok=TRUE;
done:
  if(pi.hProcess){
    BOOL retired=t.read.identity.remote?nx_transfer_retire_bounded(&t.read,2000):
      nx_owned_receiver_retire_bounded(pi.hProcess,job,2000);
    if(!retired){lab_quarantine();receipt_failure="RECEIPT_RETIRE_QUARANTINED";return FALSE;}
  }
  if(!nx_transfer_receipt_readback_close(&r)||!nx_transfer_receipt_readback_close(&alias)||
     !nx_transfer_receipt_readback_close(&wrong)||!nx_transfer_receipt_readback_close(&late)||
     !nx_transfer_target_stage_readback_close(&t)){
    lab_quarantine();receipt_failure="RECEIPT_CLOSE_QUARANTINED";return FALSE;
  }
  if(writer){CloseHandle(writer);writer=NULL;}
  if(pi.hProcess)CloseHandle(pi.hProcess);if(pi.hThread)CloseHandle(pi.hThread);
  if(job)CloseHandle(job);if(attrs)DeleteProcThreadAttributeList(list);if(list)HeapFree(GetProcessHeap(),0,list);
  return ok;
}
/* Worker owner cleanup delta only: real owned suspended child and Job,
 * image/ancestor guard and private pipes. No signature or startup grant. */
static const char *worker_retire_failure="WORKER_RETIRE_SETUP_DENIED";
static BOOL lab_worker_retirement(NX_SCM_IDENTITY *identity,const wchar_t *parent){
  static NX_WORKER_LAUNCH owner={0};static PROCESS_INFORMATION pi={0};
  HANDLE foreign=NULL;STARTUPINFOEXW si={0};SIZE_T bytes=0;BOOL attrs=FALSE,ok=FALSE;
  LPPROC_THREAD_ATTRIBUTE_LIST list=NULL;JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits={0};
  wchar_t image[PATH_CAP],dir[PATH_CAP];BYTE sha[32];
  if(swprintf_s(dir,PATH_CAP,L"%ls\\payload",parent)<0||
     swprintf_s(image,PATH_CAP,L"%ls\\alpha.bin",dir)<0||
     !nx_installer_sha256((const BYTE*)"alpha",5,sha)||!nx_v6_hold_file(image,sha,&owner.image))goto done;
  owner.parent_acl=CreateFileW(dir,READ_CONTROL|FILE_LIST_DIRECTORY|FILE_READ_ATTRIBUTES,
    FILE_SHARE_READ|FILE_SHARE_WRITE,NULL,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,NULL);
  if(owner.parent_acl==INVALID_HANDLE_VALUE||!nx_v6_open_channel(&owner.input)||!nx_v6_open_channel(&owner.output)||
     !nx_v6_open_channel(&owner.errors))goto done;
  owner.job=CreateJobObjectW(NULL,NULL);if(!owner.job)goto done;
  limits.BasicLimitInformation.LimitFlags=JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
  if(!SetInformationJobObject(owner.job,JobObjectExtendedLimitInformation,&limits,sizeof(limits)))goto done;
  InitializeProcThreadAttributeList(NULL,1,0,&bytes);if(!bytes)goto done;
  list=HeapAlloc(GetProcessHeap(),0,bytes);if(!list||!InitializeProcThreadAttributeList(list,1,0,&bytes))goto done;attrs=TRUE;
  if(!UpdateProcThreadAttribute(list,0,PROC_THREAD_ATTRIBUTE_JOB_LIST,&owner.job,sizeof(owner.job),NULL,NULL))goto done;
  si.StartupInfo.cb=sizeof(si);si.lpAttributeList=list;
  if(!CreateProcessW(identity->image,NULL,NULL,NULL,FALSE,CREATE_SUSPENDED|CREATE_NO_WINDOW|
     EXTENDED_STARTUPINFO_PRESENT,NULL,NULL,&si.StartupInfo,&pi))goto done;
  owner.process=pi.hProcess;
  if(!DuplicateHandle(GetCurrentProcess(),owner.job,GetCurrentProcess(),&owner.retirement_job_guard,0,FALSE,DUPLICATE_SAME_ACCESS)||
     !DuplicateHandle(GetCurrentProcess(),owner.process,GetCurrentProcess(),&owner.retirement_process_guard,0,FALSE,DUPLICATE_SAME_ACCESS))goto done;
  worker_retire_failure="WORKER_WRONG_JOB_CLEANUP_ACCEPTED";
  foreign=CreateJobObjectW(NULL,NULL);if(!foreign)goto done;
  HANDLE saved=owner.job;owner.job=foreign;
  BOOL denied=!nx_worker_launch_close(&owner)&&owner.retirement_quarantined&&owner.unknown;
  owner.job=saved;CloseHandle(foreign);foreign=NULL;
  if(!denied||!owner.image.file||!owner.parent_acl||!owner.input.read_end||!owner.output.write_end||
     !nx_worker_retirement_slots_match(&owner)||!lab_write_denied(image)||
     WaitForSingleObject(owner.process,0)!=WAIT_TIMEOUT)goto done;
  worker_retire_failure="WORKER_QUARANTINE_RETRY_RELEASED";
  if(nx_worker_launch_close(&owner)||!owner.image.file||!owner.job||!owner.process||
     WaitForSingleObject(owner.process,0)!=WAIT_TIMEOUT||!lab_write_denied(image))goto done;
  worker_retire_failure="WORKER_EXPLICIT_RETIRE_OR_FINAL_CLOSE_DENIED";
  /* Explicit fixture-owned retirement, not an external authority or
   * permanent fence. Quarantined close itself never retries termination. */
  if(!nx_owned_receiver_retire_bounded(owner.retirement_process_guard,owner.retirement_job_guard,2000)||
     !nx_worker_launch_close(&owner)||owner.image.file||owner.job||owner.process||
     owner.retirement_job_guard||owner.retirement_process_guard||!owner.unknown||!owner.retirement_quarantined)goto done;
  pi.hProcess=NULL;ok=TRUE;
done:
  if(foreign)CloseHandle(foreign);
  if(!ok&&owner.process){
    if(!nx_worker_retirement_slots_match(&owner)||
       !nx_owned_receiver_retire_bounded(owner.retirement_process_guard,owner.retirement_job_guard,2000)||
       !nx_worker_launch_close(&owner)){
      lab_quarantine();worker_retire_failure="WORKER_RETIRE_QUARANTINED";return FALSE;
    }
    pi.hProcess=NULL;
  }else if(!ok&&!nx_worker_launch_close(&owner)){
    lab_quarantine();worker_retire_failure="WORKER_CLOSE_QUARANTINED";return FALSE;
  }
  if(pi.hThread)CloseHandle(pi.hThread);
  if(attrs)DeleteProcThreadAttributeList(list);if(list)HeapFree(GetProcessHeap(),0,list);
  return ok;
}
static void WINAPI service_main(DWORD argc,LPWSTR *argv){
  (void)argc;(void)argv;
  deadline=GetTickCount64()+60000;
  status_handle=RegisterServiceCtrlHandlerExW(service_name,control_handler,NULL);if(!status_handle)return;
  report_status(SERVICE_START_PENDING,0);
  wchar_t image[PATH_CAP],parent[PATH_CAP],root[PATH_CAP],a[PATH_CAP],b[PATH_CAP],extra[PATH_CAP],late[PATH_CAP],result[PATH_CAP];
  DWORD n=GetModuleFileNameW(NULL,image,PATH_CAP);
  if(!n||n>=PATH_CAP||wcscpy_s(parent,PATH_CAP,image)){report_status(SERVICE_STOPPED,ERROR_INVALID_DATA);return;}
  wchar_t *slash=wcsrchr(parent,L'\\');if(!slash){report_status(SERVICE_STOPPED,ERROR_INVALID_DATA);return;}*slash=0;
  if(swprintf_s(root,PATH_CAP,L"%ls\\payload",parent)<0||swprintf_s(a,PATH_CAP,L"%ls\\alpha.bin",root)<0||
     swprintf_s(b,PATH_CAP,L"%ls\\sub\\beta.bin",root)<0||swprintf_s(extra,PATH_CAP,L"%ls\\extra.bin",root)<0||
     swprintf_s(late,PATH_CAP,L"%ls\\sub\\late",root)<0||
     swprintf_s(result,PATH_CAP,L"%ls\\result.txt",parent)<0){report_status(SERVICE_STOPPED,ERROR_INVALID_DATA);return;}
  report_status(SERVICE_RUNNING,0);
  static NX_SCM_IDENTITY identity={0};NX_SCM_INVENTORY inventory={0},second={0},third={0};NX_SCM_FILE_PIN pins[2]={0};
  const char *out="SCM_IDENTITY_DENIED";
  if(!nx_scm_identity_open(&identity,service_name,image)||!nx_scm_identity_live(&identity))goto done;
  out="INVENTORY_PIN_DENIED";
  if(!lab_pin(&pins[0],a,"alpha")||!lab_pin(&pins[1],b,"beta"))goto done;
  /* The new exact workflow runs only the new positive observer case.
   * Old namespace fixture stays available for future inventory changes. */
  wchar_t marker[PATH_CAP];
  if(swprintf_s(marker,PATH_CAP,L"%ls\\observer-only",parent)<0)goto done;
  wchar_t fd_marker[PATH_CAP];
  if(swprintf_s(fd_marker,PATH_CAP,L"%ls\\ledger-view-only",parent)<0)goto done;
  wchar_t process_marker[PATH_CAP];
  if(swprintf_s(process_marker,PATH_CAP,L"%ls\\process-view-only",parent)<0)goto done;
  wchar_t transfer_marker[PATH_CAP];
  if(swprintf_s(transfer_marker,PATH_CAP,L"%ls\\transfer-process-only",parent)<0)goto done;
  wchar_t worker_marker[PATH_CAP];
  if(swprintf_s(worker_marker,PATH_CAP,L"%ls\\worker-retirement-only",parent)<0)goto done;
  if(GetFileAttributesW(worker_marker)!=INVALID_FILE_ATTRIBUTES){
    if(!lab_worker_retirement(&identity,parent)){out=worker_retire_failure;goto done;}
    out="NX_SCM_CUSTODY worker_wrong_job_quarantine_explicit_retire_and_final_close PASS";
    goto done;
  }
  wchar_t receipt_marker[PATH_CAP];
  if(swprintf_s(receipt_marker,PATH_CAP,L"%ls\\original-receipt-handoff-only",parent)<0)goto done;
  if(GetFileAttributesW(receipt_marker)!=INVALID_FILE_ATTRIBUTES){
    if(!lab_receipt_custody(&identity,parent)){out=receipt_failure;goto done;}
    out="NX_SCM_CUSTODY original_receipt_kernel_handoff_combined_retirement_quarantine PASS";
    goto done;
  }
  wchar_t node_marker[PATH_CAP];
  if(swprintf_s(node_marker,PATH_CAP,L"%ls\\receiver-node-only",parent)<0)goto done;
  if(GetFileAttributesW(node_marker)!=INVALID_FILE_ATTRIBUTES){
    BOOL source_ok=lab_node_receiver(&identity,parent,FALSE);
    const char *source_failure=node_failure;
    BOOL target_ok=!lab_is_quarantined()&&lab_node_receiver(&identity,parent,TRUE);
    if(!source_ok||!target_ok){out=!source_ok?source_failure:node_failure;goto done;}
    out="NX_SCM_CUSTODY actual_node_receiver_borrowed_source_and_target_readback PASS";
    goto done;
  }
  if(GetFileAttributesW(transfer_marker)!=INVALID_FILE_ATTRIBUTES){
    out="TRANSFER_PROCESS_READBACK_DENIED";
    if(!lab_transfer_process(&identity,parent)){out=transfer_failure;goto done;}
    out="NX_SCM_CUSTODY transfer_4gib_source_empty_stage_remote_identity_original_owner_denial PASS";
    goto done;
  }
  wchar_t lifetime_marker[PATH_CAP];
  if(swprintf_s(lifetime_marker,PATH_CAP,L"%ls\\observer-lifetime-only",parent)<0)goto done;
  if(GetFileAttributesW(lifetime_marker)!=INVALID_FILE_ATTRIBUTES){
    static char scenario_result[96];
    for(DWORD scenario=0;scenario<5;scenario++){
      if(!lab_process_view(&identity,root,parent,pins,scenario)){
        sprintf_s(scenario_result,sizeof(scenario_result),"OBSERVER_FAILURE_LIFETIME_DENIED scenario=%lu",(unsigned long)scenario);
        out=scenario_result;goto done;
      }
    }
    out="NX_SCM_CUSTODY observer_wrong_slot_early_close_explicit_finish_premature_finish_exit_5of5 PASS";
    goto done;
  }
  if(GetFileAttributesW(process_marker)!=INVALID_FILE_ATTRIBUTES){
    out="OBSERVER_PROCESS_VIEW_DENIED";
    if(!lab_process_view(&identity,root,parent,pins,4))goto done;
    out="NX_SCM_CUSTODY remote_process_object_ledger_and_exit_denial PASS";
    goto done;
  }
  if(GetFileAttributesW(fd_marker)!=INVALID_FILE_ATTRIBUTES){
    out="LEDGER_CRT_VIEW_DENIED";
    if(!lab_ledger_view(&identity,root,parent,pins))goto done;
    out="NX_SCM_CUSTODY ledger_crt_duplicate_raw_identity_substitution_and_owner_lifetime PASS";
    goto done;
  }
  if(GetFileAttributesW(marker)!=INVALID_FILE_ATTRIBUTES){
    out="OBSERVER_FIVE_STAGE_LOCAL_HOLD_DENIED";
    if(!lab_observer_files(&identity,root,parent,pins))goto done;
    out="NX_SCM_CUSTODY observer_five_stage_local_hold_distinct_raw_codec_and_early_exit_denial PASS";
    goto done;
  }
  out="INVENTORY_HOLD_DENIED";
  if(!nx_scm_inventory_hold(&inventory,root,pins,2)||inventory.found!=2||inventory.dir_count!=2||
     inventory.bytes!=9||!nx_scm_inventory_live(&inventory))goto done;
  out="INVENTORY_MEASUREMENT_DENIED";
  BYTE measured[32],expected[32]={
    0x94,0xf7,0x46,0x2a,0x21,0x74,0x0d,0xcf,0x37,0x7e,0x87,0x7d,0xc0,0x29,0xac,0x31,
    0x2c,0x72,0xd8,0x1e,0x12,0x16,0x90,0xbe,0x53,0xeb,0x8a,0x13,0x04,0x95,0xee,0x7a};
  NX_SCM_RUNTIME_OWNER empty={0};NX_SCM_RUNTIME_MEASUREMENT observation={0};
  if(!nx_scm_inventory_measure(&inventory,measured)||memcmp(measured,expected,32)||
     nx_scm_runtime_owner_measure(&empty,&observation))goto done;
  out="INVENTORY_COMPETING_WRITER_NOT_DENIED";
  if(!lab_write_denied(a)||!lab_write_denied(b)||!nx_scm_identity_live(&identity))goto done;
  out="LIVE_UNLISTED_FILE_SETUP_DENIED";
  if(!lab_write(extra,"extra"))goto done;
  out="LIVE_UNLISTED_FILE_ACCEPTED";
  if(nx_scm_inventory_measure(&inventory,measured)||!inventory.failed||nx_ordinary_nonzero(measured))goto done;
  out="LIVE_NAMESPACE_FAILURE_NOT_STICKY";
  if(!DeleteFileW(extra)||nx_scm_inventory_live(&inventory))goto done;
  nx_scm_inventory_close(&inventory);
  out="UNLISTED_FILE_SETUP_DENIED";
  if(!lab_write(extra,"extra"))goto done;
  out="UNLISTED_FILE_ACCEPTED";
  if(nx_scm_inventory_hold(&second,root,pins,2))goto done;
  if(!DeleteFileW(extra))goto done;
  out="LATE_SUBDIRECTORY_HOLD_DENIED";
  if(!nx_scm_inventory_hold(&third,root,pins,2))goto done;
  out="LATE_SUBDIRECTORY_SETUP_DENIED";
  if(!CreateDirectoryW(late,NULL))goto done;
  out="LATE_SUBDIRECTORY_ACCEPTED";
  if(nx_scm_inventory_measure(&third,measured)||!third.failed||nx_ordinary_nonzero(measured))goto done;
  out="LATE_SUBDIRECTORY_FAILURE_NOT_STICKY";
  if(!RemoveDirectoryW(late)||nx_scm_inventory_live(&third))goto done;
  out="OBSERVER_UNPROVISIONED_ACCEPTED";
  NX_INSTALLER_OBSERVER_HOLD hold={0};NX_WORKER_LAUNCH owner={0};
  NX_INSTALLER_LOCAL_HELD_MEASUREMENT local={0};NX_HELD_FILE ledger={0};
  if(nx_installer_observer_hold_begin(&hold,&owner,&ledger,2500)||!hold.failed||
     nx_installer_observer_hold_stage(&hold,NX_OBSERVER_BEFORE_MEASUREMENT,&local)||
     nx_ordinary_nonzero(local.ledger_sha))goto done;
  out="NX_SCM_CUSTODY measurement_late_file_late_subdirectory_sticky_and_unprovisioned_observer_denial PASS";
done:
  if(!lab_is_quarantined()){
    nx_scm_inventory_close(&third);nx_scm_inventory_close(&second);nx_scm_inventory_close(&inventory);nx_scm_identity_close(&identity);
    RemoveDirectoryW(late);DeleteFileW(extra);
  }
  if(parent_trace_len){
    wchar_t trace[PATH_CAP];
    if(swprintf_s(trace,PATH_CAP,L"%ls\\native-parent-trace.txt",parent)<0||!lab_write(trace,parent_trace))
      out="NATIVE_PARENT_TRACE_WRITE_DENIED";
  }
  if(node_trace_len){
    wchar_t trace[PATH_CAP];
    if(swprintf_s(trace,PATH_CAP,L"%ls\\node-receiver-trace.txt",parent)<0||!lab_write(trace,node_trace))
      out="NODE_TRACE_WRITE_DENIED";
  }
  lab_write(result,out);
  /* Only the disposable hosted service: quarantine is a failed job,
   * not normal STOPPED/cleanup. Keep static context until the disposable
   * VM is destroyed; refuse new work/STOP-as-release. Retirement itself
   * has already returned in bounded time. */
  if(lab_is_quarantined()){
    report_status(SERVICE_RUNNING,ERROR_INVALID_DATA);
    for(;;)Sleep(250);
  }
  Sleep(200);
  report_status(SERVICE_STOPPED,!strncmp(out,"NX_SCM_CUSTODY ",15)?0:ERROR_INVALID_DATA);
}
/* Raw ACL comparisons in the disposable fixture only. No ancestor mutation.
 * Use the same handle and native checker; managed Get-Acl can omit ACEs. */
static BOOL lab_raw_dir(const wchar_t *path){
  HANDLE h=CreateFileW(path,READ_CONTROL|FILE_LIST_DIRECTORY|FILE_READ_ATTRIBUTES,
    FILE_SHARE_READ|FILE_SHARE_WRITE,NULL,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,NULL);
  if(h==INVALID_HANDLE_VALUE)return FALSE;
  FILE_ID_INFO id={0};BOOL ok=nx_no_reparse(h)&&GetFileInformationByHandleEx(h,FileIdInfo,&id,sizeof(id));
  if(ok)lab_parent_inspect(h,&id,&id,nx_supervisor_protected_file_acl(h));
  CloseHandle(h);return ok;
}
/* Only repair the exact demonstrated disposable fixture defect. This is
 * never compiled into a product. No changes to trusted SID/ACE policy.
 * Refuse unexpected descriptors rather than erase arbitrary permissions. */
static BOOL lab_fix_root_acl(const wchar_t *root){
  HANDLE h=CreateFileW(root,READ_CONTROL|WRITE_DAC|FILE_LIST_DIRECTORY|FILE_READ_ATTRIBUTES,
    FILE_SHARE_READ|FILE_SHARE_WRITE,NULL,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,NULL);
  if(h==INVALID_HANDLE_VALUE)return FALSE;
  PSECURITY_DESCRIPTOR sd=NULL,replacement=NULL;PSID owner=NULL,ow=NULL;PACL dacl=NULL,new_acl=NULL;
  SECURITY_DESCRIPTOR_CONTROL control=0;DWORD revision=0;FILE_ID_INFO id={0},after={0};
  BOOL ok=FALSE,present=FALSE,defaulted=FALSE;
  DWORD trusted=0,extra=0;
  if(!nx_no_reparse(h)||!GetFileInformationByHandleEx(h,FileIdInfo,&id,sizeof(id))||
     GetSecurityInfo(h,SE_FILE_OBJECT,OWNER_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION,&owner,NULL,&dacl,NULL,&sd)!=ERROR_SUCCESS||
     !sd||!IsValidSecurityDescriptor(sd)||!nx_supervisor_trusted_sid(owner)||!dacl||!IsValidAcl(dacl)||
     !GetSecurityDescriptorControl(sd,&control,&revision)||!(control&SE_DACL_PROTECTED)||
     !ConvertStringSidToSidW(L"S-1-3-4",&ow))goto done;
  lab_parent_inspect(h,&id,&id,nx_supervisor_protected_file_acl(h));
  for(DWORD n=0;n<dacl->AceCount;n++){
    void *p=NULL;if(!GetAce(dacl,n,&p)||!p)goto done;
    ACCESS_ALLOWED_ACE *ace=(ACCESS_ALLOWED_ACE*)p;PSID sid=(PSID)&ace->SidStart;
    if(ace->Header.AceType!=ACCESS_ALLOWED_ACE_TYPE||ace->Header.AceSize<sizeof(*ace)||
       !IsValidSid(sid)||GetLengthSid(sid)>(DWORD)ace->Header.AceSize-(DWORD)FIELD_OFFSET(ACCESS_ALLOWED_ACE,SidStart)||
       ace->Mask!=FILE_ALL_ACCESS)goto done;
    if(ace->Header.AceFlags==(OBJECT_INHERIT_ACE|CONTAINER_INHERIT_ACE)&&IsWellKnownSid(sid,WinLocalSystemSid)){
      if(trusted&1)goto done;trusted|=1;
    }else if(ace->Header.AceFlags==(OBJECT_INHERIT_ACE|CONTAINER_INHERIT_ACE)&&IsWellKnownSid(sid,WinBuiltinAdministratorsSid)){
      if(trusted&2)goto done;trusted|=2;
    }else if(ace->Header.AceFlags==INHERIT_ONLY_ACE&&EqualSid(sid,ow)){extra++;}
    else goto done;
  }
  if(trusted!=3||extra>1)goto done;
  if(extra){
    if(!ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)",
        SDDL_REVISION_1,&replacement,NULL)||
       !GetSecurityDescriptorDacl(replacement,&present,&new_acl,&defaulted)||!present||!new_acl||
       SetSecurityInfo(h,SE_FILE_OBJECT,DACL_SECURITY_INFORMATION|PROTECTED_DACL_SECURITY_INFORMATION,
         NULL,NULL,new_acl,NULL)!=ERROR_SUCCESS)goto done;
  }
  if(!GetFileInformationByHandleEx(h,FileIdInfo,&after,sizeof(after))||!nx_r6_archive_same_id(&id,&after))goto done;
  lab_parent_inspect(h,&id,&after,nx_supervisor_protected_file_acl(h));
  if(sd){LocalFree(sd);sd=NULL;}owner=NULL;dacl=NULL;
  if(GetSecurityInfo(h,SE_FILE_OBJECT,OWNER_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION,&owner,NULL,&dacl,NULL,&sd)!=ERROR_SUCCESS||
     !sd||!dacl||!IsValidAcl(dacl)||dacl->AceCount!=2||!nx_supervisor_trusted_sid(owner))goto done;
  trusted=0;
  for(DWORD n=0;n<dacl->AceCount;n++){
    void *p=NULL;if(!GetAce(dacl,n,&p)||!p)goto done;
    ACCESS_ALLOWED_ACE *ace=(ACCESS_ALLOWED_ACE*)p;PSID sid=(PSID)&ace->SidStart;
    if(ace->Header.AceType!=ACCESS_ALLOWED_ACE_TYPE||ace->Header.AceSize<sizeof(*ace)||
       !IsValidSid(sid)||GetLengthSid(sid)>(DWORD)ace->Header.AceSize-(DWORD)FIELD_OFFSET(ACCESS_ALLOWED_ACE,SidStart)||
       ace->Mask!=FILE_ALL_ACCESS||ace->Header.AceFlags!=(OBJECT_INHERIT_ACE|CONTAINER_INHERIT_ACE))goto done;
    if(IsWellKnownSid(sid,WinLocalSystemSid))trusted|=1;
    else if(IsWellKnownSid(sid,WinBuiltinAdministratorsSid))trusted|=2;
    else goto done;
  }
  ok=trusted==3&&nx_supervisor_protected_file_acl(h);
  if(ok)printf("NX_LAB_RAW_ROOT_DACL PASS repaired=%lu\n",(unsigned long)extra);
done:
  if(ow)LocalFree(ow);if(sd)LocalFree(sd);if(replacement)LocalFree(replacement);CloseHandle(h);return ok;
}
/* Read-only diagnostic in the very same disposable executable and root.
 * Never a service/production mode; no path argument, no ACL mutation. */
static BOOL lab_runner_parent_probe(BOOL provision){
  wchar_t root[PATH_CAP],marker[PATH_CAP],stage[PATH_CAP],bad[PATH_CAP];
  DWORD n=GetModuleFileNameW(NULL,root,PATH_CAP);
  if(!n||n>=PATH_CAP)return FALSE;
  wchar_t *slash=wcsrchr(root,L'\\');if(!slash)return FALSE;*slash=0;
  if(swprintf_s(marker,PATH_CAP,L"%ls\\transfer-process-only",root)<0||
     GetFileAttributesW(marker)==INVALID_FILE_ATTRIBUTES||
     swprintf_s(stage,PATH_CAP,L"%ls\\stage.part",root)<0||
     swprintf_s(bad,PATH_CAP,L"%ls\\negative-parent\\stage.part",root)<0)return FALSE;
  wchar_t ancestor[PATH_CAP],mode700[PATH_CAP],mode777[PATH_CAP];
  if(wcscpy_s(ancestor,PATH_CAP,root)||
     swprintf_s(mode700,PATH_CAP,L"%ls\\mode700",root)<0||
     swprintf_s(mode777,PATH_CAP,L"%ls\\mode777",root)<0)return FALSE;
  wchar_t *end=wcsrchr(ancestor,L'\\');if(!end||end==ancestor+2)return FALSE;*end=0;
  if(!lab_raw_dir(ancestor)||!lab_raw_dir(root)||!lab_raw_dir(mode700)||!lab_raw_dir(mode777))return FALSE;
  if(provision){
    BOOL ok=lab_fix_root_acl(root);
    fputs(parent_trace,stdout);fflush(stdout);
    return ok;
  }
  const wchar_t *paths[]={bad,stage};
  for(DWORD k=0;k<2;k++){
    wchar_t parent[PATH_CAP];FILE_ID_INFO expected={0};NX_TRANSFER_TARGET_STAGE_READBACK t={0};
    if(wcscpy_s(parent,PATH_CAP,paths[k]))return FALSE;
    wchar_t *parent_end=wcsrchr(parent,L'\\');if(!parent_end)return FALSE;*parent_end=0;
    HANDLE dir=CreateFileW(parent,FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE,NULL,
      OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,NULL);
    if(dir==INVALID_HANDLE_VALUE)return FALSE;
    BOOL ok=GetFileInformationByHandleEx(dir,FileIdInfo,&expected,sizeof(expected));CloseHandle(dir);
    if(!ok)return FALSE;
    BOOL accepted=nx_transfer_target_stage_pin_parent(&t,paths[k],&expected);
    if(t.parent_acl)CloseHandle(t.parent_acl);
    if(!accepted&&t.parent_check!=NX_PARENT_ACL)return FALSE;
  }
  if(!parent_trace_len)return FALSE;
  fputs(parent_trace,stdout);return fflush(stdout)==0;
}
int wmain(int argc,wchar_t **argv){
  if(argc==2&&!wcscmp(argv[1],L"--lab-parent-readback"))return lab_runner_parent_probe(FALSE)?0:66;
  if(argc==2&&!wcscmp(argv[1],L"--lab-parent-provision"))return lab_runner_parent_probe(TRUE)?0:67;
  if(argc!=1)return 64;
  SERVICE_TABLE_ENTRYW dispatch[]={{service_name,service_main},{NULL,NULL}};
  return StartServiceCtrlDispatcherW(dispatch)?0:65;
}
