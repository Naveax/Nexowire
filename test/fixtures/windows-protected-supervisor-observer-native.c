/* Acceptance-only additional local observer/ACL adapter regressions.
 * No signer, provider, production task, native effect or permanent fence. */
#include "../../native/windows-scheduled-v6-custody.c"
#include "../../native/windows-scheduled-v6-writer-fence.h"
#include "../../native/windows-ordinary-writer-fence-session.h"
#include "../../native/windows-ordinary-writer-r5-boundary.h"
#include "../../native/windows-ordinary-writer-r6-history.h"
#include "../../native/windows-ordinary-writer-r6-archive.h"
#include "../../native/windows-protected-supervisor.h"
#include <sddl.h>
#include <stdio.h>
static int fail(const char *why){fprintf(stderr,"NX_SUPERVISOR_EXTRA FAIL %s error=%lu\n",why,GetLastError());return 1;}
static BOOL make_file(const wchar_t *path,const wchar_t *sddl,FILE_ID_INFO *id,BYTE hash[32]){
  PSECURITY_DESCRIPTOR sd=NULL;
  if(!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl,SDDL_REVISION_1,&sd,NULL))return FALSE;
  SECURITY_ATTRIBUTES sa={sizeof(sa),sd,FALSE};
  HANDLE h=CreateFileW(path,GENERIC_READ|GENERIC_WRITE,0,&sa,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,NULL);
  LocalFree(sd);
  if(h==INVALID_HANDLE_VALUE)return FALSE;
  const char bytes[]="disposable local observer bytes; not a signed terminal archive";
  DWORD n=0;
  BOOL ok=WriteFile(h,bytes,(DWORD)sizeof(bytes),&n,NULL)&&n==sizeof(bytes)&&FlushFileBuffers(h)&&
    GetFileInformationByHandleEx(h,FileIdInfo,id,sizeof(*id))&&nx_hash_file(h,hash);
  CloseHandle(h);return ok;
}
static BOOL job_test(void){
  wchar_t exe[32768],cmd[32768];
  DWORD count=GetModuleFileNameW(NULL,exe,32768);
  if(!count||count>=32768||swprintf(cmd,32768,L"\"%ls\" --child",exe)<0)return FALSE;
  HANDLE job=CreateJobObjectW(NULL,NULL);
  if(!job)return FALSE;
  JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits={0};
  limits.BasicLimitInformation.LimitFlags=JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
  STARTUPINFOW si={0};si.cb=sizeof(si);PROCESS_INFORMATION pi={0};
  BOOL ok=FALSE;
  if(!SetInformationJobObject(job,JobObjectExtendedLimitInformation,&limits,sizeof(limits))||
     !CreateProcessW(exe,cmd,NULL,NULL,FALSE,CREATE_SUSPENDED|CREATE_NO_WINDOW,NULL,NULL,&si,&pi))goto done;
  if(!AssignProcessToJobObject(job,pi.hProcess))goto done;
  FILETIME ct={0},et={0},kt={0},ut={0};
  if(!GetProcessTimes(pi.hProcess,&ct,&et,&kt,&ut))goto done;
  ULONGLONG born=((ULONGLONG)ct.dwHighDateTime<<32)|ct.dwLowDateTime;
  if(nx_supervisor_observe_old_job_empty(job,pi.hProcess,pi.dwProcessId,born))goto done;
  if(ResumeThread(pi.hThread)==(DWORD)-1||WaitForSingleObject(pi.hProcess,5000)!=WAIT_OBJECT_0)goto done;
  // The exact owned handles remain open; no extra Job duplicate survives
  // the owner. Allow the kernel's accounting notification to settle, not
  // an authorization retry or a distributed authority timeout.
  for(int i=0;i<100;++i){
    JOBOBJECT_BASIC_ACCOUNTING_INFORMATION a={0};
    if(!QueryInformationJobObject(job,JobObjectBasicAccountingInformation,&a,sizeof(a),NULL))goto done;
    if(a.ActiveProcesses==0)break;
    Sleep(10);
  }
  if(!nx_supervisor_observe_old_job_empty(job,pi.hProcess,pi.dwProcessId,born)||
     nx_supervisor_observe_old_job_empty(job,pi.hProcess,pi.dwProcessId,born+1))goto done;
  ok=TRUE;
done:
  if(pi.hProcess){if(!ok){TerminateJobObject(job,1);TerminateProcess(pi.hProcess,1);WaitForSingleObject(pi.hProcess,5000);}CloseHandle(pi.hProcess);}
  if(pi.hThread)CloseHandle(pi.hThread);
  CloseHandle(job);return ok;
}
int wmain(int argc,wchar_t **argv){
  if(argc==2&&!wcscmp(argv[1],L"--child"))return 0;
  if(argc!=2)return 2;
  wchar_t descriptor[32768],archive[32768],foreign[32768];
  if(swprintf(descriptor,32768,L"%ls\\descriptor.bin",argv[1])<0||
     swprintf(archive,32768,L"%ls\\archive.bin",argv[1])<0||
     swprintf(foreign,32768,L"%ls\\untrusted.bin",argv[1])<0)return 2;
  const wchar_t *trusted=L"O:BAG:BAD:P(A;;FA;;;BA)(A;;FA;;;SY)";
  const wchar_t *untrusted=L"O:BAG:BAD:P(A;;FA;;;BA)(A;;FA;;;SY)(A;;GW;;;WD)";
  NX_SUPERVISOR_ENROLLED_FILE enrollment={0},bad={0};
  FILE_ID_INFO archive_id={0};BYTE archive_hash[32];
  if(!make_file(descriptor,trusted,&enrollment.id,enrollment.descriptor_sha256)||
     !make_file(archive,trusted,&archive_id,archive_hash)||
     !make_file(foreign,untrusted,&bad.id,bad.descriptor_sha256))return fail("fixture files");
  memset(enrollment.registration_sha256,0x55,32);memset(bad.registration_sha256,0x55,32);
  NX_ORDINARY_BINDING op={0};memset(op.scope,0x11,32);memset(op.operation_nonce,0x22,32);memset(op.intent,0x33,32);
  NX_PROTECTED_SUPERVISOR s={0};
  if(nx_supervisor_open_ordinary(&s,NX_SUPERVISOR_MANUAL,foreign,&bad,&op))
    return fail("world write DACL accepted");
  puts("NX_SUPERVISOR_EXTRA actual_nontrusted_write_acl_denied PASS");
  NX_R6_HISTORY_BINDING b={0};
  memcpy(b.scope,op.scope,32);memcpy(b.reservation,op.scope,32);
  memcpy(b.operation_nonce,op.operation_nonce,32);memcpy(b.intent,op.intent,32);
  memset(b.file_identity,0x44,32);memcpy(b.terminal_archive,archive_hash,32);
  memcpy(b.registration,enrollment.registration_sha256,32);
  memset(b.request,0x66,32);memset(b.principal,0x77,32);b.outcome=1;
  NX_PROTECTED_SUPERVISOR history={0};
  if(!nx_supervisor_open_history(&history,NX_SUPERVISOR_MANUAL,descriptor,&enrollment,archive,&archive_id,&b)||
     !nx_supervisor_history_stage(&history,0,&b))return fail("archive composition");
  nx_v6_close_file(&history.history.archive);
  if(nx_supervisor_history_stage(&history,1,&b)||history.mode!=NX_SUPERVISOR_UNKNOWN)
    return fail("archive loss");
  nx_supervisor_close(&history);
  puts("NX_SUPERVISOR_EXTRA supervisor_archive_handle_loss_denied PASS");
  NX_PROTECTED_SUPERVISOR other={0};
  memcpy(b.terminal_archive,bad.descriptor_sha256,32);
  if(nx_supervisor_open_history(&other,NX_SUPERVISOR_MANUAL,descriptor,&enrollment,foreign,&bad.id,&b))
    return fail("archive ACL");
  puts("NX_SUPERVISOR_EXTRA original_archive_acl_required PASS");
  if(!job_test())return fail("exact old job empty observation");
  puts("NX_SUPERVISOR_EXTRA actual_old_job_signaled_empty_not_permanent_fence PASS");
  return 0;
}
