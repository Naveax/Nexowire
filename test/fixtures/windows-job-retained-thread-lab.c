/* Isolated local native custody test. No scheduled admission or release.
 * Includes the actual owner source, never calls the original main, and
 * never resumes either disposable child. No alternate product launcher. */
#define main nx_job_owner_not_called
#include "../../native/windows-job-owner.c"
#undef main

static BOOL lab_root(HANDLE job,PROCESS_INFORMATION *pi){
  HANDLE input[2]={0},output[2]={0},errors[2]={0};
  HANDLE old[3]={GetStdHandle(STD_INPUT_HANDLE),GetStdHandle(STD_OUTPUT_HANDLE),GetStdHandle(STD_ERROR_HANDLE)};
  wchar_t image[32768]={0},cmd[32768]={0};
  BOOL ok=FALSE;
  DWORD n=GetModuleFileNameW(NULL,image,32768);
  if(!n||n>=32768||swprintf(cmd,32768,L"\"%ls\"",image)<0)goto done;
  if(!CreatePipe(&input[0],&input[1],NULL,0)||!CreatePipe(&output[0],&output[1],NULL,0)||
     !CreatePipe(&errors[0],&errors[1],NULL,0))goto done;
  if(!SetStdHandle(STD_INPUT_HANDLE,input[0])||!SetStdHandle(STD_OUTPUT_HANDLE,output[1])||
     !SetStdHandle(STD_ERROR_HANDLE,errors[1]))goto done;
  ok=create_managed_root(job,cmd,NULL,pi);
done:
  SetStdHandle(STD_INPUT_HANDLE,old[0]);SetStdHandle(STD_OUTPUT_HANDLE,old[1]);SetStdHandle(STD_ERROR_HANDLE,old[2]);
  for(int i=0;i<2;i++){
    if(input[i])CloseHandle(input[i]);
    if(output[i])CloseHandle(output[i]);
    if(errors[i])CloseHandle(errors[i]);
  }
  return ok;
}
static HANDLE lab_job(void){
  HANDLE job=CreateJobObjectW(NULL,NULL);
  JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits={0};
  limits.BasicLimitInformation.LimitFlags=JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
  if(job&&!SetInformationJobObject(job,JobObjectExtendedLimitInformation,&limits,sizeof(limits))){CloseHandle(job);return NULL;}
  return job;
}
static BOOL lab_negative(const PROCESS_INFORMATION *pi,HANDLE job,DWORD session,
    const PROCESS_INFORMATION *presented,HANDLE presented_job,DWORD presented_session){
  NX_MANAGED_ROOT_CUSTODY c={0};
  BOOL ok=nx_managed_root_custody_attach(&c,pi,job,session)&&
    !nx_managed_root_custody_live(&c,presented,presented_job,presented_session)&&c.failed&&
    !nx_managed_root_custody_live(&c,pi,job,session);
  nx_managed_root_custody_close(&c);
  return ok;
}
/* New narrow final-stop case. The fixture never creates a release marker.
 * Actual parent process handle, actual cancellation marker and exact
 * suspended root; this tests only the read-only final decision helper. */
static int lab_final_stop(void){
  HANDLE job=lab_job(),parent=NULL,marker=INVALID_HANDLE_VALUE;
  PROCESS_INFORMATION pi={0};
  NX_MANAGED_ROOT_CUSTODY c={0};
  wchar_t root[MAX_PATH]={0},cancel[MAX_PATH]={0};
  DWORD session=0;
  BOOL ownerLost=TRUE,stop=TRUE,ownPath=FALSE;
  int result=1;
  DWORD n=GetTempPathW(MAX_PATH,root);
  if(!n||n>=MAX_PATH||!GetTempFileNameW(root,L"nxs",0,cancel))goto done;
  ownPath=TRUE;
  if(!DeleteFileW(cancel))goto done;
  parent=OpenProcess(SYNCHRONIZE,FALSE,GetCurrentProcessId());
  if(!job||!parent||!ProcessIdToSessionId(GetCurrentProcessId(),&session)||!lab_root(job,&pi)||
     !nx_managed_root_custody_attach(&c,&pi,job,session))goto done;
  if(!nx_managed_root_final_stop(&c,&pi,job,session,parent,cancel,&ownerLost,&stop)||ownerLost||stop)goto done;
  marker=CreateFileW(cancel,GENERIC_WRITE,0,NULL,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,NULL);
  if(marker==INVALID_HANDLE_VALUE)goto done;
  if(!FlushFileBuffers(marker))goto done;
  CloseHandle(marker);marker=INVALID_HANDLE_VALUE;
  if(!nx_managed_root_final_stop(&c,&pi,job,session,parent,cancel,&ownerLost,&stop)||ownerLost||!stop)goto done;
  puts("NX_AI05_FINAL_STOP_AFTER_CUSTODY PASS");
  if(!DeleteFileW(cancel))goto done;
  if(!terminate_and_observe_empty(job,pi.hProcess,125))goto done;
  if(nx_managed_root_final_stop(&c,&pi,job,session,parent,cancel,&ownerLost,&stop)||!c.failed||!stop)goto done;
  puts("NX_AI05_FINAL_CUSTODY_EXIT_DENIED_NO_RESUME PASS");
  result=0;
done:
  if(marker!=INVALID_HANDLE_VALUE)CloseHandle(marker);
  if(ownPath)DeleteFileW(cancel);
  if(pi.hProcess&&job)(void)terminate_and_observe_empty(job,pi.hProcess,125);
  nx_managed_root_custody_close(&c);
  if(pi.hThread)CloseHandle(pi.hThread);
  if(pi.hProcess)CloseHandle(pi.hProcess);
  if(parent)CloseHandle(parent);
  if(job)CloseHandle(job);
  return result;
}
int main(int argc,char **argv){
  if(argc==2&&!strcmp(argv[1],"--final-stop-only"))return lab_final_stop();
  if(argc!=1)return 64;
  HANDLE job=lab_job(),other=lab_job();
  PROCESS_INFORMATION pi={0},foreign={0},wrong={0};
  NX_MANAGED_ROOT_CUSTODY c={0};
  DWORD session=0;
  int result=1;
  if(!job||!other||!ProcessIdToSessionId(GetCurrentProcessId(),&session)||
     !lab_root(job,&pi)||!lab_root(other,&foreign))goto done;
  if(!nx_managed_root_custody_attach(&c,&pi,job,session)||
     !nx_managed_root_custody_live(&c,&pi,job,session)||
     !nx_managed_root_custody_live(&c,&pi,job,session))goto done;
  puts("NX_AI05_RETAINED_ORIGINAL_PROCESS_THREAD_JOB PASS");
  wrong=pi;wrong.hThread=foreign.hThread;wrong.dwThreadId=foreign.dwThreadId;
  if(!lab_negative(&pi,job,session,&wrong,job,session))goto done;
  wrong=pi;wrong.hProcess=foreign.hProcess;wrong.dwProcessId=foreign.dwProcessId;
  if(!lab_negative(&pi,job,session,&wrong,job,session)||
     !lab_negative(&pi,job,session,&pi,other,session)||
     !lab_negative(&pi,job,session,&pi,job,session^1u))goto done;
  puts("NX_AI05_FOREIGN_THREAD_PROCESS_JOB_SESSION_STICKY_DENIAL PASS");
  if(!SetHandleInformation(pi.hThread,HANDLE_FLAG_INHERIT,HANDLE_FLAG_INHERIT))goto done;
  BOOL rejected=!nx_managed_root_custody_live(&c,&pi,job,session)&&c.failed;
  if(!SetHandleInformation(pi.hThread,HANDLE_FLAG_INHERIT,0)||!rejected||
     nx_managed_root_custody_live(&c,&pi,job,session))goto done;
  nx_managed_root_custody_close(&c);
  if(!nx_managed_root_custody_attach(&c,&pi,job,session))goto done;
  if(!terminate_and_observe_empty(job,pi.hProcess,125)||
     nx_managed_root_custody_live(&c,&pi,job,session)||!c.failed)goto done;
  puts("NX_AI05_INHERITABLE_THREAD_AND_EXIT_DENIAL PASS");
  if(!terminate_and_observe_empty(other,foreign.hProcess,125))goto done;
  puts("NX_AI05_RETAINED_THREAD_NO_RESUME_NO_AUTHORITY PASS");
  result=0;
done:
  if(pi.hProcess&&job)(void)terminate_and_observe_empty(job,pi.hProcess,125);
  if(foreign.hProcess&&other)(void)terminate_and_observe_empty(other,foreign.hProcess,125);
  nx_managed_root_custody_close(&c);
  if(pi.hThread)CloseHandle(pi.hThread);
  if(pi.hProcess)CloseHandle(pi.hProcess);
  if(foreign.hThread)CloseHandle(foreign.hThread);
  if(foreign.hProcess)CloseHandle(foreign.hProcess);
  if(job)CloseHandle(job);
  if(other)CloseHandle(other);
  return result;
}
