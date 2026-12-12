/* Actual Windows private-pipe, process and Job regression. Fixture-only
 * terminal callback; no service install, operator or effect authorization. */
#define NX_HOST_UNIT_TEST 1
#include "../../native/windows-protected-supervisor-host.c"
#include <stdio.h>
static int count=0;
static BOOL permit=FALSE;
static BOOL fixture_terminal(void *opaque,const BYTE op[32],const BYTE terminal[32]){
  (void)opaque;return permit&&op[0]==0x31&&terminal[0]==0x71;
}
#define CHECK(x,n) do{if(!(x)){fprintf(stderr,"NX_COMPOSE_FAIL %s\n",n);goto done;}printf("NX_COMPOSE_PASS %s\n",n);++count;}while(0)
int wmain(int argc,wchar_t **argv){
  if(argc==2&&!wcscmp(argv[1],L"--fixture-peer")){
    char data[8];DWORD got=0,written=0;
    return ReadFile(GetStdHandle(STD_INPUT_HANDLE),data,4,&got,NULL)&&got==4&&
      !memcmp(data,"ping",4)&&WriteFile(GetStdHandle(STD_OUTPUT_HANDLE),"pong",4,&written,NULL)&&written==4?0:9;
  }
  int result=1;NX_HOST_OWNER *o=nx_host_owner_create();
  NX_HOST_RELAY_COMPOSITION *c=&nx_host_service_composition;
  NX_HOST_AUTHORITY_V1 a={0};BYTE op[32]={0x31},term[32]={0x71};
  PROCESS_INFORMATION pi={0};STARTUPINFOEXW si={0};SIZE_T bytes=0;
  LPPROC_THREAD_ATTRIBUTE_LIST attrs=NULL;BOOL initialized=FALSE;
  HANDLE p=NULL,j=NULL,read_remote=NULL,write_remote=NULL,wrong=NULL;
  HANDLE ends[2]={0};wchar_t image[PATH_CAP],cmd[PATH_CAP+40];DWORD got=0,code=1;
  char response[4];
  if(!o)goto done;
  o->phase=NX_HOST_ADMITTED;
  CHECK(!nx_host_composition_prepare(c,o)&&!c->self,"missing_authenticated_runtime_denied");
  CHECK(nx_host_composition_release_ready(o),"unused_composition_no_release_block");
  c->self=c;c->owner=o;c->thread=GetCurrentThreadId();c->prepared=TRUE;
  if(!nx_v6_open_channel(&c->from_python)||!nx_v6_open_channel(&c->to_python))goto done;
  CHECK(!nx_host_composition_release_ready(o),"live_composition_blocks_owner_release");
  CHECK(!nx_host_composition_attach_python(c,&p,&j,&p,&write_remote),"output_alias_denied");
  ends[0]=c->to_python.read_end;ends[1]=c->from_python.write_end;
  for(DWORD i=0;i<2;i++)if(!SetHandleInformation(ends[i],HANDLE_FLAG_INHERIT,HANDLE_FLAG_INHERIT))goto done;
  if(!GetModuleFileNameW(NULL,image,PATH_CAP)||swprintf_s(cmd,PATH_CAP+40,L"\"%ls\" --fixture-peer",image)<0)goto done;
  InitializeProcThreadAttributeList(NULL,1,0,&bytes);
  if(!bytes)goto done;
  attrs=HeapAlloc(GetProcessHeap(),0,bytes);
  if(!attrs||!InitializeProcThreadAttributeList(attrs,1,0,&bytes))goto done;
  initialized=TRUE;
  if(!UpdateProcThreadAttribute(attrs,0,PROC_THREAD_ATTRIBUTE_HANDLE_LIST,ends,sizeof(ends),NULL,NULL))goto done;
  si.StartupInfo.cb=sizeof(si);si.StartupInfo.dwFlags=STARTF_USESTDHANDLES;
  si.StartupInfo.hStdInput=ends[0];si.StartupInfo.hStdOutput=ends[1];si.StartupInfo.hStdError=ends[1];si.lpAttributeList=attrs;
  if(!CreateProcessW(image,cmd,NULL,NULL,TRUE,CREATE_SUSPENDED|CREATE_NO_WINDOW|
      EXTENDED_STARTUPINFO_PRESENT,NULL,NULL,&si.StartupInfo,&pi))goto done;
  j=CreateJobObjectW(NULL,NULL);
  if(!j||!AssignProcessToJobObject(j,pi.hProcess))goto done;
  for(DWORD i=0;i<2;i++)if(!SetHandleInformation(ends[i],HANDLE_FLAG_INHERIT,0))goto done;
  CHECK(nx_host_composition_remote_same(pi.hProcess,ends[0],c->to_python.read_end),"actual_inherited_read_object");
  CHECK(nx_host_composition_remote_same(pi.hProcess,ends[1],c->from_python.write_end),"actual_inherited_write_object");
  CHECK(!nx_host_composition_remote_same(pi.hProcess,ends[0],c->from_python.write_end),"wrong_pipe_object_denied");
  CHECK(!nx_host_composition_remote_same(pi.hProcess,(HANDLE)(ULONG_PTR)1,c->to_python.read_end),"invalid_remote_slot_denied");
  if(!DuplicateHandle(GetCurrentProcess(),c->to_python.read_end,pi.hProcess,&wrong,0,FALSE,DUPLICATE_SAME_ACCESS))goto done;
  CHECK(nx_host_composition_remote_same(pi.hProcess,wrong,c->to_python.read_end),"duplicate_back_same_object");
  p=pi.hProcess;
  CHECK(!nx_host_composition_attach_python(c,&p,&j,&read_remote,&write_remote)&&!p&&!j&&
    c->process&&c->job&&c->process_guard&&c->job_guard&&c->failed&&o->phase==NX_HOST_DEFERRED,
    "failed_peer_admission_retains_original_process_job");
  CHECK(!nx_host_composition_attach_python(c,&p,&j,&read_remote,&write_remote),"failed_composition_not_reused");
  CHECK(!nx_host_composition_writer_capture(c,pi.hProcess,c->job,ends[0],0,0,0,NULL),"unbound_producer_capture_denied");
  CHECK(!nx_host_composition_writer_adopt(c,NULL,0,0,0,NULL,4,op),"unbound_producer_adopt_denied");
  CHECK(!nx_host_composition_writer_finish(c,NULL,0,0,0,NULL,op,term),"unbound_producer_finish_denied");
  /* Fixture-only real private channel traffic; no production relay is authorized. */
  if(ResumeThread(pi.hThread)!=1||!WriteFile(c->to_python.write_end,"ping",4,&got,NULL)||got!=4)goto done;
  CHECK(WaitForSingleObject(pi.hProcess,3000)==WAIT_OBJECT_0&&GetExitCodeProcess(pi.hProcess,&code)&&code==0,"actual_peer_executes_private_channel");
  CHECK(ReadFile(c->from_python.read_end,response,4,&got,NULL)&&got==4&&!memcmp(response,"pong",4),"actual_private_channel_roundtrip");
  CHECK(!nx_host_composition_remote_same(pi.hProcess,ends[0],c->to_python.read_end),"receiver_death_remote_slot_denied");
  memcpy(o->operation_sha,op,32);o->authority=&a;a.terminal=fixture_terminal;
  CHECK(!nx_host_composition_retire(c,term)&&c->process&&c->job&&!c->retired,"dead_peer_without_terminal_retained");
  for(DWORD i=0;i<200&&!nx_owned_receiver_drained(c->process,c->job);i++)Sleep(10);
  permit=TRUE;
  CHECK(nx_host_composition_retire(c,term)&&c->retired&&!c->process&&!c->job,"fixture_fence_and_exact_drain_retire");
  pi.hProcess=NULL;
  CHECK(nx_host_composition_release_ready(o),"retired_composition_allows_owner_release_gate");
  printf("NX_COMPOSE_TOTAL %d\n",count);result=count==20?0:2;
done:
  if(pi.hProcess){TerminateProcess(pi.hProcess,1);WaitForSingleObject(pi.hProcess,3000);}
  if(pi.hThread)CloseHandle(pi.hThread);
  if(c->process&&c->process!=pi.hProcess)CloseHandle(c->process);
  if(pi.hProcess)CloseHandle(pi.hProcess);
  if(c->job)CloseHandle(c->job);if(j)CloseHandle(j);
  if(c->process_guard)CloseHandle(c->process_guard);if(c->job_guard)CloseHandle(c->job_guard);
  nx_v6_close_channel(&c->from_python);nx_v6_close_channel(&c->to_python);
  if(initialized)DeleteProcThreadAttributeList(attrs);if(attrs)HeapFree(GetProcessHeap(),0,attrs);
  if(o)HeapFree(GetProcessHeap(),0,o);
  return result;
}
