/* Disposable local NTFS fixture only. Does not use production paths,
 * register a task, issue a receipt, or execute any candidate binary. */
#include "../../native/windows-scheduled-v6-custody.c"
#include "../../native/windows-scheduled-v6-writer-fence.h"
#include <stdio.h>

static int digit(wchar_t c){
  if(c>=L'0'&&c<=L'9')return (int)(c-L'0');
  if(c>=L'a'&&c<=L'f')return (int)(c-L'a')+10;
  return -1;
}
static BOOL digest(const wchar_t *s,BYTE out[32]){
  if(wcslen(s)!=64)return FALSE;
  for(int i=0;i<32;++i){
    int a=digit(s[2*i]),b=digit(s[2*i+1]);
    if(a<0||b<0)return FALSE;
    out[i]=(BYTE)(16*a+b);
  }
  return TRUE;
}
static BOOL competitor(const wchar_t *file,const wchar_t *sha,DWORD expected){
  wchar_t exe[32768],cmd[32768];
  DWORD n=GetModuleFileNameW(NULL,exe,32768);
  if(!n||n>=32768||!nx_canonical_path(file)||
     swprintf_s(cmd,32768,L"\"%ls\" --child \"%ls\" %ls",exe,file,sha)<0)return FALSE;
  STARTUPINFOW si={0};si.cb=(DWORD)sizeof(si);PROCESS_INFORMATION pi={0};
  if(!CreateProcessW(exe,cmd,NULL,NULL,FALSE,CREATE_NO_WINDOW,NULL,NULL,&si,&pi))return FALSE;
  DWORD code=99;BOOL ok=WaitForSingleObject(pi.hProcess,5000)==WAIT_OBJECT_0&&
    GetExitCodeProcess(pi.hProcess,&code)&&code==expected;
  if(WaitForSingleObject(pi.hProcess,0)==WAIT_TIMEOUT){
    TerminateProcess(pi.hProcess,98);WaitForSingleObject(pi.hProcess,5000);
  }
  if(!CloseHandle(pi.hThread))ok=FALSE;
  if(!CloseHandle(pi.hProcess))ok=FALSE;
  return ok;
}
int wmain(int argc,wchar_t **argv){
  BYTE sha[32]={0};
  NX_LOCAL_WRITER_FENCE fence={0};
  if(argc==4&&!wcscmp(argv[1],L"--child")){
    if(!digest(argv[3],sha))return 3;
    BOOL held=nx_v6_try_local_writer_fence(argv[2],sha,&fence);
    if(held&&!nx_v6_recheck_local_writer_fence(&fence)){nx_v6_close_local_writer_fence(&fence);return 3;}
    nx_v6_close_local_writer_fence(&fence);
    return held?0:2;
  }
  if(argc!=3||!digest(argv[2],sha))return 3;
  BYTE wrong[32];memcpy(wrong,sha,32);wrong[0]=(BYTE)(wrong[0]^1U);
  if(nx_v6_try_local_writer_fence(argv[1],wrong,&fence)){nx_v6_close_local_writer_fence(&fence);return 1;}
  if(!nx_v6_try_local_writer_fence(argv[1],sha,&fence))return 1;
  NX_LOCAL_WRITER_FENCE competing={0};
  BOOL second_denied=!nx_v6_try_local_writer_fence(argv[1],sha,&competing);
  nx_v6_close_local_writer_fence(&competing);
  BOOL ok=second_denied&&nx_v6_recheck_local_writer_fence(&fence)&&
    !nx_v6_try_local_writer_fence(argv[1],sha,&fence)&&
    competitor(argv[1],argv[2],2)&&nx_v6_recheck_local_writer_fence(&fence);
  nx_v6_close_local_writer_fence(&fence);
  if(!ok||!competitor(argv[1],argv[2],0))return 1;
  puts("NX_LOCAL_WRITER_FENCE_FIXTURE PASS local_exclusion_only=true production_authorized=false");
  return 0;
}
