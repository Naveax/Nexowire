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
/* Independent direct LockFileEx check, not a hash-read denial. */
static BOOL raw_lock_denied(const wchar_t *file){
  HANDLE h=CreateFileW(file,GENERIC_READ,FILE_SHARE_READ,NULL,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT,NULL);
  if(h==INVALID_HANDLE_VALUE)return FALSE;
  OVERLAPPED region={0};
  BOOL acquired=LockFileEx(h,LOCKFILE_EXCLUSIVE_LOCK|LOCKFILE_FAIL_IMMEDIATELY,0,1,0,&region);
  DWORD error=acquired?ERROR_SUCCESS:GetLastError();
  BOOL closed=CloseHandle(h);
  return !acquired&&error==ERROR_LOCK_VIOLATION&&closed;
}
static BOOL competitor(const wchar_t *mode,const wchar_t *file,const wchar_t *sha,DWORD expected){
  wchar_t exe[32768],cmd[32768];
  DWORD n=GetModuleFileNameW(NULL,exe,32768);
  if(!n||n>=32768||!nx_canonical_path(file)||
     swprintf_s(cmd,32768,L"\"%ls\" %ls \"%ls\" %ls",exe,mode,file,sha)<0)return FALSE;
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
  if(argc==4&&!wcscmp(argv[1],L"--raw-denied"))
    return raw_lock_denied(argv[2])?0:4;
  if(argc==4&&(!wcscmp(argv[1],L"--child")||!wcscmp(argv[1],L"--abandon"))){
    if(!digest(argv[3],sha))return 3;
    BOOL held=nx_v6_try_local_writer_fence(argv[2],sha,&fence);
    if(held&&!nx_v6_recheck_local_writer_fence(&fence)){nx_v6_close_local_writer_fence(&fence);return 3;}
    if(held&&!wcscmp(argv[1],L"--abandon")){
      /* Disposable self only: abrupt loss of the local handle. */
      TerminateProcess(GetCurrentProcess(),42);
      return 5;
    }
    nx_v6_close_local_writer_fence(&fence);
    return held?0:2;
  }
  if(argc!=3||!digest(argv[2],sha))return 3;
  BYTE wrong[32];memcpy(wrong,sha,32);wrong[0]=(BYTE)(wrong[0]^1U);
  if(nx_v6_try_local_writer_fence(argv[1],wrong,&fence)){nx_v6_close_local_writer_fence(&fence);return 1;}
  NX_HELD_FILE enrollment={0};
  if(!nx_v6_hold_file(argv[1],sha,&enrollment))return 1;
  FILE_ID_INFO id=enrollment.id,foreign=id;
  nx_v6_close_file(&enrollment);
  foreign.FileId.Identifier[0]=(BYTE)(foreign.FileId.Identifier[0]^1U);
  if(nx_v6_try_enrolled_local_writer_fence(argv[1],sha,&foreign,&fence)){
    nx_v6_close_local_writer_fence(&fence);return 1;
  }
  puts("NX_FENCE_CASE wrong_enrolled_file_id_denied PASS");
  if(!nx_v6_try_enrolled_local_writer_fence(argv[1],sha,&id,&fence))return 1;
  puts("NX_FENCE_CASE exact_enrolled_file_id_held PASS");
  NX_LOCAL_WRITER_FENCE competing={0};
  BOOL second_denied=!nx_v6_try_local_writer_fence(argv[1],sha,&competing);
  nx_v6_close_local_writer_fence(&competing);
  BOOL ok=second_denied&&nx_v6_recheck_local_writer_fence(&fence)&&
    !nx_v6_try_local_writer_fence(argv[1],sha,&fence)&&
    raw_lock_denied(argv[1])&&competitor(L"--raw-denied",argv[1],argv[2],0)&&
    competitor(L"--child",argv[1],argv[2],2)&&nx_v6_recheck_local_writer_fence(&fence);
  nx_v6_close_local_writer_fence(&fence);
  if(!ok)return 1;
  puts("NX_FENCE_CASE raw_lock_violation_same_and_cross_process PASS");
  if(!competitor(L"--child",argv[1],argv[2],0))return 1;
  puts("NX_FENCE_CASE normal_close_reacquisition PASS");
  if(!competitor(L"--abandon",argv[1],argv[2],42))return 1;
  ULONGLONG start=GetTickCount64();
  BOOL recovered=FALSE;
  do{
    if(nx_v6_try_enrolled_local_writer_fence(argv[1],sha,&id,&fence)){recovered=TRUE;break;}
    Sleep(25);
  }while(GetTickCount64()-start<5000);
  if(!recovered)return 1;
  nx_v6_close_local_writer_fence(&fence);
  puts("NX_FENCE_CASE abrupt_exit_os_lock_released_no_authority_inferred PASS");
  puts("NX_LOCAL_WRITER_FENCE_FIXTURE PASS local_exclusion_only=true production_authorized=false");
  return 0;
}
