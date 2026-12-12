/* Disposable hosted Windows fixture only; never uses production root/task,
 * never signs or installs. Compile /W4 /WX with the existing MSVC toolchain. */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdio.h>
#include <wchar.h>
#pragma warning(push)
#pragma warning(disable:4505)
#include "../../native/windows-scheduled-v6-custody.c"
#include "../../native/windows-installer-stage-retirement.h"
#pragma warning(pop)
#pragma comment(lib,"bcrypt.lib")
int wmain(int argc,wchar_t **argv){
    wchar_t child[4096];HANDLE root=INVALID_HANDLE_VALUE,original=INVALID_HANDLE_VALUE,second=INVALID_HANDLE_VALUE;
    NX_STAGE_RETIREMENT s={0},bad={0};DWORD wrote=0;int rc=1;
    /* Harness provides an already-created private disposable directory.
     * Fixed synthetic filename; never accepts a child path argument. */
    if(argc!=2||wcslen(argv[1])>4000||!nx_canonical_path(argv[1]))return 2;
    if(swprintf_s(child,4096,L"%ls\\nx-ai05-stage-custody.fixture",argv[1])<0)return 2;
    root=CreateFileW(argv[1],FILE_READ_ATTRIBUTES|FILE_LIST_DIRECTORY|DELETE,FILE_SHARE_READ|FILE_SHARE_WRITE,
      NULL,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,NULL);
    if(root==INVALID_HANDLE_VALUE||!nx_stage_record_original(&s.root,root,TRUE))goto done;
    original=CreateFileW(child,GENERIC_READ|GENERIC_WRITE|DELETE,FILE_SHARE_READ,NULL,CREATE_NEW,FILE_FLAG_OPEN_REPARSE_POINT,NULL);
    if(original==INVALID_HANDLE_VALUE||!WriteFile(original,"fixture",7,&wrote,NULL)||wrote!=7||
       !FlushFileBuffers(original)||!nx_stage_record_original(&s.children[0],original,FALSE))goto done;
    if(!nx_stage_live(&s.children[0]))goto done;
    if(nx_stage_retire_original(&s,NULL,NULL)||!s.failed||s.children[0].disposed)goto done;
    puts("NX_AI05_ORIGINAL_STAGE_NO_FENCE_DENIED");
    /* A different file object (not an original duplicate) cannot substitute.
     * Use the retained root handle as an unrelated object; no path reopen. */
    bad=s;bad.failed=FALSE;bad.children[0].original=root;
    if(nx_stage_live(&bad.children[0]))goto done;
    puts("NX_AI05_ORIGINAL_STAGE_FOREIGN_HANDLE_DENIED");
    if(!DuplicateHandle(GetCurrentProcess(),original,GetCurrentProcess(),&second,0,FALSE,DUPLICATE_SAME_ACCESS))goto done;
    /* An alias may name the same object but the owner must retain the actual
     * original handle. The adapter is not a generic alias authorization. */
    if(!nx_stage_same_object(original,second))goto done;
    bad.children[0].original=second;
    if(nx_stage_live(&bad.children[0]))goto done;
    puts("NX_AI05_ORIGINAL_STAGE_DUPLICATE_SUBSTITUTION_DENIED");
    if(nx_stage_retire_root(&s,NULL,NULL)||s.root.disposed)goto done;
    puts("NX_AI05_ORIGINAL_STAGE_STICKY_FAILURE_NO_ROOT_DISPOSITION");
    rc=0;
done:
    if(second!=INVALID_HANDLE_VALUE)CloseHandle(second);
    if(s.children[0].guard)CloseHandle(s.children[0].guard);
    if(original!=INVALID_HANDLE_VALUE)CloseHandle(original);
    if(s.root.guard)CloseHandle(s.root.guard);
    if(root!=INVALID_HANDLE_VALUE)CloseHandle(root);
    /* Fixture owns this unique CREATE_NEW file; never cleanup unknown names. */
    if(original!=INVALID_HANDLE_VALUE&&!DeleteFileW(child))rc=1;
    return rc;
}
