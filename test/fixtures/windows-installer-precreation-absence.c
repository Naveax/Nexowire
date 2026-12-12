/* Disposable native regression only. No service, signer, real install path,
 * stage creation or positive authority fixture. The harness supplies a
 * unique empty directory under RUNNER_TEMP, never ProgramData. */
#define wmain nx_ai05_unused_installer_main
#include "../../native/windows-native-installer.c"
#undef wmain
#pragma warning(push)
#pragma warning(disable:4505)
#include "../../native/windows-installer-stage-create.h"
#pragma warning(pop)
int wmain(int argc,wchar_t **argv){
  wchar_t path[PATH_CAP];HANDLE parent=INVALID_HANDLE_VALUE,child=INVALID_HANDLE_VALUE,guard=NULL;
  NX_STAGE_CREATE_OWNER c={0};NX_STAGE_RETIREMENT stage={0};FILE_ID_INFO id={0};
  BOOL created=FALSE;int rc=1;
  if(argc!=2||!nx_canonical_path(argv[1])||wcslen(argv[1])>=PATH_CAP-32||
     swprintf_s(path,PATH_CAP,L"%ls\\system-agent",argv[1])<0)return 2;
  parent=CreateFileW(argv[1],FILE_LIST_DIRECTORY|FILE_READ_ATTRIBUTES|SYNCHRONIZE,
    FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,NULL,OPEN_EXISTING,
    FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,NULL);
  if(parent==INVALID_HANDLE_VALUE||!GetFileInformationByHandleEx(parent,FileIdInfo,&id,sizeof(id)))goto done;
  HANDLE offered=parent;
  if(nx_stage_parent_take(&c,&offered,&id)||offered!=parent||c.armed||
     nx_stage_precreate_live(&c,NX_STAGE_CHILDREN,0,NULL))goto done;
  puts("NX_AI05_PRECREATE_MISSING_AUTHORITY_AND_LEGACY_PARENT_DENIED");
  if(!nx_stage_relative_root_absent(parent))goto done;
  puts("NX_AI05_RELATIVE_ROOT_ACTUAL_ABSENCE");
  if(!CreateDirectoryW(path,NULL))goto done;
  created=TRUE;
  if(nx_stage_relative_root_absent(parent))goto done;
  puts("NX_AI05_RELATIVE_ROOT_PRESENT_DENIED");
  child=CreateFileW(path,DELETE|FILE_READ_ATTRIBUTES|SYNCHRONIZE,FILE_SHARE_READ,
    NULL,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,NULL);
  if(child==INVALID_HANDLE_VALUE||!DuplicateHandle(GetCurrentProcess(),child,GetCurrentProcess(),&guard,
    0,FALSE,DUPLICATE_SAME_ACCESS))goto done;
  FILE_DISPOSITION_INFO disposition={TRUE};
  if(!SetFileInformationByHandle(child,FileDispositionInfo,&disposition,sizeof(disposition)))goto done;
  if(!CloseHandle(child))goto done;
  child=INVALID_HANDLE_VALUE;
  /* A delete-pending directory is not accepted merely because the original
   * caller closed its handle: the retained guard keeps it alive. */
  if(nx_stage_relative_root_absent(parent))goto done;
  puts("NX_AI05_RELATIVE_ROOT_DELETE_PENDING_DENIED");
  if(!CloseHandle(guard))goto done;
  guard=NULL;
  if(!nx_stage_relative_root_absent(parent))goto done;
  created=FALSE;
  puts("NX_AI05_RELATIVE_ROOT_AFTER_LAST_HANDLE_CLOSE_ABSENT");
  if(nx_stage_verify_final_absence(&c,&stage,NULL,NULL)||!c.failed||!stage.failed)goto done;
  puts("NX_AI05_ABSENCE_WITHOUT_ORIGINAL_TERMINAL_FENCE_DENIED");
  rc=0;
done:
  if(child!=INVALID_HANDLE_VALUE)CloseHandle(child);
  if(guard)CloseHandle(guard);
  if(parent!=INVALID_HANDLE_VALUE)CloseHandle(parent);
  /* Only this fixture's known disposable directory. No recursive deletion. */
  if(created&&GetFileAttributesW(path)!=INVALID_FILE_ATTRIBUTES&&!RemoveDirectoryW(path))rc=1;
  return rc;
}
