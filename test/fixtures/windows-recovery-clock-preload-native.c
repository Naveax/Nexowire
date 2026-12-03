/* Actual AI05 embedded PE/RFC3161 verification and AI01 NTFS/ACL helpers.
 * No DLL loading or production signer. Negative-only test. */
#define wmain nx_ai05_review_not_invoked
#include "windows-native-installer.c"
#undef wmain
#include "windows-protected-supervisor.h"
#include "../../native/windows-recovery-precise-clock-load-custody.h"
#include <sddl.h>
static int fail(const char *s){fprintf(stderr,"NX_CLOCK_PRELOAD_FAIL %s %lu\n",s,GetLastError());return 1;}
static BOOL id_of(const wchar_t *p,BOOL dir,FILE_ID_INFO *id){
  HANDLE h=CreateFileW(p,GENERIC_READ,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,NULL,OPEN_EXISTING,
    (dir?FILE_FLAG_BACKUP_SEMANTICS:0)|FILE_FLAG_OPEN_REPARSE_POINT,NULL);
  if(h==INVALID_HANDLE_VALUE)return FALSE;
  BOOL ok=GetFileInformationByHandleEx(h,FileIdInfo,id,sizeof(*id));CloseHandle(h);return ok;
}
static void hex_of(const BYTE b[32],wchar_t out[65]){
  const wchar_t *a=L"0123456789abcdef";
  for(size_t i=0;i<32;i++){out[i*2]=a[b[i]>>4];out[i*2+1]=a[b[i]&15];}out[64]=0;
}
static BOOL set_protected(const wchar_t *path,BOOL broad){
  PSECURITY_DESCRIPTOR sd=NULL;
  if(!ConvertStringSecurityDescriptorToSecurityDescriptorW(
    broad?L"O:BAG:BAD:P(A;;FA;;;BA)(A;;FA;;;SY)(A;;GW;;;WD)":
          L"O:BAG:BAD:P(A;;FA;;;BA)(A;;FA;;;SY)",SDDL_REVISION_1,&sd,NULL))return FALSE;
  BOOL ok=SetFileSecurityW(path,OWNER_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION|PROTECTED_DACL_SECURITY_INFORMATION,sd);
  LocalFree(sd);return ok;
}
int wmain(int argc,wchar_t **argv){
  if(argc!=3)return 2;
  deadline=GetTickCount64()+60000;
  wchar_t path[PATH_CAP],hex[65],der[65],thumb[41];
  BYTE digest[32];
  if(!SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)||
     !CreateDirectoryW(argv[2],NULL)||!set_protected(argv[2],FALSE)||
     swprintf_s(path,PATH_CAP,L"%ls\\clock.node",argv[2])<0||
     !CopyFileW(argv[1],path,TRUE)||!set_protected(path,FALSE))return fail("fixture");
  HANDLE file=CreateFileW(path,GENERIC_READ,FILE_SHARE_READ,NULL,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT,NULL);
  if(file==INVALID_HANDLE_VALUE||!nx_hash_file(file,digest))return fail("hash");
  CloseHandle(file);hex_of(digest,hex);
  for(size_t i=0;i<64;i++)der[i]=L'1';der[64]=0;
  for(size_t i=0;i<40;i++)thumb[i]=L'2';thumb[40]=0;
  NX_CLOCK_LOAD_ENROLLMENT e={0};e.publisher=(publisher_pin){hex,der,thumb,L"CN=Independent reviewed publisher"};
  if(!id_of(path,FALSE,&e.module_id)||!id_of(argv[2],TRUE,&e.parent_id))return fail("enrolled ids");
  NX_CLOCK_LOAD_CUSTODY wrong={0};NX_CLOCK_LOAD_ENROLLMENT altered=e;altered.module_id.FileId.Identifier[0]^=1;
  if(nx_clock_hold_for_load(&wrong,path,&altered)!=NX_CLOCK_IDENTITY_DENIED)return fail("foreign file id");
  puts("NX_CLOCK_PRELOAD foreign_file_identity_denied PASS");
  NX_CLOCK_LOAD_CUSTODY parent={0};altered=e;altered.parent_id.FileId.Identifier[0]^=1;
  if(nx_clock_hold_for_load(&parent,path,&altered)!=NX_CLOCK_IDENTITY_DENIED)return fail("foreign parent id");
  puts("NX_CLOCK_PRELOAD foreign_parent_identity_denied PASS");
  NX_CLOCK_LOAD_CUSTODY unsigned_module={0};
  if(nx_clock_hold_for_load(&unsigned_module,path,&e)!=NX_CLOCK_SIGNATURE_DENIED||
     nx_clock_load_live(&unsigned_module)||nx_clock_hold_for_load(&unsigned_module,path,&e)!=NX_CLOCK_INPUT_DENIED)
    return fail("unsigned");
  puts("NX_CLOCK_PRELOAD unsigned_actual_clock_and_sticky_denial PASS");
  if(!set_protected(path,TRUE))return fail("broad ACL");
  NX_CLOCK_LOAD_CUSTODY broad={0};
  if(nx_clock_hold_for_load(&broad,path,&e)!=NX_CLOCK_ACL_DENIED)return fail("broad write");
  puts("NX_CLOCK_PRELOAD broad_write_acl_denied PASS");
  if(!DeleteFileW(path)||!RemoveDirectoryW(argv[2]))return fail("cleanup");
  return 0;
}
