/* Original creation into the enclosing owner's final slots.
 * Private native source only, not an admission provider or CLI.
 * Include after installer-stage-retirement and protected-supervisor. */
#ifndef NX_INSTALLER_STAGE_CREATE_H
#define NX_INSTALLER_STAGE_CREATE_H
#include <winternl.h>
#include <sddl.h>
typedef NTSTATUS (NTAPI *NX_STAGE_NTCREATE)(PHANDLE,ACCESS_MASK,POBJECT_ATTRIBUTES,
 PIO_STATUS_BLOCK,PLARGE_INTEGER,ULONG,ULONG,ULONG,ULONG,PVOID,ULONG);
typedef struct NX_STAGE_CREATE_OWNER {
  HANDLE parent,parent_guard;
  FILE_ID_INFO parent_id;
  BOOL armed;
} NX_STAGE_CREATE_OWNER;
static BOOL nx_stage_parent_live(const NX_STAGE_CREATE_OWNER *c){
  FILE_ID_INFO id={0};FILE_ATTRIBUTE_TAG_INFO tag={0};wchar_t actual[256];
  if(!c||!c->parent||!c->parent_guard||!nx_noninheritable(c->parent)||
     !nx_noninheritable(c->parent_guard)||!nx_stage_same_object(c->parent,c->parent_guard)||
     !GetFileInformationByHandleEx(c->parent,FileIdInfo,&id,sizeof(id))||
     memcmp(&id,&c->parent_id,sizeof(id))||
     !GetFileInformationByHandleEx(c->parent,FileAttributeTagInfo,&tag,sizeof(tag))||
     !(tag.FileAttributes&FILE_ATTRIBUTE_DIRECTORY)||(tag.FileAttributes&FILE_ATTRIBUTE_REPARSE_POINT)||
     !nx_supervisor_protected_file_acl(c->parent))return FALSE;
  DWORD n=GetFinalPathNameByHandleW(c->parent,actual,256,FILE_NAME_NORMALIZED|VOLUME_NAME_DOS);
  return n>0&&n<256&&!_wcsicmp(actual,L"\\\\?\\C:\\ProgramData\\Nexowire");
}
/* Parent must be the independently enrolled original protected parent, with
 * actual directory data access and no external delete share, not a reopened
 * metadata-only handle. Move it before any further operation can fail. */
static BOOL nx_stage_parent_take(NX_STAGE_CREATE_OWNER *c,HANDLE *parent,const FILE_ID_INFO *expected){
  if(!c||c->armed||!parent||!*parent||*parent==INVALID_HANDLE_VALUE||!expected)return FALSE;
  c->armed=TRUE;c->parent=*parent;*parent=NULL;c->parent_id=*expected;
  if(!DuplicateHandle(GetCurrentProcess(),c->parent,GetCurrentProcess(),&c->parent_guard,
     0,FALSE,DUPLICATE_SAME_ACCESS)||!nx_stage_parent_live(c)){return FALSE;}
  return TRUE;
}
/* Native FILE_CREATE (not OPEN_IF), RootDirectory is original held parent.
 * No pathname fallback, no inherited handle, explicit protected SYSTEM/BA DACL.
 * Store any returned handle directly before write/hash/ACL failure. */
static BOOL nx_stage_create_one(NX_STAGE_OBJECT *o,HANDLE parent,const wchar_t *name,
    BOOL directory,const BYTE *bytes,DWORD length,const BYTE expected[32]){
  PSECURITY_DESCRIPTOR sd=NULL;OBJECT_ATTRIBUTES oa={0};UNICODE_STRING u={0};
  IO_STATUS_BLOCK io={0};NX_STAGE_NTCREATE create=NULL;HMODULE dll=GetModuleHandleW(L"ntdll.dll");
  FARPROC raw=dll?GetProcAddress(dll,"NtCreateFile"):NULL;
  if(!o||o->original||o->recorded||!parent||!name||!raw||sizeof(raw)!=sizeof(create)||
     (directory?(bytes||length||expected):(!bytes||!length||length>1048576||!expected)))return FALSE;
  if(!directory){BYTE digest[32];if(!nx_installer_sha256(bytes,length,digest)||memcmp(digest,expected,32))return FALSE;}
  if(!ConvertStringSecurityDescriptorToSecurityDescriptorW(
      L"O:SYG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)",SDDL_REVISION_1,&sd,NULL))return FALSE;
  memcpy(&create,&raw,sizeof(create));
  u.Buffer=(PWSTR)name;u.Length=(USHORT)(wcslen(name)*sizeof(wchar_t));u.MaximumLength=u.Length;
  oa.Length=sizeof(oa);oa.RootDirectory=parent;oa.ObjectName=&u;
  oa.Attributes=0x40u|0x1000u; /* OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE */
  oa.SecurityDescriptor=sd;
  HANDLE h=NULL;
  /* FILE_CREATE=2; FILE_SYNCHRONOUS_IO_NONALERT=0x20;
   * FILE_OPEN_REPARSE_POINT=0x00200000; directory=1/non-directory=0x40. */
  NTSTATUS status=create(&h,GENERIC_READ|GENERIC_WRITE|DELETE|READ_CONTROL|SYNCHRONIZE|(directory?FILE_TRAVERSE:0u),
    &oa,&io,NULL,FILE_ATTRIBUTE_NORMAL,FILE_SHARE_READ,2u,
    0x00200020u|(directory?1u:0x40u),NULL,0);
  LocalFree(sd);
  if(h&&h!=INVALID_HANDLE_VALUE){o->original=h;o->creation_handle=h;o->directory=directory;}
  if(status<0||!o->original||io.Information!=2u||!nx_noninheritable(h)||
     !nx_no_reparse(h)||!nx_supervisor_protected_file_acl(h))return FALSE;
  if(!directory){DWORD wrote=0;if(!WriteFile(h,bytes,length,&wrote,NULL)||wrote!=length||!FlushFileBuffers(h))return FALSE;}
  if(!nx_stage_record_original(o,h,directory))return FALSE;
  return directory||!memcmp(o->digest,expected,32);
}
static BOOL nx_stage_create_root(NX_STAGE_CREATE_OWNER *c,NX_STAGE_RETIREMENT *s){
  if(!c||!s||!c->armed||s->failed||!nx_stage_parent_live(c)||
     !nx_stage_create_one(&s->root,c->parent,L"system-agent",TRUE,NULL,0,NULL)){
    if(s)s->failed=TRUE;return FALSE;
  }return TRUE;
}
static BOOL nx_stage_create_child(NX_STAGE_CREATE_OWNER *c,NX_STAGE_RETIREMENT *s,DWORD index,
    const BYTE *bytes,DWORD length,const BYTE expected[32]){
  static const wchar_t *const names[NX_STAGE_CHILDREN]={
    L"launch.ps1",L"agent.json",L"agent-token.machine.dpapi.json",L"installation.json",L"state"};
  if(!c||!s||!c->armed||s->failed||index>=NX_STAGE_CHILDREN||
     !nx_stage_parent_live(c)||!nx_stage_live(&s->root)||
     !nx_supervisor_protected_file_acl(s->root.original)||
     !nx_stage_create_one(&s->children[index],s->root.original,names[index],
       index==4u,bytes,length,expected)){
    if(s)s->failed=TRUE;return FALSE;
  }return TRUE;
}
#endif
