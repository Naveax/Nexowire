/* Original creation into the enclosing owner's final slots.
 * Private native source only, not an admission provider or CLI.
 * Include after installer-stage-retirement and protected-supervisor. */
#ifndef NX_INSTALLER_STAGE_CREATE_H
#define NX_INSTALLER_STAGE_CREATE_H
#include <winternl.h>
#include <sddl.h>
typedef NTSTATUS (NTAPI *NX_STAGE_NTCREATE)(PHANDLE,ACCESS_MASK,POBJECT_ATTRIBUTES,
 PIO_STATUS_BLOCK,PLARGE_INTEGER,ULONG,ULONG,ULONG,ULONG,PVOID,ULONG);
/* Private callback from the independently authenticated existing provider.
 * It must hold the original install effect authorization, enrolled ancestor
 * custody, exact operation/intent/release-set and independent freshness.
 * Not the post-create stage_creation callback or a status-only witness.
 * Root index is NX_STAGE_CHILDREN, child indexes are fixed below. */
typedef BOOL (*NX_STAGE_PRECREATE_CHECK)(void *owner,const BYTE operation[32],
  const BYTE intent[32],const BYTE release_set[32],HANDLE ancestor,HANDLE parent,
  const FILE_ID_INFO *parent_id,DWORD index,DWORD length,const BYTE *digest);
typedef struct NX_STAGE_CREATE_OWNER {
  HANDLE parent,parent_guard,ancestor,ancestor_guard;
  FILE_ID_INFO parent_id,ancestor_id;
  const struct NX_STAGE_CREATE_OWNER *self;
  DWORD thread;
  BYTE operation[32],intent[32],release_set[32];
  NX_STAGE_PRECREATE_CHECK precreate;
  void *provider;
  BOOL armed,known_parent_open,failed,absence_verified,closed;
} NX_STAGE_CREATE_OWNER;
static BOOL nx_stage_directory_live(HANDLE h,HANDLE guard,const FILE_ID_INFO *expected,
    const wchar_t *path,BOOL private_acl){
  FILE_ID_INFO id={0};FILE_ATTRIBUTE_TAG_INFO tag={0};wchar_t actual[256];
  if(!h||!guard||!expected||!nx_noninheritable(h)||!nx_noninheritable(guard)||
     !nx_stage_same_object(h,guard)||
     !GetFileInformationByHandleEx(h,FileIdInfo,&id,sizeof(id))||
     memcmp(&id,expected,sizeof(id))||
     !GetFileInformationByHandleEx(h,FileAttributeTagInfo,&tag,sizeof(tag))||
     !(tag.FileAttributes&FILE_ATTRIBUTE_DIRECTORY)||(tag.FileAttributes&FILE_ATTRIBUTE_REPARSE_POINT)||
     (private_acl&&!nx_supervisor_protected_file_acl(h)))return FALSE;
  DWORD n=GetFinalPathNameByHandleW(h,actual,256,FILE_NAME_NORMALIZED|VOLUME_NAME_DOS);
  return n>0&&n<256&&!_wcsicmp(actual,path);
}
static BOOL nx_stage_ancestor_live(const NX_STAGE_CREATE_OWNER *c){
  return c&&c->armed&&!c->failed&&!c->closed&&c->self==c&&c->thread==GetCurrentThreadId()&&
    nx_stage_directory_live(c->ancestor,c->ancestor_guard,&c->ancestor_id,
      L"\\\\?\\C:\\ProgramData",FALSE);
}
static BOOL nx_stage_parent_live(const NX_STAGE_CREATE_OWNER *c){
  return nx_stage_ancestor_live(c)&&c->known_parent_open&&
    nx_stage_directory_live(c->parent,c->parent_guard,&c->parent_id,
      L"\\\\?\\C:\\ProgramData\\Nexowire",TRUE);
}
/* Legacy already-open parent cannot establish share mode retrospectively.
 * Do not adopt it or proceed with creation. AI02 must wire enrolled open. */
static BOOL nx_stage_parent_take(NX_STAGE_CREATE_OWNER *c,HANDLE *parent,const FILE_ID_INFO *expected){
  (void)c;(void)parent;(void)expected;return FALSE;
}
/* Pure payload admission before any independent effect-consume callback.
 * This never creates a file, touches an authority provider, or grants an
 * installation. The native creator re-hashes immediately before FILE_CREATE. */
static BOOL nx_stage_child_payload_live(DWORD index,const BYTE *bytes,DWORD length,
    const BYTE expected[32]){
  BYTE observed[32]={0};
  if(index>=NX_STAGE_CHILDREN)return FALSE;
  if(index==4u)return !bytes&&!length&&!expected;
  return bytes&&length&&length<=1048576u&&expected&&
    nx_installer_sha256(bytes,length,observed)&&!memcmp(observed,expected,32);
}
static BOOL nx_stage_precreate_live(NX_STAGE_CREATE_OWNER *c,DWORD index,DWORD length,const BYTE *digest){
  if(!nx_stage_parent_live(c)||!c->provider||!c->precreate||index>NX_STAGE_CHILDREN||
     (index==NX_STAGE_CHILDREN||index==4u?(length||digest):(!length||length>1048576u||!digest)))return FALSE;
  const NX_STAGE_CREATE_OWNER before=*c;
  BYTE pinned[32]={0};if(digest)memcpy(pinned,digest,32);
  if(!before.precreate(before.provider,before.operation,before.intent,before.release_set,
     before.ancestor,before.parent,&before.parent_id,index,length,digest?pinned:NULL)||
     memcmp(&before,c,sizeof(before))||(digest&&memcmp(pinned,digest,32))||
     !nx_stage_parent_live(c)){c->failed=TRUE;return FALSE;}
  return TRUE;
}
/* Open only the existing enrolled parent relative to original ProgramData
 * ancestor. The kernel enforces FILE_SHARE_READ here; no write/delete share
 * is requested, and conflicting existing access fails. No inferred share
 * mode from a reopened caller-supplied handle. Ancestor's original provenance
 * and share/ancestry protection remain mandatory independent provider inputs.
 * No directory creation occurs in this function. */
static BOOL nx_stage_parent_open_enrolled(NX_STAGE_CREATE_OWNER *c,HANDLE *ancestor,
    const FILE_ID_INFO *ancestor_id,const FILE_ID_INFO *parent_id,
    const BYTE operation[32],const BYTE intent[32],const BYTE release_set[32],
    void *provider,NX_STAGE_PRECREATE_CHECK check){
  if(!c||c->armed||c->closed||c->failed||c->known_parent_open||
     c->absence_verified||c->self||c->parent||c->parent_guard||
     c->ancestor||c->ancestor_guard||c->provider||c->precreate||
     !ancestor||!*ancestor||*ancestor==INVALID_HANDLE_VALUE||
     !ancestor_id||!parent_id||!operation||!intent||!release_set||!provider||!check||
     !nx_ordinary_nonzero(operation)||!nx_ordinary_nonzero(intent)||!nx_ordinary_nonzero(release_set))return FALSE;
  c->armed=TRUE;c->self=c;c->thread=GetCurrentThreadId();c->provider=provider;c->precreate=check;
  c->ancestor=*ancestor;*ancestor=NULL;c->ancestor_id=*ancestor_id;c->parent_id=*parent_id;
  memcpy(c->operation,operation,32);memcpy(c->intent,intent,32);memcpy(c->release_set,release_set,32);
  if(!DuplicateHandle(GetCurrentProcess(),c->ancestor,GetCurrentProcess(),&c->ancestor_guard,
    0,FALSE,DUPLICATE_SAME_ACCESS)||!nx_stage_ancestor_live(c))goto fail;
  NX_STAGE_NTCREATE open=NULL;HMODULE dll=GetModuleHandleW(L"ntdll.dll");
  FARPROC raw=dll?GetProcAddress(dll,"NtCreateFile"):NULL;
  if(!raw||sizeof(raw)!=sizeof(open))goto fail;
  memcpy(&open,&raw,sizeof(open));
  wchar_t name[]=L"Nexowire";UNICODE_STRING u={0};OBJECT_ATTRIBUTES oa={0};IO_STATUS_BLOCK io={0};
  u.Buffer=name;u.Length=(USHORT)(sizeof(name)-sizeof(wchar_t));u.MaximumLength=(USHORT)sizeof(name);
  oa.Length=(ULONG)sizeof(oa);oa.RootDirectory=c->ancestor;oa.ObjectName=&u;oa.Attributes=0x1040u;
  HANDLE h=NULL;
  NTSTATUS status=open(&h,FILE_LIST_DIRECTORY|FILE_ADD_FILE|FILE_ADD_SUBDIRECTORY|
    FILE_TRAVERSE|FILE_READ_ATTRIBUTES|READ_CONTROL|SYNCHRONIZE,
    &oa,&io,NULL,FILE_ATTRIBUTE_NORMAL,FILE_SHARE_READ,1u,0x00200021u,NULL,0);
  if(h&&h!=INVALID_HANDLE_VALUE)c->parent=h;
  if(status!=0||io.Information!=1u||!c->parent||
     !DuplicateHandle(GetCurrentProcess(),c->parent,GetCurrentProcess(),&c->parent_guard,
       0,FALSE,DUPLICATE_SAME_ACCESS))goto fail;
  c->known_parent_open=TRUE;
  if(!nx_stage_parent_live(c))goto fail;
  return TRUE;
fail:
  c->failed=TRUE;return FALSE;
}
/* Read-only namespace probe, relative to retained parent. Only exact
 * OBJECT_NAME_NOT_FOUND proves this fixed name absent at the probe instant.
 * DELETE_PENDING, sharing/ACL errors, reparse, path-not-found and any actual
 * object (including a replacement) are denial. No creation or disposition. */
static BOOL nx_stage_relative_root_absent(HANDLE parent){
  NX_STAGE_NTCREATE open=NULL;HMODULE dll=GetModuleHandleW(L"ntdll.dll");
  FARPROC raw=dll?GetProcAddress(dll,"NtCreateFile"):NULL;
  if(!parent||!raw||sizeof(raw)!=sizeof(open)||!nx_noninheritable(parent)||!nx_no_reparse(parent))return FALSE;
  memcpy(&open,&raw,sizeof(open));
  wchar_t name[]=L"system-agent";UNICODE_STRING u={0};OBJECT_ATTRIBUTES oa={0};IO_STATUS_BLOCK io={0};
  u.Buffer=name;u.Length=(USHORT)(sizeof(name)-sizeof(wchar_t));u.MaximumLength=(USHORT)sizeof(name);
  oa.Length=(ULONG)sizeof(oa);oa.RootDirectory=parent;oa.ObjectName=&u;oa.Attributes=0x1040u;
  HANDLE probe=NULL;
  NTSTATUS status=open(&probe,FILE_READ_ATTRIBUTES|SYNCHRONIZE,&oa,&io,NULL,
    FILE_ATTRIBUTE_NORMAL,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,1u,0x00200020u,NULL,0);
  if(probe&&probe!=INVALID_HANDLE_VALUE){CloseHandle(probe);return FALSE;}
  return status==(NTSTATUS)0xC0000034L;
}
/* Call only after every original and guard is closed, with the existing
 * independently held terminal fence. Probe twice around the fresh fence;
 * caller still owns exclusion through the final release. */
static BOOL nx_stage_verify_final_absence(NX_STAGE_CREATE_OWNER *c,
    NX_STAGE_RETIREMENT *s,void *owner,NX_STAGE_FENCE_CHECK fence){
  if(!c||!s||c->absence_verified||s->failed||!s->children_marked||!s->root_marked||
     !s->root.recorded||!s->root.disposed||s->root.original||s->root.guard||
     !owner||!fence||!nx_stage_parent_live(c))goto fail;
  for(DWORD i=0;i<NX_STAGE_CHILDREN;i++){
    const NX_STAGE_OBJECT *x=&s->children[i];
    if(x->original||x->guard||(x->recorded&&!x->disposed))goto fail;
  }
  if(!fence(owner,s)||!nx_stage_parent_live(c)||!nx_stage_relative_root_absent(c->parent)||
     !fence(owner,s)||!nx_stage_parent_live(c)||!nx_stage_relative_root_absent(c->parent))goto fail;
  c->absence_verified=TRUE;return TRUE;
fail:
  if(c)c->failed=TRUE;
  if(s)s->failed=TRUE;
  return FALSE;
}
/* AI02 must call in place of direct parent CloseHandle, under same owner
 * fence. No completion on partial close; keep remaining slots in owner. */
static BOOL nx_stage_close_verified_parent(NX_STAGE_CREATE_OWNER *c,
    NX_STAGE_RETIREMENT *s,void *owner,NX_STAGE_FENCE_CHECK fence){
  if(!c||!s||s->failed||!owner||!fence||!c->absence_verified||
     !nx_stage_parent_live(c)||!fence(owner,s)||!nx_stage_parent_live(c)||
     !nx_stage_relative_root_absent(c->parent)){
    if(c)c->failed=TRUE;if(s)s->failed=TRUE;return FALSE;
  }
  HANDLE *slots[]={&c->parent_guard,&c->parent,&c->ancestor_guard,&c->ancestor};
  for(DWORD i=0;i<4u;i++){if(!*slots[i]||!CloseHandle(*slots[i])){c->failed=TRUE;s->failed=TRUE;return FALSE;}*slots[i]=NULL;}
  c->closed=TRUE;return TRUE;
}
 /* The enclosing owner must use these predicates for cancellation and final
  * free in addition to its independent terminal and stage-completion checks.
  * An empty owner is not a positive mutation authorization. */
static BOOL nx_stage_create_owner_unarmed_empty(const NX_STAGE_CREATE_OWNER *c){
  return c&&!c->armed&&!c->known_parent_open&&!c->failed&&!c->absence_verified&&
    !c->closed&&!c->self&&!c->parent&&!c->parent_guard&&!c->ancestor&&
    !c->ancestor_guard&&!c->provider&&!c->precreate;
}
static BOOL nx_stage_create_owner_released(const NX_STAGE_CREATE_OWNER *c){
  return c&&c->armed&&c->closed&&c->known_parent_open&&c->absence_verified&&
    !c->failed&&c->self==c&&c->thread==GetCurrentThreadId()&&
    !c->parent&&!c->parent_guard&&!c->ancestor&&!c->ancestor_guard&&
    c->provider&&c->precreate&&nx_ordinary_nonzero(c->operation)&&
    nx_ordinary_nonzero(c->intent)&&nx_ordinary_nonzero(c->release_set);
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
  oa.Length=(ULONG)sizeof(oa);oa.RootDirectory=parent;oa.ObjectName=&u;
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
  if(!c||!s||!c->armed||s->failed||s->root.original||s->root.recorded||!nx_stage_precreate_live(c,NX_STAGE_CHILDREN,0,NULL)||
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
     !nx_supervisor_protected_file_acl(s->root.original)||s->children[index].original||s->children[index].recorded||
     !nx_stage_child_payload_live(index,bytes,length,expected)||
     !nx_stage_precreate_live(c,index,length,expected)||!nx_stage_live(&s->root)||
     !nx_stage_create_one(&s->children[index],s->root.original,names[index],
       index==4u,bytes,length,expected)){
    if(s)s->failed=TRUE;return FALSE;
  }return TRUE;
}
#endif
