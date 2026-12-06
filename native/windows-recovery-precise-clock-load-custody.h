/* Private pre-load integration for the existing protected Windows supervisor.
 * Include after AI05 exact trusted_signature / publisher_pin / held_file
 * and AI01 exact native supervisor/custody definitions.
 * Enrollment is independently verified signed release policy, NEVER an IPC
 * argument. This does not load a DLL, issue an effect permit or attest PKI.
 */
#ifndef NX_RECOVERY_PRECISE_CLOCK_LOAD_CUSTODY_H
#define NX_RECOVERY_PRECISE_CLOCK_LOAD_CUSTODY_H
typedef enum NX_CLOCK_LOAD_STATUS {
  NX_CLOCK_EMPTY=0,NX_CLOCK_HELD=1,NX_CLOCK_CLOSED=2,
  NX_CLOCK_INPUT_DENIED=3,NX_CLOCK_FILE_DENIED=4,NX_CLOCK_IDENTITY_DENIED=5,
  NX_CLOCK_ACL_DENIED=6,NX_CLOCK_SIGNATURE_DENIED=7,NX_CLOCK_LOST=8
} NX_CLOCK_LOAD_STATUS;
typedef struct NX_CLOCK_LOAD_ENROLLMENT {
  FILE_ID_INFO module_id,parent_id;
  publisher_pin publisher;
} NX_CLOCK_LOAD_ENROLLMENT;
typedef struct NX_CLOCK_LOAD_CUSTODY {
  NX_CLOCK_LOAD_STATUS state;
  NX_HELD_FILE module;
  HANDLE parent_acl;
  FILE_ID_INFO parent_id;
  wchar_t path[PATH_CAP];
} NX_CLOCK_LOAD_CUSTODY;
static BOOL nx_clock_same_id(HANDLE h,const FILE_ID_INFO *expected){
  FILE_ID_INFO actual={0};
  return h&&h!=INVALID_HANDLE_VALUE&&expected&&
    GetFileInformationByHandleEx(h,FileIdInfo,&actual,sizeof(actual))&&
    nx_r6_archive_same_id(&actual,expected);
}
static void nx_clock_release_handles(NX_CLOCK_LOAD_CUSTODY *c){
  if(c->parent_acl&&c->parent_acl!=INVALID_HANDLE_VALUE)CloseHandle(c->parent_acl);
  c->parent_acl=NULL;nx_v6_close_file(&c->module);
}
static NX_CLOCK_LOAD_STATUS nx_clock_deny(NX_CLOCK_LOAD_CUSTODY *c,NX_CLOCK_LOAD_STATUS why){
  if(c){nx_clock_release_handles(c);c->state=why;}return why;
}
static BOOL nx_clock_native_dll(const held_file *f){
  IMAGE_DOS_HEADER dos;IMAGE_NT_HEADERS64 nt;
  return embedded_pe(f)&&read_at(f->file,0,&dos,sizeof(dos))&&
    read_at(f->file,dos.e_lfanew,&nt,sizeof(nt))&&(nt.FileHeader.Characteristics&IMAGE_FILE_DLL)!=0;
}
/* Same exact handle and ancestors before and after the protected Node load.
 * Ancestor rename/delete exclusion comes from AI01; the independently
 * enrolled immediate directory must also have protected owner/DACL.
 * The signed launcher must separately pin Node image/dependency inventory
 * and safe DLL search policy. Never use this local result as a receipt. */
static BOOL nx_clock_load_live(NX_CLOCK_LOAD_CUSTODY *c){
  if(!c||c->state!=NX_CLOCK_HELD)return FALSE;
  if(!active()||!nx_v6_recheck_file(&c->module)||
     !c->module.ancestor_count||!nx_clock_same_id(c->parent_acl,&c->parent_id)||
     !nx_clock_same_id(c->module.ancestors[c->module.ancestor_count-1],&c->parent_id)||
     !nx_supervisor_protected_file_acl(c->module.file)||
     !nx_supervisor_protected_file_acl(c->parent_acl)){
    nx_clock_deny(c,NX_CLOCK_LOST);return FALSE;
  }
  return TRUE;
}
static NX_CLOCK_LOAD_STATUS nx_clock_hold_for_load(NX_CLOCK_LOAD_CUSTODY *c,
    const wchar_t *path,const NX_CLOCK_LOAD_ENROLLMENT *e){
  BYTE digest[32];wchar_t dir[PATH_CAP];wchar_t *slash;
  held_file signed_file={0};
  if(!c||c->state!=NX_CLOCK_EMPTY)return NX_CLOCK_INPUT_DENIED;
  if(!e||!path||!active()||!valid_pin(e->publisher)||!plain_path(path)||
     wcslen(path)<6||_wcsicmp(path+wcslen(path)-5,L".node")||
     wcscpy_s(c->path,PATH_CAP,path)||wcscpy_s(dir,PATH_CAP,path))
    return nx_clock_deny(c,NX_CLOCK_INPUT_DENIED);
  slash=wcsrchr(dir,L'\\');
  if(!slash||slash<=dir+2)return nx_clock_deny(c,NX_CLOCK_INPUT_DENIED);
  *slash=0;
  for(size_t i=0;i<32;i++){
    wchar_t a=e->publisher.sha[2*i],b=e->publisher.sha[2*i+1];
    digest[i]=(BYTE)(((a<=L'9'?a-L'0':a-L'a'+10)<<4)|(b<=L'9'?b-L'0':b-L'a'+10));
  }
  if(!nx_v6_hold_file(path,digest,&c->module))return nx_clock_deny(c,NX_CLOCK_FILE_DENIED);
  c->parent_acl=CreateFileW(dir,READ_CONTROL|FILE_LIST_DIRECTORY|FILE_READ_ATTRIBUTES,
    FILE_SHARE_READ|FILE_SHARE_WRITE,NULL,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,NULL);
  if(!c->module.ancestor_count||!nx_clock_same_id(c->module.file,&e->module_id)||
     !nx_clock_same_id(c->parent_acl,&e->parent_id)||
     !nx_clock_same_id(c->module.ancestors[c->module.ancestor_count-1],&e->parent_id))
    return nx_clock_deny(c,NX_CLOCK_IDENTITY_DENIED);
  if(!nx_noninheritable(c->parent_acl)||!nx_no_reparse(c->parent_acl)||
     !nx_supervisor_protected_file_acl(c->module.file)||!nx_supervisor_protected_file_acl(c->parent_acl))
    return nx_clock_deny(c,NX_CLOCK_ACL_DENIED);
  signed_file.file=c->module.file;signed_file.path=c->path;signed_file.max_bytes=LIMIT;
  if(!GetFileInformationByHandle(signed_file.file,&signed_file.id)||
     !nx_clock_native_dll(&signed_file)||!trusted_signature(&signed_file,e->publisher))
    return nx_clock_deny(c,NX_CLOCK_SIGNATURE_DENIED);
  c->parent_id=e->parent_id;c->state=NX_CLOCK_HELD;
  if(!nx_clock_load_live(c))return c->state;
  return c->state;
}
static void nx_clock_finish_load(NX_CLOCK_LOAD_CUSTODY *c){
  if(!c)return;
  if(c->state==NX_CLOCK_HELD&&nx_clock_load_live(c)){
    nx_clock_release_handles(c);c->state=NX_CLOCK_CLOSED;
  }else nx_clock_release_handles(c);
}
#endif
