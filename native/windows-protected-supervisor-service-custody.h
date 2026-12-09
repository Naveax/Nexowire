/* Native SCM and signed runtime custody for the existing supervisor owner.
 * Include after exact AI05 Authenticode verifier, AI01 custody, and AI02
 * precise-clock custody. No SCM installation, public listener, operation
 * grant, caller-controlled executable launch or independent signer.
 *
 * Inventory pins MUST originate from the existing independently verified
 * signed release policy/manifest and enrolled file identities. Native code
 * holds the exact manifest/signature bytes and complete payload, but does
 * not replace the independent Ed25519 manifest/anchor verifier.
 */
#ifndef NX_PROTECTED_SUPERVISOR_SERVICE_CUSTODY_H
#define NX_PROTECTED_SUPERVISOR_SERVICE_CUSTODY_H
#define NX_SCM_FILES_MAX 4096U
#define NX_SCM_DIRS_MAX 4096U
#define NX_SCM_TOTAL_MAX (512ULL*1024*1024)

typedef struct NX_SCM_IDENTITY {
  SC_HANDLE manager,service;
  wchar_t name[65],image[PATH_CAP];
  DWORD pid;
  ULONGLONG creation;
  BOOL active;
} NX_SCM_IDENTITY;
static void nx_scm_identity_close(NX_SCM_IDENTITY *s){
  if(!s)return;
  if(s->service)CloseServiceHandle(s->service);
  if(s->manager)CloseServiceHandle(s->manager);
  SecureZeroMemory(s,sizeof(*s));
}
static BOOL nx_scm_name_valid(const wchar_t *name){
  if(!name)return FALSE;
  size_t n=wcslen(name);if(!n||n>64)return FALSE;
  for(size_t i=0;i<n;i++)if(!((name[i]>=L'A'&&name[i]<=L'Z')||(name[i]>=L'a'&&name[i]<=L'z')||
      (name[i]>=L'0'&&name[i]<=L'9')||name[i]==L'-'||name[i]==L'_'))return FALSE;
  return TRUE;
}
/* The actual process must be a non-impersonating LocalSystem session-zero
 * service with the SCM-created service SID enabled. Admin elevation alone
 * is never equivalent to this identity. */
static BOOL nx_scm_token_live(const wchar_t *name){
  HANDLE token=NULL,imp=NULL,thread=NULL;BOOL ok=FALSE,member=FALSE;
  if(OpenThreadToken(GetCurrentThread(),TOKEN_QUERY,TRUE,&thread)){CloseHandle(thread);return FALSE;}
  if(GetLastError()!=ERROR_NO_TOKEN)return FALSE;
  if(!OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY|TOKEN_DUPLICATE,&token))return FALSE;
  union { ULONGLONG align; BYTE bytes[512]; } user={0};
  DWORD got=0,session=~0U;wchar_t account[96],domain[256];
  union { ULONGLONG align; BYTE bytes[SECURITY_MAX_SID_SIZE]; } sid={0};
  DWORD sid_size=sizeof(sid.bytes),domain_size=256;SID_NAME_USE use=SidTypeUnknown;
  if(!GetTokenInformation(token,TokenUser,user.bytes,(DWORD)sizeof(user.bytes),&got)||
     !IsWellKnownSid(((TOKEN_USER*)user.bytes)->User.Sid,WinLocalSystemSid)||
     !GetTokenInformation(token,TokenSessionId,&session,sizeof(session),&got)||session!=0||
     swprintf_s(account,sizeof(account)/sizeof(account[0]),L"NT SERVICE\\%ls",name)<0||
     !LookupAccountNameW(NULL,account,sid.bytes,&sid_size,domain,&domain_size,&use)||
     !IsValidSid(sid.bytes)||!DuplicateToken(token,SecurityIdentification,&imp)||
     !CheckTokenMembership(imp,sid.bytes,&member)||!member)goto done;
  ok=TRUE;
done:
  if(imp)CloseHandle(imp);
  CloseHandle(token);return ok;
}
static BOOL nx_scm_service_acl(SC_HANDLE service){
  DWORD bytes=0;PSECURITY_DESCRIPTOR sd=NULL;PSID owner=NULL;PACL dacl=NULL;BOOL present=FALSE,def=FALSE,ok=FALSE;
  SECURITY_INFORMATION info=OWNER_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION;
  if(QueryServiceObjectSecurity(service,info,NULL,0,&bytes)||GetLastError()!=ERROR_INSUFFICIENT_BUFFER||
     !bytes||bytes>65536)return FALSE;
  sd=HeapAlloc(GetProcessHeap(),0,bytes);if(!sd)return FALSE;
  if(!QueryServiceObjectSecurity(service,info,sd,bytes,&bytes)||!IsValidSecurityDescriptor(sd)||
     !GetSecurityDescriptorOwner(sd,&owner,&def)||!nx_supervisor_trusted_sid(owner)||
     !GetSecurityDescriptorDacl(sd,&present,&dacl,&def)||!present||!dacl||!IsValidAcl(dacl))goto done;
  const DWORD mutate=SERVICE_CHANGE_CONFIG|SERVICE_START|SERVICE_STOP|SERVICE_PAUSE_CONTINUE|
    SERVICE_USER_DEFINED_CONTROL|DELETE|WRITE_DAC|WRITE_OWNER|GENERIC_WRITE|GENERIC_ALL|GENERIC_EXECUTE;
  for(DWORD i=0;i<dacl->AceCount;i++){
    void *raw=NULL;if(!GetAce(dacl,i,&raw)||!raw)goto done;
    ACE_HEADER *head=(ACE_HEADER*)raw;
    if((head->AceType!=ACCESS_ALLOWED_ACE_TYPE&&head->AceType!=ACCESS_DENIED_ACE_TYPE)||
       head->AceSize<sizeof(ACCESS_ALLOWED_ACE))goto done;
    ACCESS_ALLOWED_ACE *ace=(ACCESS_ALLOWED_ACE*)raw;PSID sid=(PSID)&ace->SidStart;
    DWORD sid_bytes=(DWORD)head->AceSize-(DWORD)FIELD_OFFSET(ACCESS_ALLOWED_ACE,SidStart);
    if(!IsValidSid(sid)||GetLengthSid(sid)>sid_bytes||
       (head->AceType==ACCESS_ALLOWED_ACE_TYPE&&(ace->Mask&mutate)&&!nx_supervisor_trusted_sid(sid)))goto done;
  }
  ok=TRUE;
done:
  HeapFree(GetProcessHeap(),0,sd);return ok;
}
static BOOL nx_scm_identity_check(NX_SCM_IDENTITY *s){
  if(!s||!s->active||!active()||!s->manager||!s->service||s->pid!=GetCurrentProcessId())return FALSE;
  SERVICE_STATUS_PROCESS status={0};DWORD got=0;
  FILETIME c={0},e={0},k={0},u={0};wchar_t image[PATH_CAP],quoted[PATH_CAP+2];DWORD len=PATH_CAP;
  SERVICE_SID_INFO sid={0};
  if(!QueryServiceStatusEx(s->service,SC_STATUS_PROCESS_INFO,(BYTE*)&status,sizeof(status),&got)||
     status.dwCurrentState!=SERVICE_RUNNING||status.dwServiceType!=SERVICE_WIN32_OWN_PROCESS||
     status.dwProcessId!=s->pid||status.dwServiceFlags!=0||
     !GetProcessTimes(GetCurrentProcess(),&c,&e,&k,&u)||(((ULONGLONG)c.dwHighDateTime<<32)|c.dwLowDateTime)!=s->creation||
     !QueryFullProcessImageNameW(GetCurrentProcess(),0,image,&len)||_wcsicmp(image,s->image)||
     !QueryServiceConfig2W(s->service,SERVICE_CONFIG_SERVICE_SID_INFO,(BYTE*)&sid,sizeof(sid),&got)||
     (sid.dwServiceSidType!=SERVICE_SID_TYPE_UNRESTRICTED&&sid.dwServiceSidType!=SERVICE_SID_TYPE_RESTRICTED)||
     swprintf_s(quoted,sizeof(quoted)/sizeof(quoted[0]),L"\"%ls\"",s->image)<0||
     !nx_scm_token_live(s->name)||!nx_scm_service_acl(s->service))return FALSE;
  DWORD bytes=0;
  if(QueryServiceConfigW(s->service,NULL,0,&bytes)||GetLastError()!=ERROR_INSUFFICIENT_BUFFER||
     !bytes||bytes>65536)return FALSE;
  QUERY_SERVICE_CONFIGW *cfg=HeapAlloc(GetProcessHeap(),0,bytes);if(!cfg)return FALSE;
  BOOL ok=QueryServiceConfigW(s->service,cfg,bytes,&bytes)&&cfg->dwServiceType==SERVICE_WIN32_OWN_PROCESS&&
    cfg->lpBinaryPathName&&!_wcsicmp(cfg->lpBinaryPathName,quoted)&&cfg->lpServiceStartName&&
    (!_wcsicmp(cfg->lpServiceStartName,L"LocalSystem")||!_wcsicmp(cfg->lpServiceStartName,L"NT AUTHORITY\\SYSTEM"));
  HeapFree(GetProcessHeap(),0,cfg);return ok;
}
static BOOL nx_scm_identity_live(NX_SCM_IDENTITY *s){
  if(nx_scm_identity_check(s))return TRUE;
  if(s)s->active=FALSE;return FALSE;
}
static BOOL nx_scm_identity_open(NX_SCM_IDENTITY *s,const wchar_t *name,const wchar_t *image){
  FILETIME c={0},e={0},k={0},u={0};
  if(!s||s->active||s->manager||s->service||!nx_scm_name_valid(name)||!plain_path(image)||
     wcscpy_s(s->name,65,name)||wcscpy_s(s->image,PATH_CAP,image))return FALSE;
  s->manager=OpenSCManagerW(NULL,NULL,SC_MANAGER_CONNECT);
  if(s->manager)s->service=OpenServiceW(s->manager,name,SERVICE_QUERY_CONFIG|SERVICE_QUERY_STATUS|READ_CONTROL);
  if(!s->service||!GetProcessTimes(GetCurrentProcess(),&c,&e,&k,&u))goto fail;
  s->pid=GetCurrentProcessId();s->creation=((ULONGLONG)c.dwHighDateTime<<32)|c.dwLowDateTime;s->active=TRUE;
  if(nx_scm_identity_live(s))return TRUE;
fail:
  nx_scm_identity_close(s);return FALSE;
}

typedef struct NX_SCM_FILE_PIN {
  const wchar_t *path;
  FILE_ID_INFO id;
  BYTE sha256[32];
} NX_SCM_FILE_PIN;
typedef struct NX_SCM_DIRECTORY {
  HANDLE handle;
  FILE_ID_INFO id;
} NX_SCM_DIRECTORY;
typedef struct NX_SCM_INVENTORY {
  NX_HELD_FILE *files;
  NX_SCM_DIRECTORY *dirs;
  DWORD count,dir_count,found;
  ULONGLONG bytes;
  BOOL held,failed;
} NX_SCM_INVENTORY;
static void nx_scm_inventory_close(NX_SCM_INVENTORY *i){
  if(!i)return;
  if(i->files){for(DWORD n=0;n<i->count;n++)nx_v6_close_file(&i->files[n]);HeapFree(GetProcessHeap(),0,i->files);}
  if(i->dirs){for(DWORD n=0;n<i->dir_count;n++)CloseHandle(i->dirs[n].handle);HeapFree(GetProcessHeap(),0,i->dirs);}
  SecureZeroMemory(i,sizeof(*i));i->failed=TRUE;
}
/* All initially enrolled children retain no-share-delete handles. Recount
 * each retained directory's current entries as well as rehashing held files:
 * a new file or directory must not silently become part of the load tree.
 * This is a boundary recheck, not atomic prevention of trusted SYSTEM writes. */
static BOOL nx_scm_inventory_namespace_live(NX_SCM_INVENTORY *i){
  if(!i||!i->count||!i->dir_count||!i->dirs)return FALSE;
  DWORD files=0,dirs=0;
  for(DWORD n=0;n<i->dir_count;n++){
    wchar_t actual[PATH_CAP+4],search[PATH_CAP+8];
    DWORD len=GetFinalPathNameByHandleW(i->dirs[n].handle,actual,
      (DWORD)(sizeof(actual)/sizeof(actual[0])),FILE_NAME_NORMALIZED|VOLUME_NAME_DOS);
    if(!active()||len<5||len>=sizeof(actual)/sizeof(actual[0])||
       wcsncmp(actual,L"\\\\?\\",4)||
       swprintf_s(search,sizeof(search)/sizeof(search[0]),L"%ls\\*",actual)<0)return FALSE;
    WIN32_FIND_DATAW entry={0};HANDLE find=FindFirstFileW(search,&entry);
    if(find==INVALID_HANDLE_VALUE){if(GetLastError()==ERROR_FILE_NOT_FOUND)continue;return FALSE;}
    BOOL ok=FALSE;
    do{
      if(!wcscmp(entry.cFileName,L".")||!wcscmp(entry.cFileName,L".."))continue;
      if(!active()||(entry.dwFileAttributes&FILE_ATTRIBUTE_REPARSE_POINT))goto counted;
      if(entry.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY){
        if(++dirs>=i->dir_count)goto counted;
      }else if(++files>i->count)goto counted;
    }while(FindNextFileW(find,&entry));
    ok=GetLastError()==ERROR_NO_MORE_FILES;
counted:
    FindClose(find);if(!ok)return FALSE;
  }
  return files==i->count&&dirs==i->dir_count-1;
}
static BOOL nx_scm_inventory_live(NX_SCM_INVENTORY *i){
  if(!i||!i->held||i->failed||!active()||!i->files||!i->dirs||i->found!=i->count)return FALSE;
  for(DWORD n=0;n<i->dir_count;n++)if(!nx_noninheritable(i->dirs[n].handle)||!nx_no_reparse(i->dirs[n].handle)||
    !nx_clock_same_id(i->dirs[n].handle,&i->dirs[n].id)||!nx_supervisor_protected_file_acl(i->dirs[n].handle))goto fail;
  if(!nx_scm_inventory_namespace_live(i))goto fail;
  for(DWORD n=0;n<i->count;n++)if(!nx_v6_recheck_file(&i->files[n])||
    !nx_supervisor_protected_file_acl(i->files[n].file))goto fail;
  if(!nx_scm_inventory_namespace_live(i))goto fail;
  return TRUE;
fail:
  i->failed=TRUE;return FALSE;
}
static BOOL nx_scm_inventory_dir(NX_SCM_INVENTORY *i,const wchar_t *path){
  if(i->dir_count>=NX_SCM_DIRS_MAX)return FALSE;
  HANDLE h=CreateFileW(path,READ_CONTROL|FILE_LIST_DIRECTORY|FILE_READ_ATTRIBUTES,
    FILE_SHARE_READ|FILE_SHARE_WRITE,NULL,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,NULL);
  if(h==INVALID_HANDLE_VALUE)return FALSE;
  FILE_ATTRIBUTE_TAG_INFO tag={0};FILE_ID_INFO id={0};wchar_t actual[PATH_CAP+4];
  DWORD n=GetFinalPathNameByHandleW(h,actual,(DWORD)(sizeof(actual)/sizeof(actual[0])),FILE_NAME_NORMALIZED|VOLUME_NAME_DOS);
  if(!nx_noninheritable(h)||!GetFileInformationByHandleEx(h,FileAttributeTagInfo,&tag,sizeof(tag))||
     !(tag.FileAttributes&FILE_ATTRIBUTE_DIRECTORY)||(tag.FileAttributes&FILE_ATTRIBUTE_REPARSE_POINT)||
     !GetFileInformationByHandleEx(h,FileIdInfo,&id,sizeof(id))||
     n<5||n>=sizeof(actual)/sizeof(actual[0])||wcsncmp(actual,L"\\\\?\\",4)||_wcsicmp(actual+4,path)||
     !nx_supervisor_protected_file_acl(h)){CloseHandle(h);return FALSE;}
  for(DWORD j=0;j<i->dir_count;j++)if(nx_r6_archive_same_id(&i->dirs[j].id,&id)){CloseHandle(h);return FALSE;}
  i->dirs[i->dir_count].handle=h;i->dirs[i->dir_count++].id=id;return TRUE;
}
static BOOL nx_scm_inventory_walk(NX_SCM_INVENTORY *i,const NX_SCM_FILE_PIN *pins,const wchar_t *dir,DWORD depth){
  if(!active()||depth>24||!nx_scm_inventory_dir(i,dir))return FALSE;
  wchar_t search[PATH_CAP],child[PATH_CAP];
  if(swprintf_s(search,PATH_CAP,L"%ls\\*",dir)<0)return FALSE;
  WIN32_FIND_DATAW entry={0};HANDLE find=FindFirstFileW(search,&entry);
  if(find==INVALID_HANDLE_VALUE)return GetLastError()==ERROR_FILE_NOT_FOUND;
  BOOL ok=FALSE;
  do{
    if(!wcscmp(entry.cFileName,L".")||!wcscmp(entry.cFileName,L".."))continue;
    if(!active()||(entry.dwFileAttributes&FILE_ATTRIBUTE_REPARSE_POINT)||
       swprintf_s(child,PATH_CAP,L"%ls\\%ls",dir,entry.cFileName)<0||!nx_canonical_path(child))goto done;
    if(entry.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY){
      if(!nx_scm_inventory_walk(i,pins,child,depth+1))goto done;
    }else{
      DWORD lo=0,hi=i->count;
      while(lo<hi){DWORD mid=lo+(hi-lo)/2;int cmp=_wcsicmp(pins[mid].path,child);if(cmp<0)lo=mid+1;else hi=mid;}
      if(lo>=i->count||_wcsicmp(pins[lo].path,child)||i->files[lo].file||
         !nx_v6_hold_file(child,pins[lo].sha256,&i->files[lo])||
         !nx_r6_archive_same_id(&i->files[lo].id,&pins[lo].id)||
         !nx_supervisor_protected_file_acl(i->files[lo].file))goto done;
      LARGE_INTEGER size={0};
      if(!GetFileSizeEx(i->files[lo].file,&size)||size.QuadPart<=0||
         (ULONGLONG)size.QuadPart>NX_SCM_TOTAL_MAX-i->bytes)goto done;
      i->bytes+=(ULONGLONG)size.QuadPart;i->found++;
    }
  }while(FindNextFileW(find,&entry));
  ok=GetLastError()==ERROR_NO_MORE_FILES;
done:
  FindClose(find);return ok;
}
/* Complete payload coverage under protected directories. No unlisted file,
 * reparse, alias, file-ID substitution, missing file, or writable source.
 * Pins come from the existing independently authenticated signed manifest;
 * local matching is NOT a release signature or effect authorization. */
static BOOL nx_scm_inventory_hold(NX_SCM_INVENTORY *i,const wchar_t *root,const NX_SCM_FILE_PIN *pins,DWORD count){
  if(!i||i->held||i->failed||i->files||i->dirs||!plain_path(root)||!pins||!count||count>NX_SCM_FILES_MAX)return FALSE;
  size_t len=wcslen(root);
  for(DWORD n=0;n<count;n++)if(!pins[n].path||!nx_canonical_path(pins[n].path)||wcslen(pins[n].path)<=len||
      _wcsnicmp(pins[n].path,root,len)||pins[n].path[len]!=L'\\'||!nx_ordinary_nonzero(pins[n].sha256)||
      (n&&_wcsicmp(pins[n-1].path,pins[n].path)>=0))return FALSE;
  i->count=count;i->files=HeapAlloc(GetProcessHeap(),HEAP_ZERO_MEMORY,(SIZE_T)count*sizeof(NX_HELD_FILE));
  i->dirs=HeapAlloc(GetProcessHeap(),HEAP_ZERO_MEMORY,(SIZE_T)NX_SCM_DIRS_MAX*sizeof(NX_SCM_DIRECTORY));
  if(i->files&&i->dirs&&nx_scm_inventory_walk(i,pins,root,0)&&i->found==count){
    i->held=TRUE;if(nx_scm_inventory_live(i))return TRUE;
  }
  nx_scm_inventory_close(i);return FALSE;
}

/* Hash exact relative ASCII paths, sizes and held file digests. Only the
 * existing private owner can supply these handles. No signature, grant,
 * permanent fence or claim of atomic prevention of privileged changes. */
static BOOL nx_scm_held_path(HANDLE file,wchar_t *path,DWORD cap){
  DWORD len=GetFinalPathNameByHandleW(file,path,cap,FILE_NAME_NORMALIZED|VOLUME_NAME_DOS);
  return len>=5&&len<cap&&!wcsncmp(path,L"\\\\?\\",4);
}
static BOOL nx_scm_hash_le(BCRYPT_HASH_HANDLE h,ULONGLONG v,DWORD bytes){
  BYTE raw[8]={0};
  if(bytes!=4&&bytes!=8)return FALSE;
  for(DWORD n=0;n<bytes;n++){raw[n]=(BYTE)(v&255);v>>=8;}
  return !v&&BCryptHashData(h,raw,bytes,0)>=0;
}
static BOOL nx_scm_inventory_measure(NX_SCM_INVENTORY *i,BYTE result[32]){
  static const BYTE domain[]="nexowire.core.runtime.held-inventory.v1";
  BCRYPT_ALG_HANDLE alg=NULL;BCRYPT_HASH_HANDLE hash=NULL;BOOL ok=FALSE;
  BYTE digest[32]={0};wchar_t root[PATH_CAP+4],full[PATH_CAP+4];char previous[241]={0};
  if(!result)return FALSE;
  SecureZeroMemory(result,32);
  if(!nx_scm_inventory_live(i)||!nx_scm_held_path(i->dirs[0].handle,root,(DWORD)(sizeof(root)/sizeof(root[0]))))return FALSE;
  size_t base=wcslen(root);
  if(BCryptOpenAlgorithmProvider(&alg,BCRYPT_SHA256_ALGORITHM,NULL,0)<0||
     BCryptCreateHash(alg,&hash,NULL,0,NULL,0,0)<0||
     BCryptHashData(hash,(PUCHAR)domain,(ULONG)sizeof(domain),0)<0||
     !nx_scm_hash_le(hash,i->count,4))goto done;
  ULONGLONG total=0;
  for(DWORD n=0;n<i->count;n++){
    LARGE_INTEGER bytes={0};char name[241]={0},folded[241]={0};
    NX_HELD_FILE *f=&i->files[n];
    if(!active()||!nx_scm_held_path(f->file,full,(DWORD)(sizeof(full)/sizeof(full[0])))||
       wcslen(full)<=base||_wcsnicmp(root,full,base)||full[base]!=L'\\'||
       !GetFileSizeEx(f->file,&bytes)||bytes.QuadPart<=0||
       (ULONGLONG)bytes.QuadPart>NX_SCM_TOTAL_MAX-total)goto done;
    const wchar_t *rel=full+base+1;size_t count=wcslen(rel);
    if(!count||count>240)goto done;
    for(size_t k=0;k<count;k++){
      wchar_t x=rel[k];if(x==L'\\')x=L'/';
      if(!((x>=L'A'&&x<=L'Z')||(x>=L'a'&&x<=L'z')||(x>=L'0'&&x<=L'9')||x==L'.'||x==L'_'||x==L'-'||x==L'/'))goto done;
      name[k]=(char)x;folded[k]=(char)(x>=L'A'&&x<=L'Z'?x+32:x);
    }
    if(n&&strcmp(previous,folded)>=0)goto done;
    memcpy(previous,folded,count+1);
    if(!nx_scm_hash_le(hash,(ULONGLONG)count,4)||BCryptHashData(hash,(PUCHAR)name,(ULONG)count,0)<0||
       !nx_scm_hash_le(hash,(ULONGLONG)bytes.QuadPart,8)||BCryptHashData(hash,f->sha256,32,0)<0)goto done;
    total+=(ULONGLONG)bytes.QuadPart;
  }
  if(total!=i->bytes||BCryptFinishHash(hash,digest,32,0)<0||!nx_scm_inventory_live(i))goto done;
  memcpy(result,digest,32);ok=TRUE;
done:
  if(hash)BCryptDestroyHash(hash);
  if(alg)BCryptCloseAlgorithmProvider(alg,0);
  return ok;
}

/* Same independent publisher pins used by AI05. The file MUST already be
 * in the retained inventory; signature is checked on that actual handle. */
static BOOL nx_scm_inventory_pe(NX_SCM_INVENTORY *i,DWORD index,const wchar_t *path,publisher_pin pin,BOOL dll){
  if(!i||!i->held||index>=i->count||!valid_pin(pin)||!plain_path(path)||
     !nx_v6_recheck_file(&i->files[index])||!equal_hex(i->files[index].sha256,32,pin.sha))return FALSE;
  held_file f={0};f.file=i->files[index].file;f.path=path;f.max_bytes=LIMIT;
  IMAGE_DOS_HEADER dos;IMAGE_NT_HEADERS64 nt;
  return GetFileInformationByHandle(f.file,&f.id)&&embedded_pe(&f)&&
    read_at(f.file,0,&dos,sizeof(dos))&&read_at(f.file,dos.e_lfanew,&nt,sizeof(nt))&&
    ((nt.FileHeader.Characteristics&IMAGE_FILE_DLL)!=0)==dll&&trusted_signature(&f,pin)&&nx_v6_recheck_file(&i->files[index]);
}
typedef struct NX_SCM_RUNTIME_OWNER {
  NX_SCM_IDENTITY *identity;
  NX_SCM_INVENTORY *inventory;
  NX_CLOCK_LOAD_CUSTODY *clock;
  NX_HELD_FILE *manifest,*signature;
  HANDLE manifest_handle,signature_handle;
  FILE_ID_INFO manifest_id,signature_id,worker_id,python_id,node_id;
  BYTE manifest_sha[32],signature_sha[32],worker_sha[32],python_sha[32],node_sha[32];
  DWORD python_index,node_index;
  HANDLE python_handle,node_handle;
  BOOL attached,failed;
} NX_SCM_RUNTIME_OWNER;
static BOOL nx_scm_runtime_owner_live(NX_SCM_RUNTIME_OWNER *o){
  BOOL ok=o&&o->attached&&!o->failed&&nx_scm_identity_live(o->identity)&&nx_scm_inventory_live(o->inventory)&&
    nx_clock_load_live(o->clock)&&o->manifest&&o->signature&&o->manifest->file==o->manifest_handle&&
    o->signature->file==o->signature_handle&&nx_r6_archive_same_id(&o->manifest->id,&o->manifest_id)&&
    nx_r6_archive_same_id(&o->signature->id,&o->signature_id)&&!memcmp(o->manifest->sha256,o->manifest_sha,32)&&
    !memcmp(o->signature->sha256,o->signature_sha,32)&&nx_v6_recheck_file(o->manifest)&&nx_v6_recheck_file(o->signature)&&
    nx_supervisor_protected_file_acl(o->manifest->file)&&nx_supervisor_protected_file_acl(o->signature->file);
  if(!ok&&o)o->failed=TRUE;
  return ok;
}
typedef struct NX_SCM_RUNTIME_MEASUREMENT {
  BYTE manifest_sha[32],signature_file_sha[32],inventory_sha[32];
  DWORD files;
  ULONGLONG payload_bytes;
} NX_SCM_RUNTIME_MEASUREMENT;
/* Read-only native measurement from the already retained owner. Does not
 * authenticate an independent anchor or manufacture an observer signature. */
static BOOL nx_scm_runtime_owner_measure(NX_SCM_RUNTIME_OWNER *o,NX_SCM_RUNTIME_MEASUREMENT *out){
  if(!out)return FALSE;
  SecureZeroMemory(out,sizeof(*out));
  NX_SCM_RUNTIME_MEASUREMENT next={0};
  if(!nx_scm_runtime_owner_live(o)||!nx_scm_inventory_measure(o->inventory,next.inventory_sha)||
     !nx_scm_runtime_owner_live(o))return FALSE;
  memcpy(next.manifest_sha,o->manifest_sha,32);memcpy(next.signature_file_sha,o->signature_sha,32);
  next.files=o->inventory->count;next.payload_bytes=o->inventory->bytes;*out=next;return TRUE;
}
/* This source only joins actual SCM identity, the retained closed inventory,
 * the exact signed native executables, signed clock preload, and previously
 * independently authenticated manifest bytes. It does not run Node/Python
 * or substitute for the independent manifest/anchor authorization. */
static BOOL nx_scm_runtime_owner_attach(NX_SCM_RUNTIME_OWNER *o,NX_SCM_IDENTITY *identity,
    NX_SCM_INVENTORY *inventory,NX_CLOCK_LOAD_CUSTODY *clock,NX_HELD_FILE *manifest,NX_HELD_FILE *signature,
    const NX_SCM_FILE_PIN *pins,const DWORD indices[7],const publisher_pin publishers[4]){
  if(!o||o->attached||o->failed||!pins||!indices||!publishers||!manifest||!signature||
     !nx_scm_identity_live(identity)||!nx_scm_inventory_live(inventory)||!nx_clock_load_live(clock)||
     !nx_v6_recheck_file(manifest)||!nx_v6_recheck_file(signature)||nx_r6_archive_same_id(&manifest->id,&signature->id))return FALSE;
  /* Seven exact roles: host, Node, Python, worker, clock, Python transport,
   * compiled TS entrypoint. All are distinct retained inventory entries. */
  for(DWORD n=0;n<7;n++){
    DWORD j=indices[n];if(j>=inventory->count||!pins[j].path||
       !nx_r6_archive_same_id(&pins[j].id,&inventory->files[j].id)||
       memcmp(pins[j].sha256,inventory->files[j].sha256,32))return FALSE;
    wchar_t actual[PATH_CAP+4];
    if(!nx_scm_held_path(inventory->files[j].file,actual,(DWORD)(sizeof(actual)/sizeof(actual[0])))||
       _wcsicmp(actual+4,pins[j].path))return FALSE;
    for(DWORD k=0;k<n;k++)if(indices[k]==j)return FALSE;
  }
  static const wchar_t *const names[]={L"node.exe",L"python.exe",L"windows-protected-supervisor-worker.exe",NULL,L"protected-supervisor-transport.py",L"recovery-provider-runtime-admission.js"};
  for(DWORD n=1;n<7;n++){
    const wchar_t *path=pins[indices[n]].path,*slash=wcsrchr(path,L'\\');
    if(!slash||(names[n-1]&&_wcsicmp(slash+1,names[n-1])))return FALSE;
  }
  for(DWORD n=0;n<inventory->count;n++)if(nx_r6_archive_same_id(&inventory->files[n].id,&manifest->id)||
     nx_r6_archive_same_id(&inventory->files[n].id,&signature->id))return FALSE;
  if(_wcsicmp(pins[indices[0]].path,identity->image)||_wcsicmp(pins[indices[4]].path,clock->path)||
     !nx_r6_archive_same_id(&inventory->files[indices[4]].id,&clock->module.id)||
     memcmp(inventory->files[indices[4]].sha256,clock->module.sha256,32))return FALSE;
  for(DWORD n=0;n<4;n++)if(!nx_scm_inventory_pe(inventory,indices[n],pins[indices[n]].path,publishers[n],FALSE))return FALSE;
  o->identity=identity;o->inventory=inventory;o->clock=clock;o->manifest=manifest;o->signature=signature;
  o->manifest_handle=manifest->file;o->signature_handle=signature->file;o->manifest_id=manifest->id;o->signature_id=signature->id;
  o->node_index=indices[1];o->node_handle=inventory->files[indices[1]].file;
  o->node_id=inventory->files[indices[1]].id;
  memcpy(o->node_sha,inventory->files[indices[1]].sha256,32);
  o->python_index=indices[2];o->python_handle=inventory->files[indices[2]].file;
  o->python_id=inventory->files[indices[2]].id;
  memcpy(o->python_sha,inventory->files[indices[2]].sha256,32);
  o->worker_id=inventory->files[indices[3]].id;memcpy(o->worker_sha,inventory->files[indices[3]].sha256,32);
  memcpy(o->manifest_sha,manifest->sha256,32);memcpy(o->signature_sha,signature->sha256,32);o->attached=TRUE;
  if(nx_scm_runtime_owner_live(o))return TRUE;
  SecureZeroMemory(o,sizeof(*o));o->failed=TRUE;return FALSE;
}
#endif
