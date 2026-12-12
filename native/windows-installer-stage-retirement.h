/* Private AI05 installer owner adapter. No CLI, path reopen, task mutation,
 * privilege acquisition or authority. Only the actual protected owner may
 * call with ORIGINAL creation handles and an independently fenced absence
 * check. Never use an observed pathname or Scheduler status as that fence.
 * Include after windows-scheduled-v6-custody.c. */
#ifndef NX_INSTALLER_STAGE_RETIREMENT_H
#define NX_INSTALLER_STAGE_RETIREMENT_H
#define NX_STAGE_CHILDREN 5U
typedef struct NX_STAGE_OBJECT {
  HANDLE original,creation_handle,guard;
  FILE_ID_INFO id;
  BYTE digest[32];
  BOOL directory,recorded,disposed;
} NX_STAGE_OBJECT;
typedef struct NX_STAGE_RETIREMENT {
  NX_STAGE_OBJECT root,children[NX_STAGE_CHILDREN];
  BOOL failed,children_marked,root_marked;
} NX_STAGE_RETIREMENT;
typedef BOOL (WINAPI *NX_STAGE_COMPARE)(HANDLE,HANDLE);
static BOOL nx_stage_same_object(HANDLE a,HANDLE b){
  HMODULE k=GetModuleHandleW(L"kernelbase.dll");NX_STAGE_COMPARE compare=NULL;
  FARPROC raw=k?GetProcAddress(k,"CompareObjectHandles"):NULL;
  if(!raw||sizeof(raw)!=sizeof(compare))return FALSE;
  memcpy(&compare,&raw,sizeof(compare));return compare(a,b);
}
static BOOL nx_stage_live(const NX_STAGE_OBJECT *o){
  FILE_ID_INFO id={0};BY_HANDLE_FILE_INFORMATION b={0};BYTE digest[32];
  if(!o||!o->recorded||o->disposed||o->original!=o->creation_handle||!nx_noninheritable(o->original)||!nx_noninheritable(o->guard)||
     !nx_stage_same_object(o->original,o->guard)||
     GetFileType(o->original)!=FILE_TYPE_DISK||!nx_no_reparse(o->original)||
     !GetFileInformationByHandleEx(o->original,FileIdInfo,&id,sizeof(id))||
     memcmp(&id,&o->id,sizeof(id))||
     !GetFileInformationByHandle(o->original,&b)||
     (!!(b.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY)!=!!o->directory))return FALSE;
  return o->directory||(b.nNumberOfLinks==1&&nx_hash_file(o->original,digest)&&
    !memcmp(digest,o->digest,sizeof(digest)));
}
/* Call immediately at creation/final write, before relinquishing the original
 * handle. Owner must use exclusive relative creation under retained parent,
 * protected DACL, no reparse, DELETE rights and deny external write/delete
 * sharing. This API does not reconstruct that provenance from a HANDLE. */
static BOOL nx_stage_record_original(NX_STAGE_OBJECT *o,HANDLE original,BOOL directory){
  if(!o||o->recorded||(o->original&&o->original!=original)||!original||original==INVALID_HANDLE_VALUE)return FALSE;
  NX_STAGE_OBJECT next={0};next.original=original;next.creation_handle=original;next.directory=directory;
  if(!GetFileInformationByHandleEx(original,FileIdInfo,&next.id,sizeof(next.id))||
     (!directory&&!nx_hash_file(original,next.digest)))return FALSE;
  if(!DuplicateHandle(GetCurrentProcess(),original,GetCurrentProcess(),&next.guard,
      0,FALSE,DUPLICATE_SAME_ACCESS))return FALSE;
  next.recorded=TRUE;if(!nx_stage_live(&next)){CloseHandle(next.guard);return FALSE;}
  *o=next;return TRUE;
}
/* A caller-owned check must attest the live original owner context, protected
 * parent/child relationship and DACL, scheduler mutation exclusion, exact
 * attempt, actual absence, and complete handle inventory. The check must
 * remain true through retirement, not be a cached receipt or a bool flag.
 * No callback implementation is provided here: missing owner fails closed. */
typedef BOOL (*NX_STAGE_FENCE_CHECK)(void *owner,const NX_STAGE_RETIREMENT *stage);
static BOOL nx_stage_retire_original(NX_STAGE_RETIREMENT *s,void *owner,NX_STAGE_FENCE_CHECK fence){
  FILE_DISPOSITION_INFO disposition={TRUE};
  if(!s||s->failed||s->children_marked||s->root_marked)return FALSE;
  if(!owner||!fence||!s->root.directory||!nx_stage_live(&s->root)||!fence(owner,s))goto fail;
  for(DWORD i=0;i<NX_STAGE_CHILDREN;i++){
    NX_STAGE_OBJECT *o=&s->children[i];
    if(!o->recorded){if(o->original||o->guard)goto fail;continue;}
    if(!nx_stage_live(o)||!memcmp(&o->id,&s->root.id,sizeof(o->id)))goto fail;
    for(DWORD j=0;j<i;j++)if(s->children[j].recorded&&
      !memcmp(&o->id,&s->children[j].id,sizeof(o->id)))goto fail;
  }
  for(DWORD i=0;i<NX_STAGE_CHILDREN;i++){
    NX_STAGE_OBJECT *o=&s->children[i];
    if(!o->recorded)continue;
    if(!fence(owner,s)||!nx_stage_live(&s->root)||!nx_stage_live(o)||
      !SetFileInformationByHandle(o->original,FileDispositionInfo,&disposition,sizeof(disposition)))goto fail;
    o->disposed=TRUE;
    /* The original owner, not this borrowed adapter, closes its handles.
     * A successful disposition is not a completed directory removal. */
  }
  /* Caller must complete original child retirement and independently verify
   * actual namespace absence before marking root. No automatic root delete
   * while child handles remain live/delete-pending. */
  s->children_marked=TRUE;return TRUE;
fail:
  s->failed=TRUE;return FALSE;
}
/* Explicit owner-driven guard retirement after the original handle has
 * been retired under the same protected owner. No reopen or automatic
 * cleanup after an uncertain disposition. This only releases our guard,
 * not the caller's creation handle. */
static BOOL nx_stage_release_disposed_guard(NX_STAGE_OBJECT *o){
  if(!o||!o->recorded||!o->disposed||!o->guard)return FALSE;
  if(o->original||!CloseHandle(o->guard))return FALSE;
  o->guard=NULL;return TRUE;
}
/* Original owner must close disposed children and their guards, prove
 * actual absence/empty root under its continuous fence, then call this
 * on the original root handle. Kernel rejects nonempty directory. */
static BOOL nx_stage_retire_root(NX_STAGE_RETIREMENT *s,void *owner,NX_STAGE_FENCE_CHECK fence){
  FILE_DISPOSITION_INFO disposition={TRUE};
  if(!s||s->failed||!s->children_marked||s->root_marked)return FALSE;
  if(!owner||!fence||!nx_stage_live(&s->root)||!fence(owner,s))goto fail;
  for(DWORD i=0;i<NX_STAGE_CHILDREN;i++)if(s->children[i].recorded&&
    (!s->children[i].disposed||s->children[i].guard||s->children[i].original))goto fail;
  if(!SetFileInformationByHandle(s->root.original,FileDispositionInfo,&disposition,sizeof(disposition)))goto fail;
  s->root.disposed=TRUE;s->root_marked=TRUE;return TRUE;
fail:
  s->failed=TRUE;return FALSE;
}
#endif
