/* Private protected-supervisor adapter. The caller owns the exact
 * independent enrollment, signed release policy and provider request.
 * Never include from an untrusted CLI or treat MATCHED as a mutation grant.
 * Include after AI01 custody, writer fence, session, R5 and R6 headers. */
#ifndef NX_INSTALLER_LIFECYCLE_CUSTODY_H
#define NX_INSTALLER_LIFECYCLE_CUSTODY_H
#define NX_INSTALLER_RELEASE_FILES 13U /* original 9 + two signed inventories and their signatures */
typedef struct NX_INSTALLER_RELEASE_CUSTODY {
  NX_HELD_FILE *files[NX_INSTALLER_RELEASE_FILES];
  HANDLE handles[NX_INSTALLER_RELEASE_FILES];
  FILE_ID_INFO identities[NX_INSTALLER_RELEASE_FILES];
  BYTE hashes[NX_INSTALLER_RELEASE_FILES][32];
  NX_R5_WRITER_BOUNDARY *ordinary;
  NX_ORDINARY_SESSION *session;
  NX_R6_HISTORY_ARCHIVE *historical;
  HANDLE writer_handle,terminal_handle;
  NX_ORDINARY_BINDING ordinary_binding;
  NX_R6_HISTORY_BINDING historical_binding;
  BYTE request[32],principal[32];
  BOOL active,failed,complete;
} NX_INSTALLER_RELEASE_CUSTODY;
static BOOL nx_installer_release_fail(NX_INSTALLER_RELEASE_CUSTODY *c){
  if(c&&!c->complete){
    if(c->ordinary||c->session)nx_r5_unknown(c->ordinary,c->session);
    if(c->historical)nx_r6_archive_fail(c->historical);
    c->active=FALSE;c->failed=TRUE;
  }return FALSE;
}
/* All thirteen source handles already held and independently pinned by
 * the supervisor, not reopened from request paths. No new writer lock. */
static BOOL nx_installer_release_attach(NX_INSTALLER_RELEASE_CUSTODY *c,
    NX_HELD_FILE *const files[NX_INSTALLER_RELEASE_FILES]){
  if(!c||c->active||c->failed||c->complete||!files)return nx_installer_release_fail(c);
  for(DWORD i=0;i<NX_INSTALLER_RELEASE_FILES;i++){
    if(!files[i]||!nx_v6_recheck_file(files[i]))return nx_installer_release_fail(c);
    for(DWORD j=0;j<i;j++)if(nx_r6_archive_same_id(&files[i]->id,&c->identities[j]))return nx_installer_release_fail(c);
    c->files[i]=files[i];c->handles[i]=files[i]->file;c->identities[i]=files[i]->id;
    memcpy(c->hashes[i],files[i]->sha256,32);
  }
  c->active=TRUE;return TRUE;
}
static BOOL nx_installer_release_live(NX_INSTALLER_RELEASE_CUSTODY *c,BOOL cancelled){
  if(!c||!c->active||c->failed||cancelled)return nx_installer_release_fail(c);
  for(DWORD i=0;i<NX_INSTALLER_RELEASE_FILES;i++){
    NX_HELD_FILE *f=c->files[i];
    if(!f||f->file!=c->handles[i]||!nx_r6_archive_same_id(&f->id,&c->identities[i])||
       memcmp(f->sha256,c->hashes[i],32)||!nx_v6_recheck_file(f))return nx_installer_release_fail(c);
  }
  return TRUE;
}
/* The first stage binds the private context and exact original handle.
 * Reopening or substituting an otherwise matching context is not admission. */
static BOOL nx_installer_bind_ordinary(NX_INSTALLER_RELEASE_CUSTODY *c,NX_R5_WRITER_BOUNDARY *g,
    NX_ORDINARY_SESSION *s,DWORD stage,const BYTE request[32],const BYTE principal[32]){
  if(!c||!g||!s||!request||!principal||c->historical)return FALSE;
  if(!c->ordinary){
    if(stage!=0||g->session!=s||!g->active)return FALSE;
    c->ordinary=g;c->session=s;c->writer_handle=s->fence.held.file;c->ordinary_binding=g->operation;
    memcpy(c->request,request,32);memcpy(c->principal,principal,32);
  }
  return c->ordinary==g&&c->session==s&&c->writer_handle==s->fence.held.file&&c->writer_handle==g->file&&
    !memcmp(&c->ordinary_binding,&g->operation,sizeof(g->operation))&&!memcmp(c->request,request,32)&&!memcmp(c->principal,principal,32);
}
static BOOL nx_installer_bind_history(NX_INSTALLER_RELEASE_CUSTODY *c,NX_R6_HISTORY_ARCHIVE *a,
    DWORD stage,const NX_R6_HISTORY_BINDING *b){
  if(!c||!a||!b||c->ordinary)return FALSE;
  if(!c->historical){
    if(stage!=0||a->history.phase!=NX_R6_HISTORY_ACTIVE)return FALSE;
    c->historical=a;c->writer_handle=a->history.original_handle;c->terminal_handle=a->archive_handle;c->historical_binding=*b;
  }
  return c->historical==a&&c->writer_handle==a->history.original_handle&&c->writer_handle==a->history.fence.held.file&&
    c->terminal_handle==a->archive_handle&&c->terminal_handle==a->archive.file&&nx_r6_history_equal(&c->historical_binding,b);
}
/* R5 ordinary writer and R6 historical settlement are distinct paths.
 * These checks are called inside the existing provider's ordered boundary.
 * Never use the history context to authorize a new effect or rollback. */
static BOOL nx_installer_ordinary_stage(NX_INSTALLER_RELEASE_CUSTODY *c,
    NX_R5_WRITER_BOUNDARY *g,NX_ORDINARY_SESSION *s,DWORD stage,
    const BYTE request[32],const BYTE principal[32],BOOL cancelled){
  if(!nx_installer_release_live(c,cancelled)||!nx_installer_bind_ordinary(c,g,s,stage,request,principal)||!nx_r5_assert(g,s,stage,request,principal)){
    nx_r5_unknown(g,s);return nx_installer_release_fail(c);
  }return TRUE;
}
static BOOL nx_installer_ordinary_end(NX_INSTALLER_RELEASE_CUSTODY *c,
    NX_R5_WRITER_BOUNDARY *g,NX_ORDINARY_SESSION *s,
    const BYTE request[32],const BYTE principal[32],BOOL cancelled){
  if(!nx_installer_release_live(c,cancelled)||!nx_installer_bind_ordinary(c,g,s,NX_R5_STAGE_COUNT,request,principal)||!nx_r5_end(g,s,request,principal)){
    nx_r5_unknown(g,s);return nx_installer_release_fail(c);
  }c->active=FALSE;c->complete=TRUE;return TRUE;
}
static BOOL nx_installer_history_stage(NX_INSTALLER_RELEASE_CUSTODY *c,
    NX_R6_HISTORY_ARCHIVE *a,DWORD stage,const NX_R6_HISTORY_BINDING *b,BOOL cancelled){
  if(!nx_installer_release_live(c,cancelled)||!nx_installer_bind_history(c,a,stage,b)||!nx_r6_archive_assert(a,stage,b)){
    nx_r6_archive_fail(a);return nx_installer_release_fail(c);
  }return TRUE;
}
static BOOL nx_installer_history_end(NX_INSTALLER_RELEASE_CUSTODY *c,
    NX_R6_HISTORY_ARCHIVE *a,const NX_R6_HISTORY_BINDING *b,BOOL cancelled){
  if(!nx_installer_release_live(c,cancelled)||!nx_installer_bind_history(c,a,NX_R6_HISTORY_STAGES,b)||!nx_r6_archive_end(a,b)){
    nx_r6_archive_fail(a);return nx_installer_release_fail(c);
  }c->active=FALSE;c->complete=TRUE;return TRUE;
}
#endif
