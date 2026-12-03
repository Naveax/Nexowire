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
  BOOL active,failed;
} NX_INSTALLER_RELEASE_CUSTODY;
static BOOL nx_installer_release_fail(NX_INSTALLER_RELEASE_CUSTODY *c){
  if(c){c->active=FALSE;c->failed=TRUE;}return FALSE;
}
/* All thirteen source handles already held and independently pinned by
 * the supervisor, not reopened from request paths. No new writer lock. */
static BOOL nx_installer_release_attach(NX_INSTALLER_RELEASE_CUSTODY *c,
    NX_HELD_FILE *const files[NX_INSTALLER_RELEASE_FILES]){
  if(!c||c->active||c->failed||!files)return nx_installer_release_fail(c);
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
/* R5 ordinary writer and R6 historical settlement are distinct paths.
 * These checks are called inside the existing provider's ordered boundary.
 * Never use the history context to authorize a new effect or rollback. */
static BOOL nx_installer_ordinary_stage(NX_INSTALLER_RELEASE_CUSTODY *c,
    NX_R5_WRITER_BOUNDARY *g,NX_ORDINARY_SESSION *s,DWORD stage,
    const BYTE request[32],const BYTE principal[32],BOOL cancelled){
  if(!nx_installer_release_live(c,cancelled)||!nx_r5_assert(g,s,stage,request,principal)){
    nx_r5_unknown(g,s);return nx_installer_release_fail(c);
  }return TRUE;
}
static BOOL nx_installer_ordinary_end(NX_INSTALLER_RELEASE_CUSTODY *c,
    NX_R5_WRITER_BOUNDARY *g,NX_ORDINARY_SESSION *s,
    const BYTE request[32],const BYTE principal[32],BOOL cancelled){
  if(!nx_installer_release_live(c,cancelled)||!nx_r5_end(g,s,request,principal)){
    nx_r5_unknown(g,s);return nx_installer_release_fail(c);
  }c->active=FALSE;c->failed=TRUE;return TRUE;
}
static BOOL nx_installer_history_stage(NX_INSTALLER_RELEASE_CUSTODY *c,
    NX_R6_HISTORY_ARCHIVE *a,DWORD stage,const NX_R6_HISTORY_BINDING *b,BOOL cancelled){
  if(!nx_installer_release_live(c,cancelled)||!nx_r6_archive_assert(a,stage,b)){
    nx_r6_archive_fail(a);return nx_installer_release_fail(c);
  }return TRUE;
}
static BOOL nx_installer_history_end(NX_INSTALLER_RELEASE_CUSTODY *c,
    NX_R6_HISTORY_ARCHIVE *a,const NX_R6_HISTORY_BINDING *b,BOOL cancelled){
  if(!nx_installer_release_live(c,cancelled)||!nx_r6_archive_end(a,b)){
    nx_r6_archive_fail(a);return nx_installer_release_fail(c);
  }c->active=FALSE;c->failed=TRUE;return TRUE;
}
#endif
