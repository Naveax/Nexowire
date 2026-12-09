/* Reusable R6 held original signed terminal archive adapter.
 * The exact canonical signed envelope and independently enrolled file ID
 * must come from the original protected archive record, not an RPC path.
 * Holding the envelope protects bytes/identity; it does not verify its
 * signature, prove old-operation quiescence, or issue any effect capability.
 * The existing R6 provider remains responsible for original signer, current
 * independent consent, permanent fence and durable authority verification. */
#ifndef NEXOWIRE_WINDOWS_ORDINARY_WRITER_R6_ARCHIVE_H
#define NEXOWIRE_WINDOWS_ORDINARY_WRITER_R6_ARCHIVE_H
typedef struct NX_R6_HISTORY_ARCHIVE {
  NX_R6_HISTORY_CONTEXT history;
  NX_HELD_FILE archive;
  HANDLE archive_handle;
  FILE_ID_INFO archive_enrolled;
} NX_R6_HISTORY_ARCHIVE;
static BOOL nx_r6_archive_same_id(const FILE_ID_INFO *a,const FILE_ID_INFO *b){
  return a->VolumeSerialNumber==b->VolumeSerialNumber&&
    !memcmp(a->FileId.Identifier,b->FileId.Identifier,16);
}
static void nx_r6_archive_close(NX_R6_HISTORY_ARCHIVE *a){
  if(!a)return;
  nx_r6_history_close(&a->history);
  nx_v6_close_file(&a->archive);a->archive_handle=NULL;
}
static BOOL nx_r6_archive_fail(NX_R6_HISTORY_ARCHIVE *a){
  if(a)nx_r6_history_fail(&a->history);
  return FALSE;
}
static BOOL nx_r6_archive_begin(NX_R6_HISTORY_ARCHIVE *a,const wchar_t *descriptor_path,
    const BYTE descriptor[32],const FILE_ID_INFO *descriptor_id,
    const wchar_t *archive_path,const FILE_ID_INFO *archive_id,
    const NX_R6_HISTORY_BINDING *b){
  if(!a||a->history.phase!=NX_R6_HISTORY_EMPTY||a->archive.file||!archive_id||
    !descriptor_id||!nx_r6_history_valid(b)||!nx_canonical_path(archive_path)||
    nx_r6_archive_same_id(descriptor_id,archive_id))return nx_r6_archive_fail(a);
  wchar_t drive[4]={archive_path[0],L':',L'\\',0},fs[32]={0};
  if(GetDriveTypeW(drive)!=DRIVE_FIXED)return nx_r6_archive_fail(a);
  if(!nx_r6_history_begin(&a->history,descriptor_path,descriptor,descriptor_id,b))
    return nx_r6_archive_fail(a);
  if(!nx_v6_hold_file(archive_path,b->terminal_archive,&a->archive)||
     !nx_r6_archive_same_id(&a->archive.id,archive_id)||
     !GetVolumeInformationByHandleW(a->archive.file,NULL,0,NULL,NULL,NULL,fs,32)||
     _wcsicmp(fs,L"NTFS")){
    nx_r6_archive_fail(a);nx_r6_archive_close(a);return FALSE;
  }
  a->archive_handle=a->archive.file;a->archive_enrolled=*archive_id;
  return TRUE;
}
static BOOL nx_r6_archive_live(NX_R6_HISTORY_ARCHIVE *a,const NX_R6_HISTORY_BINDING *b){
  if(!a||!b||!a->archive_handle||a->archive.file!=a->archive_handle||
    !nx_r6_archive_same_id(&a->archive.id,&a->archive_enrolled)||
    memcmp(a->archive.sha256,b->terminal_archive,32)||!nx_v6_recheck_file(&a->archive))
    return nx_r6_archive_fail(a);
  return TRUE;
}
static BOOL nx_r6_archive_assert(NX_R6_HISTORY_ARCHIVE *a,DWORD stage,
    const NX_R6_HISTORY_BINDING *b){
  if(!nx_r6_archive_live(a,b))return FALSE;
  return nx_r6_history_assert(&a->history,stage,b);
}
static BOOL nx_r6_archive_end(NX_R6_HISTORY_ARCHIVE *a,const NX_R6_HISTORY_BINDING *b){
  if(!nx_r6_archive_live(a,b))return FALSE;
  return nx_r6_history_end(&a->history,b);
}
#endif
