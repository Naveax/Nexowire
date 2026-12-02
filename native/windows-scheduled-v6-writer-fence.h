/* Companion to the accepted windows-scheduled-v6-custody.c.
 * Include AFTER that implementation in the protected supervisor TU.
 * No process launch, file creation, signing or authority transition.
 * This is a cooperative local OS exclusion primitive, NOT the distributed
 * WriterFence receipt, native drain, equal-HIGH isolation or restore witness.
 * Every participating local writer must use the SAME independently enrolled,
 * pre-existing immutable descriptor/file identity before admission. */
#ifndef NEXOWIRE_SCHEDULED_V6_WRITER_FENCE_H
#define NEXOWIRE_SCHEDULED_V6_WRITER_FENCE_H

typedef struct NX_LOCAL_WRITER_FENCE {
  NX_HELD_FILE held;
  BOOL locked;
} NX_LOCAL_WRITER_FENCE;

/* Closing the local handle does NOT thaw any durable provider state.
 * On crash/ambiguous outcome the independently operated authority retains
 * PENDING/UNKNOWN. There is deliberately no TTL or unlock-and-retry API. */
static void nx_v6_close_local_writer_fence(NX_LOCAL_WRITER_FENCE *f){
  if(!f)return;
  nx_v6_close_file(&f->held);
  SecureZeroMemory(f,sizeof(*f));
}

static BOOL nx_v6_recheck_local_writer_fence(const NX_LOCAL_WRITER_FENCE *f){
  return f&&f->locked&&nx_v6_recheck_file(&f->held);
}

/* out must be a zero-initialized private context. Path and expected hash
 * come from independent enrollment; caller also verifies protected ACL,
 * signer and stable resource mapping, not an operator-controlled path.
 * No fallback to a mutex name, temp file, task name or a different volume. */
static BOOL nx_v6_try_local_writer_fence(const wchar_t *p,const BYTE expected[32],NX_LOCAL_WRITER_FENCE *out){
  if(!out||out->locked||out->held.file||!expected||!nx_canonical_path(p))return FALSE;
  wchar_t drive[4]={p[0],L':',L'\\',0};
  if(GetDriveTypeW(drive)!=DRIVE_FIXED)return FALSE;
  NX_LOCAL_WRITER_FENCE f={0};
  if(!nx_v6_hold_file(p,expected,&f.held))return FALSE;
  wchar_t fsname[32]={0};
  OVERLAPPED region={0};
  BOOL ok=FALSE;
  if(!GetVolumeInformationByHandleW(f.held.file,NULL,0,NULL,NULL,NULL,fsname,32)||
     _wcsicmp(fsname,L"NTFS"))goto done;
  /* The accepted custody helper opens a synchronous, noninherited read
   * handle. An exclusive one-byte lock is permitted on GENERIC_READ.
   * A competing reader may fail during hashing or during LockFileEx;
   * either is denial. No asynchronous pending operation or retry. */
  if(!LockFileEx(f.held.file,LOCKFILE_EXCLUSIVE_LOCK|LOCKFILE_FAIL_IMMEDIATELY,
      0,1,0,&region))goto done;
  f.locked=TRUE;
  if(!nx_v6_recheck_local_writer_fence(&f))goto done;
  *out=f;ok=TRUE;
done:
  if(!ok)nx_v6_close_local_writer_fence(&f);
  return ok;
}
/* The production supervisor must use the independently enrolled volume and
 * file ID, not just a mutable name with identical bytes. */
static BOOL nx_v6_try_enrolled_local_writer_fence(const wchar_t *p,const BYTE expected[32],
    const FILE_ID_INFO *identity,NX_LOCAL_WRITER_FENCE *out){
  if(!identity||!out||out->locked||out->held.file)return FALSE;
  if(!nx_v6_try_local_writer_fence(p,expected,out))return FALSE;
  if(out->held.id.VolumeSerialNumber!=identity->VolumeSerialNumber||
     memcmp(out->held.id.FileId.Identifier,identity->FileId.Identifier,16)){
    nx_v6_close_local_writer_fence(out);
    return FALSE;
  }
  return TRUE;
}
#endif
