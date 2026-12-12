/* AI01: Address-stable enclosing native host for the existing protected
 * supervisor. Include AFTER windows-protected-supervisor-worker-launch.h.
 * This is a private in-process owner, not a new IPC or signature authority.
 * No callback is supplied by the unsigned candidate: admission fails closed.
 */
#ifndef NX_PROTECTED_SUPERVISOR_HOST_OWNER_H
#define NX_PROTECTED_SUPERVISOR_HOST_OWNER_H
#define NX_HOST_AUTHORITY_ABI 1u

typedef enum NX_HOST_PHASE {
  NX_HOST_EMPTY=0, NX_HOST_PRESTART=1, NX_HOST_ADMITTED=2,
  NX_HOST_LAUNCHED=3, NX_HOST_DEFERRED=4, NX_HOST_TERMINAL=5,
  NX_HOST_RELEASED=6, NX_HOST_DENIED=7
} NX_HOST_PHASE;

typedef struct NX_HOST_PRESTART_ENROLLMENT {
  const wchar_t *service_name,*host_image,*root,*clock_path,*worker_path;
  const wchar_t *manifest_path,*signature_path;
  const NX_SCM_FILE_PIN *pins;
  DWORD count,indices[7];
  publisher_pin publishers[4];
  NX_CLOCK_LOAD_ENROLLMENT clock;
  NX_WORKER_IMAGE_ENROLLMENT worker;
  BYTE manifest_sha[32],signature_sha[32];
} NX_HOST_PRESTART_ENROLLMENT;

/* AI03 supplies this from an independently deployed, authenticated provider.
 * A NULL or stale implementation is never treated as authorization. Native
 * status/readback and a caller-supplied boolean are not signed evidence.
 * The provider object and opaque context MUST outlive this enclosing owner.
 */
typedef struct NX_HOST_AUTHORITY_V1 {
  DWORD abi;
  BOOL (*prestart)(void *opaque,const NX_SCM_RUNTIME_MEASUREMENT *measured,
      const BYTE manifest_sha[32],const BYTE signature_file_sha[32]);
  BOOL (*dispatch)(void *opaque,const NX_ORDINARY_BINDING *binding,
      const NX_SUPERVISOR_ENROLLED_FILE *descriptor);
  BOOL (*receiver)(void *opaque,const BYTE operation_sha[32],
      const FILE_ID_INFO *stage,const FILE_ID_INFO *receipt);
  BOOL (*peer)(void *opaque,HANDLE native_process,const BYTE runtime_manifest_sha[32]);
  BOOL (*terminal)(void *opaque,const BYTE operation_sha[32],
      const BYTE signed_terminal_sha[32]);
} NX_HOST_AUTHORITY_V1;

/* Snapshot the independently enrolled critical paths before the prestart
 * provider callback. The signed file contents and actual mapped sections
 * are separate checks; this structure never attests a loaded image. */
typedef struct NX_HOST_PATH_CUSTODY {
  BOOL bound;
  DWORD indices[7];
  wchar_t roles[7][PATH_CAP],manifest[PATH_CAP],signature[PATH_CAP];
} NX_HOST_PATH_CUSTODY;

typedef struct NX_HOST_OWNER {
  DWORD magic;
  NX_HOST_PHASE phase;
  BOOL deferred,retirement_quarantined,worker_touched,receipt_attached;
  BOOL stage_touched,terminal_authenticated,transfer_original_owned;
  NX_SCM_IDENTITY service;
  NX_SCM_INVENTORY inventory;
  NX_CLOCK_LOAD_CUSTODY clock;
  NX_HELD_FILE manifest,signature;
  NX_SCM_RUNTIME_OWNER runtime;
  NX_HOST_PATH_CUSTODY paths;
  NX_WORKER_LAUNCH worker;
  HANDLE original_node_process,original_node_job;
  NX_TRANSFER_TARGET_STAGE_READBACK stage;
  NX_TRANSFER_RECEIPT_READBACK receipt;
  BYTE operation_sha[32],terminal_sha[32];
  const NX_HOST_AUTHORITY_V1 *authority;
  void *authority_opaque;
} NX_HOST_OWNER;

#define NX_HOST_MAGIC 0x4e584831u
static BOOL nx_host_address_live(const NX_HOST_OWNER *o){
  return o&&o->magic==NX_HOST_MAGIC&&o->phase!=NX_HOST_RELEASED;
}
/* One enclosing owner is bound to one original operation for its lifetime.
 * Stage adoption and ordinary dispatch may join only the same operation.
 * An unrelated signed request cannot replace the terminal/custody binding. */
static BOOL nx_host_operation_matches(const NX_HOST_OWNER *o,const BYTE digest[32]){
  return nx_host_address_live(o)&&digest&&nx_ordinary_nonzero(digest)&&
    (!nx_ordinary_nonzero(o->operation_sha)||!memcmp(o->operation_sha,digest,32));
}
static BOOL nx_host_bind_original_operation(NX_HOST_OWNER *o,const BYTE digest[32]){
  if(!nx_host_operation_matches(o,digest))return FALSE;
  if(!nx_ordinary_nonzero(o->operation_sha))memcpy(o->operation_sha,digest,32);
  return TRUE;
}
/* Verify each retained ancestor's actual normalized path using the
 * existing HANDLE, not a second path open or a directory listing.
 * A correct on-disk chain is not a mapped DLL/PE section attestation. */
static BOOL nx_host_ancestor_path_live(HANDLE h,const wchar_t *expected,ULONGLONG volume){
  FILE_ATTRIBUTE_TAG_INFO tag={0};FILE_ID_INFO id={0};
  wchar_t actual[PATH_CAP+4];
  return nx_noninheritable(h)&&
    GetFileInformationByHandleEx(h,FileAttributeTagInfo,&tag,sizeof(tag))&&
    (tag.FileAttributes&FILE_ATTRIBUTE_DIRECTORY)&&
    !(tag.FileAttributes&FILE_ATTRIBUTE_REPARSE_POINT)&&
    GetFileInformationByHandleEx(h,FileIdInfo,&id,sizeof(id))&&
    id.VolumeSerialNumber==volume&&
    nx_scm_held_path(h,actual,(DWORD)(sizeof(actual)/sizeof(actual[0])))&&
    !_wcsicmp(actual+4,expected);
}
static BOOL nx_host_path_chain_live(const NX_HELD_FILE *f,const wchar_t *expected){
  wchar_t prefix[PATH_CAP],actual[PATH_CAP+4];
  if(!f||!expected||!nx_canonical_path(expected)||wcslen(expected)>=PATH_CAP||
     !f->ancestor_count||f->ancestor_count>NX_MAX_ANCESTORS||
     !nx_noninheritable(f->file)||!nx_no_reparse(f->file)||
     !nx_clock_same_id(f->file,&f->id)||
     !nx_scm_held_path(f->file,actual,(DWORD)(sizeof(actual)/sizeof(actual[0])))||
     _wcsicmp(actual+4,expected)||wcscpy_s(prefix,PATH_CAP,expected))return FALSE;
  DWORD n=0;wchar_t saved=prefix[3];prefix[3]=0;
  if(!nx_host_ancestor_path_live(f->ancestors[n++],prefix,f->id.VolumeSerialNumber))return FALSE;
  prefix[3]=saved;
  for(wchar_t *c=prefix+3;*c;c++)if(*c==L'\\'){
    *c=0;
    if(n>=f->ancestor_count||
       !nx_host_ancestor_path_live(f->ancestors[n++],prefix,f->id.VolumeSerialNumber))return FALSE;
    *c=L'\\';
  }
  return n==f->ancestor_count&&
    nx_scm_held_path(f->file,actual,(DWORD)(sizeof(actual)/sizeof(actual[0])))&&
    !_wcsicmp(actual+4,expected);
}
static BOOL nx_host_runtime_paths_live(NX_HOST_OWNER *o,BOOL worker_held){
  if(!o||!o->paths.bound||o->runtime.inventory!=&o->inventory||
     !o->inventory.held||!o->inventory.files)return FALSE;
  for(DWORD n=0;n<7;n++){
    DWORD index=o->paths.indices[n];
    if(index>=o->inventory.count||
       !nx_host_path_chain_live(&o->inventory.files[index],o->paths.roles[n]))return FALSE;
  }
  return nx_host_path_chain_live(&o->manifest,o->paths.manifest)&&
    nx_host_path_chain_live(&o->signature,o->paths.signature)&&
    nx_host_path_chain_live(&o->clock.module,o->paths.roles[4])&&
    (!worker_held||(!_wcsicmp(o->worker.path,o->paths.roles[3])&&
      nx_host_path_chain_live(&o->worker.image,o->paths.roles[3])));
}
static BOOL nx_host_bind_runtime_paths(NX_HOST_OWNER *o,const NX_HOST_PRESTART_ENROLLMENT *e){
  if(!o||!e||!e->pins||o->paths.bound||
     !e->manifest_path||!e->signature_path||
     wcslen(e->manifest_path)>=PATH_CAP||wcslen(e->signature_path)>=PATH_CAP||
     wcscpy_s(o->paths.manifest,PATH_CAP,e->manifest_path)||
     wcscpy_s(o->paths.signature,PATH_CAP,e->signature_path))return FALSE;
  for(DWORD n=0;n<7;n++){
    DWORD j=e->indices[n];
    if(j>=e->count||j>=o->inventory.count||!e->pins[j].path||
       wcslen(e->pins[j].path)>=PATH_CAP||
       wcscpy_s(o->paths.roles[n],PATH_CAP,e->pins[j].path))return FALSE;
    o->paths.indices[n]=j;
  }
  o->paths.bound=TRUE;
  return nx_host_runtime_paths_live(o,FALSE);
}
static NX_HOST_OWNER *nx_host_owner_create(void){
  NX_HOST_OWNER *o=(NX_HOST_OWNER*)HeapAlloc(GetProcessHeap(),HEAP_ZERO_MEMORY,sizeof(NX_HOST_OWNER));
  if(o){o->magic=NX_HOST_MAGIC;o->phase=NX_HOST_EMPTY;}
  return o;
}
static BOOL nx_host_defer(NX_HOST_OWNER *o){
  if(o&&nx_host_address_live(o)){
    o->deferred=TRUE;o->retirement_quarantined=TRUE;
    o->phase=NX_HOST_DEFERRED;
  }
  return FALSE;
}
static BOOL nx_host_unarmed(const NX_HOST_OWNER *o){
  return nx_host_address_live(o)&&o->phase!=NX_HOST_DEFERRED&&
    !o->deferred&&!o->retirement_quarantined&&
    !o->worker_touched&&!o->stage_touched&&
    !o->receipt_attached&&!o->original_node_process&&!o->original_node_job&&
    !o->receipt.original_writer&&!o->receipt.receipt_held&&
    !o->worker.process&&!o->worker.job&&!o->worker.observer_cleanup_pending&&
    !o->worker.retirement_quarantined;
}
static void nx_host_release_runtime(NX_HOST_OWNER *o){
  /* Only after all dependent original worker/receiver slots are drained. */
  SecureZeroMemory(&o->runtime,sizeof(o->runtime));
  nx_v6_close_file(&o->manifest);
  nx_v6_close_file(&o->signature);
  nx_clock_finish_load(&o->clock);
  if(o->inventory.files||o->inventory.dirs)nx_scm_inventory_close(&o->inventory);
  nx_scm_identity_close(&o->service);
  o->authority=NULL;o->authority_opaque=NULL;
}
/* Early rejection has not created a worker, adopted a receiver or moved an
 * original writer. No terminal proof is needed to discard that UNARMED state.
 * A deferred/quarantined, armed owner is NEVER reclaimed through this path.
 */
static BOOL nx_host_owner_cancel_unarmed(NX_HOST_OWNER **slot){
  if(!slot||!nx_host_unarmed(*slot))return FALSE;
  NX_HOST_OWNER *o=*slot;
  if(!nx_worker_launch_close(&o->worker))return nx_host_defer(o);
  nx_host_release_runtime(o);
  o->phase=NX_HOST_RELEASED;o->magic=0;
  HeapFree(GetProcessHeap(),0,o);*slot=NULL;return TRUE;
}
/* Real SCM, closed runtime inventory, clock and signed worker-image checks.
 * Enrollment data is obtained from an authenticated signed pre-start owner,
 * not argv or a public transport. No fallback if AI03 verifier is absent.
 */
static BOOL nx_host_owner_prestart(NX_HOST_OWNER *o,
    const NX_HOST_PRESTART_ENROLLMENT *e,const NX_HOST_AUTHORITY_V1 *authority,
    void *authority_opaque){
  if(!nx_host_address_live(o)||o->phase!=NX_HOST_EMPTY||!e||!authority||
     authority->abi!=NX_HOST_AUTHORITY_ABI||!authority->prestart||
     !authority->dispatch||!authority->receiver||!authority->peer||!authority->terminal||
     !e->pins||!e->count||!e->root||!e->host_image||!e->service_name||
     !e->clock_path||!e->worker_path||!e->manifest_path||!e->signature_path||
     !nx_ordinary_nonzero(e->manifest_sha)||!nx_ordinary_nonzero(e->signature_sha))
    return FALSE;
  o->phase=NX_HOST_PRESTART;
  o->authority=authority;o->authority_opaque=authority_opaque;
  if(!nx_scm_identity_open(&o->service,e->service_name,e->host_image)||
     !nx_scm_inventory_hold(&o->inventory,e->root,e->pins,e->count)||
     nx_clock_hold_for_load(&o->clock,e->clock_path,&e->clock)!=NX_CLOCK_HELD||
     !nx_v6_hold_file(e->manifest_path,e->manifest_sha,&o->manifest)||
     !nx_v6_hold_file(e->signature_path,e->signature_sha,&o->signature)||
     !nx_scm_runtime_owner_attach(&o->runtime,&o->service,&o->inventory,&o->clock,
       &o->manifest,&o->signature,e->pins,e->indices,e->publishers))
    goto denied;
  NX_SCM_RUNTIME_MEASUREMENT measured={0};
  if(!nx_host_bind_runtime_paths(o,e)||
     !nx_scm_runtime_owner_measure(&o->runtime,&measured)||
     !authority->prestart(authority_opaque,&measured,e->manifest_sha,e->signature_sha)||
     !nx_scm_runtime_owner_live(&o->runtime)||!nx_host_runtime_paths_live(o,FALSE)||
     !nx_worker_attach_scm_owner(&o->worker,&o->runtime)||
     !nx_worker_hold_signed_image(&o->worker,e->worker_path,&e->worker)||
     !nx_worker_image_live(&o->worker)||!nx_host_runtime_paths_live(o,TRUE))goto denied;
  o->phase=NX_HOST_ADMITTED;return TRUE;
denied:
  /* A launch helper may have attempted a guarded cleanup internally.
   * Never free an owner with a retained Job or pending observer. */
  if(o->worker.process||o->worker.job||o->worker.observer_cleanup_pending||
     o->worker.retirement_quarantined)return nx_host_defer(o);
  o->phase=NX_HOST_DENIED;return FALSE;
}
static BOOL nx_host_dispatch_ordinary(NX_HOST_OWNER *o,NX_SUPERVISOR_WRITER role,
    const wchar_t *descriptor,const NX_SUPERVISOR_ENROLLED_FILE *enrolled,
    const NX_ORDINARY_BINDING *binding,const BYTE operation_sha[32]){
  if(!nx_host_address_live(o)||o->phase!=NX_HOST_ADMITTED||!o->authority||
     !o->authority->dispatch||!binding||!enrolled||
     !nx_host_operation_matches(o,operation_sha)||!nx_scm_runtime_owner_live(&o->runtime)||
     !nx_worker_image_live(&o->worker)||!nx_host_runtime_paths_live(o,TRUE))return FALSE;
  BYTE original[32];memcpy(original,operation_sha,32);
  if(!o->authority->dispatch(o->authority_opaque,binding,enrolled))return FALSE;
  if(o->phase!=NX_HOST_ADMITTED||!nx_host_bind_original_operation(o,original)||
     !nx_host_runtime_paths_live(o,TRUE))return nx_host_defer(o);
  o->worker_touched=TRUE;
  if(!nx_worker_start_ordinary(&o->worker,role,descriptor,enrolled,binding))
    return nx_host_defer(o);
  o->phase=NX_HOST_LAUNCHED;return TRUE;
}
/* Reuse the existing authenticated native relay, not a new pipe protocol.
 * The producer of the already-open Python handles must authenticate its
 * process/image/session separately; this private entrypoint cannot do that.
 */
static BOOL nx_host_relay(NX_HOST_OWNER *o,HANDLE from_python,HANDLE to_python,
    HANDLE authenticated_python){
  if(!nx_host_address_live(o)||o->phase!=NX_HOST_LAUNCHED||
     !nx_scm_runtime_owner_live(&o->runtime)||!nx_worker_process_live(&o->worker)||
     !nx_host_runtime_paths_live(o,TRUE)||!o->authority||!o->authority->peer||
     !o->authority->peer(o->authority_opaque,authenticated_python,o->runtime.manifest_sha))
    return FALSE;
  /* FALSE may mean retirement quarantine. Do not lose the original owner. */
  if(!nx_host_runtime_paths_live(o,TRUE))return nx_host_defer(o);
  BOOL result=nx_worker_serve_relay(&o->worker,from_python,to_python,authenticated_python);
  if(!result||o->worker.observer_cleanup_pending||o->worker.retirement_quarantined)
    return nx_host_defer(o);
  return TRUE;
}
/* Move actual Node process/Job handles into address-stable slots BEFORE
 * calling AI07's original stage readback. Never keep caller-stack pointers.
 * Even a failed partial attachment retains these exact original objects.
 */
static BOOL nx_host_transfer_stage_adopt(NX_HOST_OWNER *o,HANDLE *process,HANDLE *job,
    const wchar_t *stage,const FILE_ID_INFO *file_id,const FILE_ID_INFO *parent,
    ULONGLONG extent,ULONGLONG policy,ULONGLONG until,HANDLE *readback,
    const BYTE operation_sha[32]){
  if(readback)*readback=NULL;
  if(!nx_host_address_live(o)||
     (o->phase!=NX_HOST_ADMITTED&&o->phase!=NX_HOST_LAUNCHED)||!process||!job||
     !*process||!*job||!readback||!file_id||!parent||
     !nx_host_operation_matches(o,operation_sha)||!o->authority||!o->authority->receiver||
     o->stage_touched||o->original_node_process||o->original_node_job||
     !nx_scm_runtime_owner_live(&o->runtime)||!nx_host_runtime_paths_live(o,TRUE))return FALSE;
  BYTE original[32];memcpy(original,operation_sha,32);
  if(!o->authority->receiver(o->authority_opaque,original,file_id,NULL))return FALSE;
  if((o->phase!=NX_HOST_ADMITTED&&o->phase!=NX_HOST_LAUNCHED)||
     o->stage_touched||o->original_node_process||o->original_node_job||
     !nx_host_bind_original_operation(o,original)||
     !nx_host_runtime_paths_live(o,TRUE))return nx_host_defer(o);
  o->original_node_process=*process;o->original_node_job=*job;
  *process=NULL;*job=NULL;o->transfer_original_owned=TRUE;o->stage_touched=TRUE;
  if(!nx_transfer_target_stage_readback_open(&o->stage,&o->runtime,
       &o->original_node_process,&o->original_node_job,stage,file_id,parent,
       extent,policy,until,readback))return nx_host_defer(o);
  return TRUE;
}
/* Directory is the AI07 original live stage's separate receipt namespace.
 * The authenticated creation/writer never reaches this point through a
 * pathname reopen. The same address-stable owner holds both contexts.
 */
static BOOL nx_host_receipt_directory_adopt(NX_HOST_OWNER *o,
    const wchar_t *path,const FILE_ID_INFO *parent){
  if(!nx_host_address_live(o)||!o->stage_touched||o->receipt_attached||
     o->phase==NX_HOST_DEFERRED)return FALSE;
  if(!nx_transfer_target_stage_parent_live(&o->stage)||
     !nx_transfer_receipt_directory_open(&o->receipt,&o->stage,path,parent))
    return nx_host_defer(o);
  o->receipt_attached=TRUE;return TRUE;
}
static BOOL nx_host_receipt_writer_adopt(NX_HOST_OWNER *o,HANDLE *original_writer,
    const FILE_ID_INFO *receipt_id,ULONGLONG extent,const BYTE bytes_sha[32]){
  if(!nx_host_address_live(o)||!o->receipt_attached||o->phase==NX_HOST_DEFERRED||
     !original_writer||!*original_writer||!receipt_id||!bytes_sha||
     !o->authority||!o->authority->receiver)return FALSE;
  if(!o->authority->receiver(o->authority_opaque,o->operation_sha,
       &o->stage.read.object.file.id,receipt_id))return nx_host_defer(o);
  if(!nx_transfer_receipt_original_handoff(&o->receipt,original_writer,receipt_id,
       extent,bytes_sha))return nx_host_defer(o);
  return TRUE;
}
/* Signed original receipt bytes are checked AGAINST the same-kernel HANDLE
 * before explicit stage finish. The caller's verified signed receipt digest
 * is a value from the independent operation owner, never path-based rehash.
 * A lost ACK or expired readback deadline remains quarantined.
 */
static BOOL nx_host_transfer_stage_finish(NX_HOST_OWNER *o,
    const BYTE verified_original_receipt_sha[32]){
  if(!nx_host_address_live(o)||!o->stage_touched||!o->receipt_attached||
     !o->receipt.original_handoff||o->phase==NX_HOST_DEFERRED||
     !verified_original_receipt_sha||!nx_ordinary_nonzero(verified_original_receipt_sha))
    return FALSE;
  if(memcmp(verified_original_receipt_sha,o->receipt.original_bytes_sha,32)||
     !o->authority||!o->authority->receiver||
     !o->authority->receiver(o->authority_opaque,o->operation_sha,
       &o->stage.read.object.file.id,&o->receipt.receipt.file.id)||
     !nx_transfer_receipt_combined_retained(&o->receipt)||
     !nx_transfer_target_stage_readback_finish(&o->stage))
    return nx_host_defer(o);
  return TRUE;
}

/* Terminal acknowledgement is independently bound to the original operation.
 * Local Job exit or the relay's CLOSED_STATUS_ONLY is NEVER a terminal grant.
 * A failed close remains deferred; caller must not destroy/reuse this owner.
 */
static BOOL nx_host_terminal_retire(NX_HOST_OWNER *o,
    const BYTE signed_terminal_sha[32]){
  if(!nx_host_address_live(o)||o->phase==NX_HOST_RELEASED||
     !o->authority||!o->authority->terminal||!signed_terminal_sha||
     !nx_ordinary_nonzero(signed_terminal_sha)||!nx_ordinary_nonzero(o->operation_sha))
    return FALSE;
  if(!o->terminal_authenticated){
    if(!o->authority->terminal(o->authority_opaque,o->operation_sha,signed_terminal_sha))
      return nx_host_defer(o);
    memcpy(o->terminal_sha,signed_terminal_sha,32);o->terminal_authenticated=TRUE;
  }else if(memcmp(o->terminal_sha,signed_terminal_sha,32))return nx_host_defer(o);
  if(o->receipt_attached){
    if(!nx_transfer_receipt_readback_close(&o->receipt))return nx_host_defer(o);
    o->receipt_attached=FALSE;
  }
  if(o->stage_touched){
    if(!nx_transfer_target_stage_readback_close(&o->stage))return nx_host_defer(o);
    o->stage_touched=FALSE;
  }
  if(o->original_node_process){
    if(!nx_owned_receiver_drained(o->original_node_process,o->original_node_job))
      return nx_host_defer(o);
    CloseHandle(o->original_node_process);CloseHandle(o->original_node_job);
    o->original_node_process=NULL;o->original_node_job=NULL;
  }
  /* Even a stage-only owner holds the signed pre-start worker image.
   * CLOSE is mandatory regardless of whether the worker was launched. */
  if(!nx_worker_launch_close(&o->worker))return nx_host_defer(o);
  o->worker_touched=FALSE;
  o->deferred=FALSE;o->retirement_quarantined=FALSE;
  o->phase=NX_HOST_TERMINAL;
  return TRUE;
}
static BOOL nx_host_owner_release_terminal(NX_HOST_OWNER **slot){
  if(!slot||!nx_host_address_live(*slot)||(*slot)->phase!=NX_HOST_TERMINAL||
     !(*slot)->terminal_authenticated||(*slot)->deferred||(*slot)->worker_touched||
     (*slot)->stage_touched||(*slot)->receipt_attached||
     (*slot)->original_node_process||(*slot)->original_node_job||
     (*slot)->worker.process||(*slot)->worker.job||
     (*slot)->worker.parent_acl||(*slot)->worker.image.file||
     (*slot)->receipt.original_writer)return FALSE;
  NX_HOST_OWNER *o=*slot;
  nx_host_release_runtime(o);
  o->magic=0;o->phase=NX_HOST_RELEASED;
  HeapFree(GetProcessHeap(),0,o);*slot=NULL;return TRUE;
}
#endif
