/* AI01: Address-stable enclosing native host for the existing protected
 * supervisor. Include AFTER windows-protected-supervisor-worker-launch.h.
 * This is a private in-process owner, not a new IPC or signature authority.
 * No callback is supplied by the unsigned candidate: admission fails closed.
 */
#ifndef NX_PROTECTED_SUPERVISOR_HOST_OWNER_H
#define NX_PROTECTED_SUPERVISOR_HOST_OWNER_H
#define NX_HOST_AUTHORITY_ABI 1u
#include "windows-installer-stage-create.h"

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
  size_t size; /* reject the previous, less specific ABI layout */
  BOOL (*prestart)(void *opaque,const NX_SCM_RUNTIME_MEASUREMENT *measured,
      const BYTE manifest_sha[32],const BYTE signature_file_sha[32]);
  BOOL (*dispatch)(void *opaque,const NX_ORDINARY_BINDING *binding,
      const NX_SUPERVISOR_ENROLLED_FILE *descriptor,NX_SUPERVISOR_WRITER role,
      const wchar_t *descriptor_path,const BYTE operation_sha[32]);
  BOOL (*receiver)(void *opaque,const BYTE operation_sha[32],
      const FILE_ID_INFO *stage,const FILE_ID_INFO *receipt);
  BOOL (*peer)(void *opaque,HANDLE native_process,const BYTE runtime_manifest_sha[32]);
  BOOL (*terminal)(void *opaque,const BYTE operation_sha[32],
      const BYTE signed_terminal_sha[32]);
  /* Existing authenticated operation owner: verify CREATE_NEW provenance,
   * serialized Node writer, signed receipt bytes and original claim. A
   * witness READBACK or local file-ID match is NOT this authentication. */
  BOOL (*writer_origin)(void *opaque,const BYTE operation_sha[32],
      HANDLE producer,HANDLE job,HANDLE remote_writer,HANDLE local_writer,
      const FILE_ID_INFO *id,const BYTE *signed_bytes_sha);
  BOOL (*stage_creation)(void *opaque,const BYTE operation_sha[32],
      const NX_STAGE_RETIREMENT *stage,DWORD index,HANDLE original,BOOL directory);
  BOOL (*stage_fence)(void *opaque,const BYTE operation_sha[32],
      const BYTE terminal_sha[32],const NX_STAGE_RETIREMENT *stage);
} NX_HOST_AUTHORITY_V1;

typedef struct NX_HOST_PATH_CUSTODY {
  BOOL bound;
  DWORD indices[7];
  wchar_t roles[7][PATH_CAP],manifest[PATH_CAP],signature[PATH_CAP];
} NX_HOST_PATH_CUSTODY;

typedef struct NX_HOST_OWNER {
  DWORD magic,owner_thread;
  struct NX_HOST_OWNER *self;
  NX_HOST_PHASE phase;
  BOOL deferred,retirement_quarantined,worker_touched,receipt_attached;
  BOOL stage_touched,terminal_authenticated,transfer_original_owned;
  NX_SCM_IDENTITY service;
  NX_SCM_INVENTORY inventory;
  NX_CLOCK_LOAD_CUSTODY clock;
  NX_HELD_FILE manifest,signature;
  NX_SCM_RUNTIME_OWNER runtime;
  NX_HOST_PATH_CUSTODY paths;
  BOOL callback_active,callback_worker,callback_fixture;
  NX_HOST_PHASE callback_phase;
  BYTE callback_operation[32],callback_terminal[32];
  const NX_HOST_AUTHORITY_V1 *callback_authority;
  void *callback_opaque;
  NX_WORKER_LAUNCH worker;
  HANDLE original_node_process,original_node_job;
  NX_TRANSFER_TARGET_STAGE_READBACK stage;
  NX_TRANSFER_RECEIPT_READBACK receipt;
  BYTE operation_sha[32],terminal_sha[32];
  HANDLE pending_writer,writer_guard,remote_writer;
  FILE_ID_INFO writer_id;
  BOOL writer_captured;
  NX_STAGE_RETIREMENT installer_stage;
  NX_STAGE_CREATE_OWNER installer_stage_parent;
  BOOL installer_stage_touched,installer_stage_retired;
  const NX_HOST_AUTHORITY_V1 *authority;
  void *authority_opaque;
} NX_HOST_OWNER;

#define NX_HOST_MAGIC 0x4e584831u
static BOOL nx_host_address_live(const NX_HOST_OWNER *o){
  return o&&o->magic==NX_HOST_MAGIC&&o->self==o&&
    o->owner_thread==GetCurrentThreadId()&&!o->callback_active&&o->phase!=NX_HOST_RELEASED;
}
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
  if(o){o->magic=NX_HOST_MAGIC;o->phase=NX_HOST_EMPTY;o->self=o;o->owner_thread=GetCurrentThreadId();}
  return o;
}
static BOOL nx_host_defer(NX_HOST_OWNER *o){
  if(o&&nx_host_address_live(o)){
    o->deferred=TRUE;o->retirement_quarantined=TRUE;
    o->phase=NX_HOST_DEFERRED;
  }
  return FALSE;
}
/* A callback is not permission to re-enter, change the operation or drop
 * retained paths. Test-only unbound terminal fixtures exercise retirement;
 * the linked service has no such exception. */
static BOOL nx_host_callback_paths(NX_HOST_OWNER *o,BOOL worker,BOOL fixture){
#ifdef NX_HOST_UNIT_TEST
  if(fixture&&!o->paths.bound)return TRUE;
#else
  (void)fixture;
#endif
  return nx_scm_runtime_owner_live(&o->runtime)&&nx_host_runtime_paths_live(o,worker);
}
static BOOL nx_host_callback_begin(NX_HOST_OWNER *o,BOOL worker,BOOL fixture){
  if(!nx_host_address_live(o)||!nx_host_callback_paths(o,worker,fixture))return nx_host_defer(o);
  o->callback_phase=o->phase;
  memcpy(o->callback_operation,o->operation_sha,32);
  memcpy(o->callback_terminal,o->terminal_sha,32);
  o->callback_authority=o->authority;o->callback_opaque=o->authority_opaque;
  o->callback_worker=worker;o->callback_fixture=fixture;o->callback_active=TRUE;
  return TRUE;
}
static BOOL nx_host_callback_end(NX_HOST_OWNER *o,BOOL accepted){
  if(!o||!o->callback_active)return FALSE;
  o->callback_active=FALSE;
  if(!nx_host_address_live(o)||o->phase!=o->callback_phase||
     memcmp(o->operation_sha,o->callback_operation,32)||
     memcmp(o->terminal_sha,o->callback_terminal,32)||
     o->authority!=o->callback_authority||o->authority_opaque!=o->callback_opaque||
     !nx_host_callback_paths(o,o->callback_worker,o->callback_fixture))return nx_host_defer(o);
  return accepted;
}
#define NX_HOST_VERIFY(o,worker,fixture,call) \
  (nx_host_callback_begin((o),(worker),(fixture))?nx_host_callback_end((o),(call)):FALSE)

static BOOL nx_host_unarmed(const NX_HOST_OWNER *o){
  return nx_host_address_live(o)&&o->phase!=NX_HOST_DEFERRED&&
    !o->deferred&&!o->retirement_quarantined&&
    !o->worker_touched&&!o->stage_touched&&
    !o->receipt_attached&&!o->original_node_process&&!o->original_node_job&&
    !o->receipt.original_writer&&!o->receipt.receipt_held&&
    !o->pending_writer&&!o->writer_guard&&!o->writer_captured&&!o->installer_stage_touched&&
    !o->installer_stage_parent.armed&&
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
     authority->abi!=NX_HOST_AUTHORITY_ABI||authority->size!=sizeof(*authority)||!authority->prestart||
     !authority->dispatch||!authority->receiver||!authority->peer||!authority->terminal||
     !authority->writer_origin||!authority->stage_creation||!authority->stage_fence||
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
  if(!nx_host_bind_runtime_paths(o,e)||!nx_scm_runtime_owner_measure(&o->runtime,&measured)||
     !NX_HOST_VERIFY(o,FALSE,FALSE,authority->prestart(authority_opaque,&measured,e->manifest_sha,e->signature_sha))||
     !nx_scm_runtime_owner_live(&o->runtime)||
     !nx_worker_attach_scm_owner(&o->worker,&o->runtime)||
     !nx_worker_hold_signed_image(&o->worker,e->worker_path,&e->worker)||
     !nx_worker_image_live(&o->worker)||!nx_host_runtime_paths_live(o,TRUE))goto denied;
  o->phase=NX_HOST_ADMITTED;return TRUE;
denied:
  /* A launch helper may have attempted a guarded cleanup internally.
   * Never free an owner with a retained Job or pending observer. */
  if(o->deferred||o->retirement_quarantined||o->worker.process||o->worker.job||o->worker.observer_cleanup_pending||
     o->worker.retirement_quarantined)return nx_host_defer(o);
  o->phase=NX_HOST_DENIED;return FALSE;
}
/* One owner, one operation. Never replace an earlier operation digest
 * when a later stage, writer, or dispatch request is received. */
static BOOL nx_host_operation_match(const NX_HOST_OWNER *o,const BYTE operation[32]){
  return nx_host_address_live(o)&&operation&&nx_ordinary_nonzero(operation)&&
    (!nx_ordinary_nonzero(o->operation_sha)||!memcmp(o->operation_sha,operation,32));
}
static BOOL nx_host_bind_operation(NX_HOST_OWNER *o,const BYTE operation[32]){
  if(!nx_host_operation_match(o,operation)||
     (o->phase!=NX_HOST_ADMITTED&&o->phase!=NX_HOST_LAUNCHED))return FALSE;
  if(!nx_ordinary_nonzero(o->operation_sha))memcpy(o->operation_sha,operation,32);
  return TRUE;
}
static BOOL nx_host_dispatch_ordinary(NX_HOST_OWNER *o,NX_SUPERVISOR_WRITER role,
    const wchar_t *descriptor,const NX_SUPERVISOR_ENROLLED_FILE *enrolled,
    const NX_ORDINARY_BINDING *binding,const BYTE operation_sha[32]){
  if(!nx_host_address_live(o)||o->phase!=NX_HOST_ADMITTED||!o->authority||
     !o->authority->dispatch||!binding||!enrolled||!operation_sha||
     !nx_host_operation_match(o,operation_sha)||!descriptor||!nx_supervisor_role_valid(role)||
     !nx_scm_runtime_owner_live(&o->runtime)||
     !nx_worker_image_live(&o->worker))return FALSE;
  BYTE original[32];memcpy(original,operation_sha,32);
  if(!NX_HOST_VERIFY(o,TRUE,FALSE,o->authority->dispatch(o->authority_opaque,binding,enrolled,role,descriptor,original)))return nx_host_defer(o);
  if(memcmp(original,operation_sha,32)||o->phase!=NX_HOST_ADMITTED||!nx_host_bind_operation(o,original))return nx_host_defer(o);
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
     !o->authority||!o->authority->peer||
     !NX_HOST_VERIFY(o,TRUE,FALSE,o->authority->peer(o->authority_opaque,authenticated_python,o->runtime.manifest_sha)))
    return FALSE;
  /* FALSE may mean retirement quarantine. Do not lose the original owner. */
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
     !*process||!*job||!readback||!file_id||!parent||!operation_sha||
     !nx_host_operation_match(o,operation_sha)||!o->authority||!o->authority->receiver||!o->authority->peer||
     o->stage_touched||o->original_node_process||o->original_node_job||
     !nx_scm_runtime_owner_live(&o->runtime))return FALSE;
  BYTE original[32];memcpy(original,operation_sha,32);
  HANDLE initial_process=*process,initial_job=*job;
  if(!NX_HOST_VERIFY(o,TRUE,FALSE,o->authority->peer(o->authority_opaque,initial_process,o->runtime.manifest_sha))||
     !NX_HOST_VERIFY(o,TRUE,FALSE,o->authority->receiver(o->authority_opaque,original,file_id,NULL))||
     *process!=initial_process||*job!=initial_job||memcmp(original,operation_sha,32)||
     !nx_host_bind_operation(o,original))return nx_host_defer(o);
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
/* CompareObjectHandles, not file-ID equality, binds two handles to the
 * SAME open file object. Reopening the same path must be rejected. */
static BOOL nx_host_writer_same(HANDLE a,HANDLE b,const FILE_ID_INFO *expected){
  FILE_ID_INFO id={0};
  return a&&b&&a!=INVALID_HANDLE_VALUE&&b!=INVALID_HANDLE_VALUE&&expected&&
    nx_noninheritable(a)&&nx_noninheritable(b)&&GetFileType(a)==FILE_TYPE_DISK&&
    nx_installer_same_kernel_file(a,b)&&nx_no_reparse(a)&&
    GetFileInformationByHandleEx(a,FileIdInfo,&id,sizeof(id))&&
    nx_r6_archive_same_id(&id,expected);
}
/* Read back the slot from the already-held exact Node process. Never accept
 * a PID lookup, a reopened receipt path or a remote numeric value as a
 * local HANDLE. No DUPLICATE_CLOSE_SOURCE: the Node original stays owned
 * by its producer until an authenticated delivery acknowledgement. */
static BOOL nx_host_writer_remote_same(HANDLE producer,HANDLE remote,HANDLE local,
    const FILE_ID_INFO *id){
  HANDLE back=NULL;
  if(!producer||!remote||!DuplicateHandle(producer,remote,GetCurrentProcess(),
      &back,0,FALSE,DUPLICATE_SAME_ACCESS))return FALSE;
  BOOL ok=nx_host_writer_same(local,back,id);
  CloseHandle(back);return ok;
}
/* At CREATE_NEW, the authenticated native producer must transfer a real
 * local custody handle for the original open file object before writing.
 * This function cannot infer creation provenance from a handle or path.
 * Current AI07 fs.open producer needs that actual native bridge; no
 * automatic adoption of a Node CRT fd or file name is provided here. */
static BOOL nx_host_receipt_writer_capture(NX_HOST_OWNER *o,HANDLE *original,
    HANDLE remote,const FILE_ID_INFO *id){
  wchar_t actual[PATH_CAP+4];
  if(!nx_host_address_live(o)||!o->receipt_attached||o->phase==NX_HOST_DEFERRED||
     o->writer_captured||o->pending_writer||o->writer_guard||!original||!*original||
     !id||!remote||!o->authority||!o->authority->writer_origin||
     !nx_transfer_process_readback_live(&o->stage.read)||
     !nx_transfer_node_runtime_live(&o->stage.read)||
     !nx_transfer_receipt_directory_live(&o->receipt)||
     !nx_scm_held_path(*original,actual,(DWORD)(sizeof(actual)/sizeof(actual[0])))||
     _wcsicmp(actual+4,o->receipt.path)||
     !nx_host_writer_remote_same(o->original_node_process,remote,*original,id)||
     !nx_supervisor_protected_file_acl(*original))return FALSE;
  if(!NX_HOST_VERIFY(o,TRUE,FALSE,o->authority->writer_origin(o->authority_opaque,o->operation_sha,
       o->original_node_process,o->original_node_job,remote,*original,id,NULL))||
     !nx_host_writer_remote_same(o->original_node_process,remote,*original,id)||
     !DuplicateHandle(GetCurrentProcess(),*original,GetCurrentProcess(),
       &o->writer_guard,0,FALSE,DUPLICATE_SAME_ACCESS))return nx_host_defer(o);
  o->pending_writer=*original;*original=NULL;o->remote_writer=remote;
  o->writer_id=*id;o->writer_captured=TRUE;
  if(!nx_host_writer_same(o->pending_writer,o->writer_guard,id))return nx_host_defer(o);
  return TRUE;
}
static BOOL nx_host_receipt_writer_adopt(NX_HOST_OWNER *o,HANDLE *original_writer,
    const FILE_ID_INFO *receipt_id,ULONGLONG extent,const BYTE bytes_sha[32]){
  if(!nx_host_address_live(o)||!o->receipt_attached||o->phase==NX_HOST_DEFERRED||
     !o->writer_captured||original_writer!=&o->pending_writer||!*original_writer||
     !receipt_id||!bytes_sha||!nx_ordinary_nonzero(bytes_sha)||
     !nx_r6_archive_same_id(receipt_id,&o->writer_id)||
     !o->authority||!o->authority->receiver||!o->authority->writer_origin)return FALSE;
  if(!nx_transfer_process_readback_live(&o->stage.read)||
     !nx_transfer_node_runtime_live(&o->stage.read)||
     !nx_host_writer_same(*original_writer,o->writer_guard,receipt_id)||
     !nx_host_writer_remote_same(o->original_node_process,o->remote_writer,*original_writer,receipt_id)||
     !NX_HOST_VERIFY(o,TRUE,FALSE,o->authority->writer_origin(o->authority_opaque,o->operation_sha,
       o->original_node_process,o->original_node_job,o->remote_writer,*original_writer,receipt_id,bytes_sha))||
     !nx_host_writer_remote_same(o->original_node_process,o->remote_writer,*original_writer,receipt_id))
    return nx_host_defer(o);
  if(!NX_HOST_VERIFY(o,TRUE,FALSE,o->authority->receiver(o->authority_opaque,o->operation_sha,
       &o->stage.read.object.file.id,receipt_id)))return nx_host_defer(o);
  if(!nx_transfer_receipt_original_handoff(&o->receipt,original_writer,receipt_id,
       extent,bytes_sha))return nx_host_defer(o);
  if(!nx_host_writer_same(o->receipt.original_writer,o->writer_guard,receipt_id)||
     !nx_host_writer_remote_same(o->original_node_process,o->remote_writer,o->receipt.original_writer,receipt_id))
    return nx_host_defer(o);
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
     !NX_HOST_VERIFY(o,TRUE,FALSE,o->authority->receiver(o->authority_opaque,o->operation_sha,
       &o->stage.read.object.file.id,&o->receipt.receipt.file.id))||
     !o->authority->writer_origin||
     !NX_HOST_VERIFY(o,TRUE,FALSE,o->authority->writer_origin(o->authority_opaque,o->operation_sha,
       o->original_node_process,o->original_node_job,o->remote_writer,
       o->receipt.original_writer,&o->writer_id,verified_original_receipt_sha))||
     !nx_host_writer_remote_same(o->original_node_process,o->remote_writer,
       o->receipt.original_writer,&o->writer_id)||
     !nx_host_writer_same(o->receipt.original_writer,o->writer_guard,&o->writer_id)||
     !nx_transfer_receipt_combined_retained(&o->receipt)||
     !nx_transfer_target_stage_readback_finish(&o->stage))
    return nx_host_defer(o);
  return TRUE;
}

/* Recheck the external terminal fence; a previously successful callback
 * is not a cached authorization for a later cleanup attempt. */
static BOOL nx_host_terminal_fence_live(NX_HOST_OWNER *o,const BYTE digest[32]){
  if(!nx_host_address_live(o)||!digest||!nx_ordinary_nonzero(digest)||
     !nx_ordinary_nonzero(o->operation_sha)||!o->authority||!o->authority->terminal||
     (o->terminal_authenticated&&memcmp(o->terminal_sha,digest,32)))return FALSE;
  BYTE original[32];memcpy(original,digest,32);
  if(!NX_HOST_VERIFY(o,(o->worker.image.file!=NULL),TRUE,o->authority->terminal(o->authority_opaque,o->operation_sha,original))||memcmp(original,digest,32))return nx_host_defer(o);
  if(!o->terminal_authenticated){memcpy(o->terminal_sha,original,32);o->terminal_authenticated=TRUE;}
  return TRUE;
}
/* Check local drain before disposing ANY original transfer handle. Even
 * partial stage attachment (remote slot not yet published) retains the
 * process/job. A missing independent or local fence never means absence. */
static BOOL nx_host_receiver_drained(NX_HOST_OWNER *o){
  if(!o->original_node_process&&!o->original_node_job)
    return !o->writer_captured&&!o->stage_touched&&!o->receipt_attached;
  if(!o->original_node_process||!o->original_node_job||
     !nx_owned_receiver_drained(o->original_node_process,o->original_node_job))return FALSE;
  return !o->stage.read.identity.remote||nx_transfer_retained_owner(&o->stage.read);
}
/* Only the independently authorized in-process installer effect owner may
 * enter these private adapters. No signer/provider is in the unsigned
 * service; all bodies are still compiled for the joint build. Existing
 * stage_creation is a provenance check, not an effect permission. */
static BOOL nx_host_installer_signed_composition_present(void){
#ifdef NX_HOST_SIGNED_PROVIDER_HEADER
  return TRUE;
#else
  return FALSE;
#endif
}
static BOOL nx_host_installer_stage_begin(NX_HOST_OWNER *o,HANDLE *parent,
    const FILE_ID_INFO *parent_id,const BYTE operation[32]){
  if(!nx_host_installer_signed_composition_present()||!nx_host_address_live(o)||
     o->phase!=NX_HOST_LAUNCHED||o->installer_stage_touched||o->installer_stage_parent.armed||
     o->stage_touched||o->receipt_attached||!parent||!*parent||*parent==INVALID_HANDLE_VALUE||
     !parent_id||!operation||!nx_ordinary_nonzero(operation)||
     !nx_host_operation_match(o,operation)||!o->authority||!o->authority->stage_creation||
     o->worker.launch_role!=NX_SUPERVISOR_MANUAL||!o->worker.installer||
     o->worker.installer_intent.action!=1||!nx_worker_installer_live(&o->worker)||
     memcmp(&o->worker.launch_binding,&o->worker.installer_binding,sizeof(NX_ORDINARY_BINDING))||
     !nx_scm_runtime_owner_live(&o->runtime))return FALSE;
  /* Once attempted, retain the original parent and any partially created
   * objects in the final owner; never fall back to a path-based cleanup. */
  o->installer_stage_touched=TRUE;
  if(!nx_stage_parent_take(&o->installer_stage_parent,parent,parent_id)||
     !nx_stage_create_root(&o->installer_stage_parent,&o->installer_stage)||
     !NX_HOST_VERIFY(o,TRUE,FALSE,o->authority->stage_creation(o->authority_opaque,o->operation_sha,&o->installer_stage,
       NX_STAGE_CHILDREN,o->installer_stage.root.original,TRUE))||
     !nx_stage_parent_live(&o->installer_stage_parent)||!nx_stage_live(&o->installer_stage.root)){
    o->installer_stage.failed=TRUE;return nx_host_defer(o);
  }
  return TRUE;
}
static BOOL nx_host_installer_stage_child(NX_HOST_OWNER *o,DWORD index,
    const BYTE *bytes,DWORD length,const BYTE expected[32]){
  if(!nx_host_installer_signed_composition_present()||!nx_host_address_live(o)||
     o->phase!=NX_HOST_LAUNCHED||!o->installer_stage_touched||
     !o->installer_stage_parent.armed||o->installer_stage.failed||
     index>=NX_STAGE_CHILDREN||!o->authority||!o->authority->stage_creation)return FALSE;
  if(!nx_worker_installer_live(&o->worker)||!nx_scm_runtime_owner_live(&o->runtime)||
     !nx_stage_create_child(&o->installer_stage_parent,&o->installer_stage,index,bytes,length,expected)||
     !NX_HOST_VERIFY(o,TRUE,FALSE,o->authority->stage_creation(o->authority_opaque,o->operation_sha,&o->installer_stage,
       index,o->installer_stage.children[index].original,index==4u))||
     !nx_stage_parent_live(&o->installer_stage_parent)||!nx_stage_live(&o->installer_stage.children[index])){
    o->installer_stage.failed=TRUE;return nx_host_defer(o);
  }
  return TRUE;
}
/* AI05 exact creation-HANDLE adapter. The independently authenticated
 * owner supplies protected relative creation and complete inventory proof.
 * NX_STAGE_CHILDREN is the root slot sentinel. No path-based cleanup. */
static BOOL nx_host_installer_stage_record(NX_HOST_OWNER *o,DWORD index,
    HANDLE *original,BOOL directory,const BYTE operation[32]){
  if(!nx_host_installer_signed_composition_present()||!nx_host_address_live(o)||
     (o->phase!=NX_HOST_ADMITTED&&o->phase!=NX_HOST_LAUNCHED)||
     !original||!*original||index>NX_STAGE_CHILDREN||
     !nx_host_operation_match(o,operation)||!o->authority||!o->authority->stage_creation||
     !nx_scm_runtime_owner_live(&o->runtime)||o->installer_stage_retired||
     o->installer_stage.failed||o->installer_stage_parent.armed)return FALSE;
  NX_STAGE_OBJECT *object=index==NX_STAGE_CHILDREN?&o->installer_stage.root:&o->installer_stage.children[index];
  if((index==NX_STAGE_CHILDREN&&!directory)||(index<NX_STAGE_CHILDREN&&!o->installer_stage.root.recorded)||
     object->recorded||!nx_supervisor_protected_file_acl(*original))return FALSE;
  BYTE original_op[32];memcpy(original_op,operation,32);
  HANDLE initial=*original;
  if(!NX_HOST_VERIFY(o,TRUE,FALSE,o->authority->stage_creation(o->authority_opaque,original_op,
       &o->installer_stage,index,initial,directory))||*original!=initial||memcmp(original_op,operation,32)||
     !nx_host_bind_operation(o,original_op))return nx_host_defer(o);
  /* After authenticated provenance, move before any capture/hash failure.
   * The enclosing owner retains even an incompletely recorded original. */
  object->original=*original;object->creation_handle=*original;object->directory=directory;
  *original=NULL;o->installer_stage_touched=TRUE;
  if(!nx_stage_record_original(object,object->original,directory)){
    o->installer_stage.failed=TRUE;return nx_host_defer(o);
  }
  return TRUE;
}
static BOOL nx_host_installer_fence(void *opaque,const NX_STAGE_RETIREMENT *stage){
  NX_HOST_OWNER *o=(NX_HOST_OWNER*)opaque;
  if(!nx_host_address_live(o)||stage!=&o->installer_stage||!o->terminal_authenticated||
     !nx_host_receiver_drained(o)||o->worker.observer_cleanup_pending||
     o->worker.process||o->worker.job||!o->installer_stage_parent.armed||
     !nx_stage_parent_live(&o->installer_stage_parent)||
     !nx_host_terminal_fence_live(o,o->terminal_sha)||!o->authority->stage_fence)return FALSE;
  if(!stage->root.disposed&&!nx_supervisor_protected_file_acl(stage->root.original))return FALSE;
  for(DWORD i=0;i<NX_STAGE_CHILDREN;i++){
    const NX_STAGE_OBJECT *x=&stage->children[i];
    if(x->recorded&&!x->disposed&&!nx_supervisor_protected_file_acl(x->original))return FALSE;
    if(!x->recorded&&(x->original||x->guard))return FALSE;
  }
  if(!NX_HOST_VERIFY(o,(o->worker.image.file!=NULL),FALSE,o->authority->stage_fence(o->authority_opaque,o->operation_sha,o->terminal_sha,stage))||
     !nx_stage_parent_live(&o->installer_stage_parent)||!nx_host_receiver_drained(o)||
     o->worker.process||o->worker.job||o->worker.observer_cleanup_pending)return FALSE;
  if(!stage->root.disposed&&(!nx_stage_live(&stage->root)||!nx_supervisor_protected_file_acl(stage->root.original)))return FALSE;
  for(DWORD i=0;i<NX_STAGE_CHILDREN;i++){
    const NX_STAGE_OBJECT *x=&stage->children[i];
    if(x->recorded&&!x->disposed&&(!nx_stage_live(x)||!nx_supervisor_protected_file_acl(x->original)))return FALSE;
    if(!x->recorded&&(x->original||x->guard))return FALSE;
  }
  return TRUE;
}
static BOOL nx_host_close_disposed_stage(NX_STAGE_OBJECT *object){
  if(!object||!object->disposed||!object->original||
     object->original!=object->creation_handle||
     !nx_stage_same_object(object->original,object->guard))return FALSE;
  if(!CloseHandle(object->original))return FALSE;
  object->original=NULL;
  return nx_stage_release_disposed_guard(object);
}
/* Explicit authenticated retirement, not automatic on process exit.
 * On any uncertain disposition, retain owner and remaining exact handles.
 * The provider must verify actual namespace absence before root marking. */
static BOOL nx_host_installer_stage_retire(NX_HOST_OWNER *o,const BYTE digest[32]){
  if(!nx_host_installer_signed_composition_present())return FALSE;
  if(!nx_host_address_live(o)||!o->installer_stage_touched||o->installer_stage_retired||
     !nx_host_terminal_fence_live(o,digest)||!nx_host_installer_fence(o,&o->installer_stage))
    return nx_host_defer(o);
  NX_STAGE_RETIREMENT *s=&o->installer_stage;
  if(!nx_stage_retire_original(s,o,nx_host_installer_fence))return nx_host_defer(o);
  for(DWORD i=0;i<NX_STAGE_CHILDREN;i++){
    if(s->children[i].recorded&&(!nx_host_installer_fence(o,s)||
       !nx_host_close_disposed_stage(&s->children[i])))return nx_host_defer(o);
  }
  if(!nx_stage_retire_root(s,o,nx_host_installer_fence)||
     !nx_host_installer_fence(o,s)||!nx_host_close_disposed_stage(&s->root))
    return nx_host_defer(o);
  /* The final independent fence must attest actual namespace absence
   * after the original root and guard close, not only delete-pending. */
  if(!nx_host_installer_fence(o,s))return nx_host_defer(o);
  if(!CloseHandle(o->installer_stage_parent.parent_guard))return nx_host_defer(o);
  o->installer_stage_parent.parent_guard=NULL;
  if(!CloseHandle(o->installer_stage_parent.parent))return nx_host_defer(o);
  o->installer_stage_parent.parent=NULL;
  o->installer_stage_retired=TRUE;return TRUE;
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
  if(!nx_host_terminal_fence_live(o,signed_terminal_sha)||!nx_host_receiver_drained(o))
    return nx_host_defer(o);
  /* Preflight and close the worker BEFORE losing original receipt custody. */
  if(!nx_worker_launch_close(&o->worker))return nx_host_defer(o);
  o->worker_touched=FALSE;
  if(o->installer_stage_touched&&!o->installer_stage_retired)return nx_host_defer(o);
  if(!nx_host_terminal_fence_live(o,signed_terminal_sha))return nx_host_defer(o);
  if(o->writer_captured){
    HANDLE held=o->pending_writer?o->pending_writer:o->receipt.original_writer;
    if(!nx_host_writer_same(held,o->writer_guard,&o->writer_id))return nx_host_defer(o);
  }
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
  if(o->pending_writer){if(!CloseHandle(o->pending_writer))return nx_host_defer(o);o->pending_writer=NULL;}
  if(o->writer_guard){if(!CloseHandle(o->writer_guard))return nx_host_defer(o);o->writer_guard=NULL;}
  o->writer_captured=FALSE;o->remote_writer=NULL;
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
     (*slot)->receipt.original_writer||(*slot)->pending_writer||(*slot)->writer_guard||
     ((*slot)->installer_stage_touched&&!(*slot)->installer_stage_retired)||
     (*slot)->installer_stage_parent.parent||(*slot)->installer_stage_parent.parent_guard)return FALSE;
  NX_HOST_OWNER *o=*slot;
  if(!nx_host_terminal_fence_live(o,o->terminal_sha))return nx_host_defer(o);
  nx_host_release_runtime(o);
  o->magic=0;o->phase=NX_HOST_RELEASED;
  HeapFree(GetProcessHeap(),0,o);*slot=NULL;return TRUE;
}
#endif
