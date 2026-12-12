/* AI01: separate private host composition. Include in the existing host
 * translation unit after AI02's sole shared owner header, before the
 * independently provisioned provider. No new wire, signer or public CLI.
 * All peer launch/provenance decisions remain with the signed composition.
 */
#include "windows-original-receipt-writer-bridge.h"

/* Protected receipt v1: smaller common bound; legacy storage is not admission. */
#define NX_HOST_RECEIPT_CONTRACT_VERSION 1u
#define NX_HOST_RECEIPT_CONTRACT_MAX 8192ULL
static BOOL nx_host_receipt_v1_extent(DWORD version,ULONGLONG bytes){
  return version==NX_HOST_RECEIPT_CONTRACT_VERSION&&bytes>0&&bytes<=NX_HOST_RECEIPT_CONTRACT_MAX;
}
static BOOL nx_host_receipt_v1_file(HANDLE original,DWORD version,ULONGLONG extent){
  LARGE_INTEGER size={0};
  return nx_host_receipt_v1_extent(version,extent)&&original&&original!=INVALID_HANDLE_VALUE&&
    nx_noninheritable(original)&&GetFileType(original)==FILE_TYPE_DISK&&
    GetFileSizeEx(original,&size)&&size.QuadPart>0&&(ULONGLONG)size.QuadPart==extent;
}

typedef struct NX_HOST_RELAY_COMPOSITION {
  struct NX_HOST_RELAY_COMPOSITION *self;
  DWORD thread;
  NX_HOST_OWNER *owner;
  HANDLE process,job,process_guard,job_guard;
  NX_PRIVATE_CHANNEL from_python,to_python;
  HANDLE remote_read,remote_write;
  HANDLE stranded_writer,node_process_guard,node_job_guard,writer_remote;
  DWORD writer_pid,writer_session;
  ULONGLONG writer_creation,writer_extent;
  FILE_ID_INFO writer_id;
  BYTE writer_bytes_sha[32];
  BOOL writer_captured,writer_adopted,writer_finished;
  BOOL prepared,attempted,delivered,failed,relayed,retired;
} NX_HOST_RELAY_COMPOSITION;
/* One address-stable service composition; never a borrowed stack pointer. */
static NX_HOST_RELAY_COMPOSITION nx_host_service_composition={0};
static BOOL nx_host_composition_release_ready(const NX_HOST_OWNER *o){
  return !nx_host_service_composition.self||
    (nx_host_service_composition.owner==o&&nx_host_service_composition.retired);
}

static BOOL nx_host_composition_live(NX_HOST_RELAY_COMPOSITION *c){
  return c&&c->self==c&&c->thread==GetCurrentThreadId()&&
    nx_host_address_live(c->owner)&&!c->retired;
}
static BOOL nx_host_composition_fail(NX_HOST_RELAY_COMPOSITION *c){
  if(nx_host_composition_live(c)){c->failed=TRUE;nx_host_defer(c->owner);}
  return FALSE;
}
static BOOL nx_host_composition_begin(NX_HOST_RELAY_COMPOSITION *c,NX_HOST_OWNER *o){
  if(c!=&nx_host_service_composition||c->self||!nx_host_address_live(o)||o->phase!=NX_HOST_ADMITTED||
     !o->authority||!o->authority->peer||!nx_scm_runtime_owner_live(&o->runtime))return FALSE;
  c->self=c;c->owner=o;c->thread=GetCurrentThreadId();return TRUE;
}
static BOOL nx_host_composition_prepare(NX_HOST_RELAY_COMPOSITION *c,NX_HOST_OWNER *o){
  if(c!=&nx_host_service_composition||(!c->self&&!nx_host_composition_begin(c,o))||
     !nx_host_composition_live(c)||c->owner!=o||c->prepared||c->failed||
     o->phase!=NX_HOST_ADMITTED)return FALSE;
  if(!nx_v6_open_channel(&c->from_python)||!nx_v6_open_channel(&c->to_python))
    return nx_host_composition_fail(c);
  c->prepared=TRUE;return TRUE;
}
/* These are the original child-side pipe ends created by this owner.
 * CompareObjectHandles is required; same pipe type or a numeric value
 * alone proves nothing. Never use DUPLICATE_CLOSE_SOURCE. */
static BOOL nx_host_composition_remote_same(HANDLE process,HANDLE remote,HANDLE original){
  HANDLE back=NULL;
  if(!process||!remote||!original||!nx_noninheritable(original)||
     GetFileType(original)!=FILE_TYPE_PIPE||
     !DuplicateHandle(process,remote,GetCurrentProcess(),&back,0,FALSE,DUPLICATE_SAME_ACCESS))
    return FALSE;
  BOOL ok=nx_noninheritable(back)&&GetFileType(back)==FILE_TYPE_PIPE&&
    nx_installer_same_kernel_file(original,back);
  CloseHandle(back);return ok;
}
static BOOL nx_host_composition_peer_live(NX_HOST_RELAY_COMPOSITION *c){
  if(!nx_host_composition_live(c)||!c->process||!c->job||
     !nx_installer_same_kernel_file(c->process,c->process_guard)||
     !nx_installer_same_kernel_file(c->job,c->job_guard)||
     !nx_scm_runtime_owner_live(&c->owner->runtime))return FALSE;
  NX_SCM_RUNTIME_OWNER *r=&c->owner->runtime;
  NX_OBSERVER_PROCESS_LEDGER identity={0};wchar_t path[PATH_CAP+4];
  FILETIME ct={0},et={0},kt={0},ut={0};
  if(r->python_index>=r->inventory->count||
     r->inventory->files[r->python_index].file!=r->python_handle||
     !nx_r6_archive_same_id(&r->inventory->files[r->python_index].id,&r->python_id)||
     memcmp(r->inventory->files[r->python_index].sha256,r->python_sha,32)||
     !nx_scm_held_path(r->python_handle,path,(DWORD)(sizeof(path)/sizeof(path[0])))||
     wcscpy_s(identity.image,PATH_CAP,path+4)||
     !GetProcessTimes(c->process,&ct,&et,&kt,&ut))return FALSE;
  identity.process=c->process;identity.job=c->job;
  identity.pid=GetProcessId(c->process);identity.thread=c->thread;
  identity.creation=((ULONGLONG)ct.dwHighDateTime<<32)|ct.dwLowDateTime;
  if(!nx_observer_process_identity_live(&identity))return FALSE;
#ifdef NX_HOST_VERIFY
  /* AI02's sole common header owns pre/post callback path and operation
   * validation. Do not bypass it via a direct provider callback. */
  if(!c->owner->authority||!c->owner->authority->peer||
     !NX_HOST_VERIFY(c->owner,TRUE,FALSE,
       c->owner->authority->peer(c->owner->authority_opaque,c->process,r->manifest_sha)))return FALSE;
  return nx_observer_process_identity_live(&identity)&&nx_scm_runtime_owner_live(r)&&
    nx_installer_same_kernel_file(c->process,c->process_guard)&&
    nx_installer_same_kernel_file(c->job,c->job_guard);
#else
  /* Old baseline shared header has no AI02/AI04 callback guard. An unsigned
   * fixture can compile, but cannot authenticate a positive peer. */
  return FALSE;
#endif
}
/* Original process/job slots are moved before any remote duplication.
 * The signed launcher supplies the exact contained Python root, not a PID.
 * Child must wait for the existing native channel handoff; no new wire.
 * Remote slots remain in the child; partial delivery retains all local
 * objects and prevents any second dispatch. */
static BOOL nx_host_composition_attach_python(NX_HOST_RELAY_COMPOSITION *c,
    HANDLE *process,HANDLE *job,HANDLE *child_read,HANDLE *child_write){
  if(!process||!job||!child_read||!child_write||process==job||child_read==child_write||
     child_read==process||child_read==job||child_write==process||child_write==job)return FALSE;
  *child_read=NULL;*child_write=NULL;
  if(!nx_host_composition_live(c)||!c->prepared||c->attempted||c->failed||
     !*process||!*job||!nx_noninheritable(*process)||!nx_noninheritable(*job))return FALSE;
  c->attempted=TRUE;c->process=*process;c->job=*job;*process=NULL;*job=NULL;
  HANDLE self=GetCurrentProcess();
  if(!DuplicateHandle(self,c->process,self,&c->process_guard,0,FALSE,DUPLICATE_SAME_ACCESS)||
     !DuplicateHandle(self,c->job,self,&c->job_guard,0,FALSE,DUPLICATE_SAME_ACCESS)||
     !nx_host_composition_peer_live(c)||
     !DuplicateHandle(self,c->to_python.read_end,c->process,&c->remote_read,0,FALSE,DUPLICATE_SAME_ACCESS)||
     !nx_host_composition_remote_same(c->process,c->remote_read,c->to_python.read_end)||
     !DuplicateHandle(self,c->from_python.write_end,c->process,&c->remote_write,0,FALSE,DUPLICATE_SAME_ACCESS)||
     !nx_host_composition_remote_same(c->process,c->remote_write,c->from_python.write_end)||
     !nx_host_composition_peer_live(c))return nx_host_composition_fail(c);
  /* Caller delivers these exact two numeric child slots via its existing
   * authenticated launch mechanism. They are NOT local HANDLEs. */
  *child_read=c->remote_read;*child_write=c->remote_write;return TRUE;
}
/* AI03 authenticated peer must have accepted the exact slots before relay.
 * Recheck both remote objects; only then drop the local child-side copies
 * to preserve ordinary pipe EOF semantics. No new receipt/ACK codec. */
static BOOL nx_host_composition_dispatch(NX_HOST_RELAY_COMPOSITION *c,
    NX_SUPERVISOR_WRITER role,const wchar_t *descriptor,
    const NX_SUPERVISOR_ENROLLED_FILE *enrolled,const NX_ORDINARY_BINDING *binding,
    const BYTE operation_sha[32]){
  if(!nx_host_composition_live(c)||c->failed||c->delivered||!c->attempted||
     !nx_host_composition_peer_live(c)||
     !nx_host_composition_remote_same(c->process,c->remote_read,c->to_python.read_end)||
     !nx_host_composition_remote_same(c->process,c->remote_write,c->from_python.write_end))
    return nx_host_composition_fail(c);
  c->delivered=TRUE;
  if(!CloseHandle(c->to_python.read_end))return nx_host_composition_fail(c);
  c->to_python.read_end=NULL;
  if(!CloseHandle(c->from_python.write_end))return nx_host_composition_fail(c);
  c->from_python.write_end=NULL;
  if(!nx_host_dispatch_ordinary(c->owner,role,descriptor,enrolled,binding,operation_sha)||
     !nx_host_composition_peer_live(c)||
     !nx_host_relay(c->owner,c->from_python.read_end,c->to_python.write_end,c->process))
    return nx_host_composition_fail(c);
  c->relayed=TRUE;return TRUE;
}
/* AI07 producer ABI entry: duplicate the actual original creation slot
 * FROM the already retained Node process. The bridge cannot accept a CRT
 * fd or path, and never closes the producer's remote slot. Failed capture
 * retains the delivered local handle in this composition. */
static BOOL nx_host_composition_writer_capture(NX_HOST_RELAY_COMPOSITION *c,
    HANDLE producer,HANDLE job,HANDLE remote,DWORD pid,ULONGLONG creation,DWORD session,
    const FILE_ID_INFO *id){
  if(!nx_host_composition_live(c)||c->failed||c->stranded_writer||
     c->writer_captured||c->node_process_guard||c->node_job_guard||
     !producer||!job||!remote||!id||!c->owner->original_node_process||
     !c->owner->original_node_job||
     !nx_installer_same_kernel_file(producer,c->owner->original_node_process)||
     !nx_installer_same_kernel_file(job,c->owner->original_node_job)||
     !nx_transfer_process_readback_live(&c->owner->stage.read)||
     !nx_transfer_node_runtime_live(&c->owner->stage.read))return FALSE;
  HANDLE self=GetCurrentProcess();
  if(!DuplicateHandle(self,producer,self,&c->node_process_guard,0,FALSE,DUPLICATE_SAME_ACCESS)||
     !DuplicateHandle(self,job,self,&c->node_job_guard,0,FALSE,DUPLICATE_SAME_ACCESS))
    return nx_host_composition_fail(c);
  /* Exact AI07 producer adapter, not a second implementation of capture.
   * Its identity checks use the retained process handle, never PID lookup. */
  if(!nx07_capture_node_writer(c->owner,&c->stranded_writer,remote,pid,creation,session,id))
    return nx_host_composition_fail(c);
  c->writer_remote=remote;c->writer_pid=pid;c->writer_creation=creation;
  c->writer_session=session;c->writer_id=*id;c->writer_captured=TRUE;return TRUE;
}
static BOOL nx_host_composition_writer_live(NX_HOST_RELAY_COMPOSITION *c,HANDLE remote,
    DWORD pid,ULONGLONG creation,DWORD session,const FILE_ID_INFO *id,HANDLE local){
  FILETIME ct={0},et={0},kt={0},ut={0};DWORD observed=0;
  if(!nx_host_composition_live(c)||c->failed||!c->writer_captured||
     !id||remote!=c->writer_remote||pid!=c->writer_pid||creation!=c->writer_creation||
     session!=c->writer_session||!nx_r6_archive_same_id(id,&c->writer_id)||
     !nx_installer_same_kernel_file(c->owner->original_node_process,c->node_process_guard)||
     !nx_installer_same_kernel_file(c->owner->original_node_job,c->node_job_guard)||
     !nx_transfer_process_readback_live(&c->owner->stage.read)||
     !nx_transfer_node_runtime_live(&c->owner->stage.read)||
     GetProcessId(c->node_process_guard)!=pid||
     !GetProcessTimes(c->node_process_guard,&ct,&et,&kt,&ut)||
     (((ULONGLONG)ct.dwHighDateTime<<32)|ct.dwLowDateTime)!=creation||
     !ProcessIdToSessionId(pid,&observed)||observed!=session)return FALSE;
  return nx_host_writer_remote_same(c->node_process_guard,remote,local,id);
}
static BOOL nx_host_composition_writer_adopt(NX_HOST_RELAY_COMPOSITION *c,HANDLE remote,
    DWORD pid,ULONGLONG creation,DWORD session,const FILE_ID_INFO *id,
    ULONGLONG extent,const BYTE signed_bytes_sha[32]){
  if(!nx_host_composition_live(c)||c->failed||c->stranded_writer||
     c->writer_adopted||!signed_bytes_sha||
     !nx_host_receipt_v1_file(c->owner->pending_writer,NX_HOST_RECEIPT_CONTRACT_VERSION,extent)||
     !nx_host_composition_writer_live(c,remote,pid,creation,session,id,c->owner->pending_writer))
    return nx_host_composition_fail(c);
  if(!nx07_adopt_node_writer(c->owner,id,extent,signed_bytes_sha)||
     !nx_host_composition_writer_live(c,remote,pid,creation,session,id,c->owner->receipt.original_writer))
    return nx_host_composition_fail(c);
  memcpy(c->writer_bytes_sha,signed_bytes_sha,32);c->writer_extent=extent;c->writer_adopted=TRUE;
  /* Local status only. Existing authenticated producer ACK is still required. */
  return TRUE;
}
/* Existing independently settled continuation supplies the exact terminal
 * evidence internally, never from the Node request. No status-to-ACK mapping.
 * Producer must remain live through original remote-slot verification and
 * explicit stage finish; Node close is owned by AI07's authenticated ACK. */
static BOOL nx_host_composition_writer_finish(NX_HOST_RELAY_COMPOSITION *c,HANDLE remote,
    DWORD pid,ULONGLONG creation,DWORD session,const FILE_ID_INFO *id,
    const BYTE signed_bytes_sha[32],const BYTE independent_terminal[32]){
  if(!nx_host_composition_live(c)||c->failed||!c->writer_adopted||c->writer_finished||
     !signed_bytes_sha||memcmp(signed_bytes_sha,c->writer_bytes_sha,32)||
     !nx_host_receipt_v1_file(c->owner->receipt.original_writer,NX_HOST_RECEIPT_CONTRACT_VERSION,c->writer_extent)||
     !nx_host_composition_writer_live(c,remote,pid,creation,session,id,c->owner->receipt.original_writer)||
     !nx_host_terminal_fence_live(c->owner,independent_terminal)||
     !nx_host_transfer_stage_finish(c->owner,signed_bytes_sha)||
     !nx_host_terminal_fence_live(c->owner,independent_terminal))return nx_host_composition_fail(c);
  c->writer_finished=TRUE;return TRUE;
}
/* Retire only under fresh external fence and exact drained Python Job.
 * No automatic free on failed relay. Stranded writer requires Node drain
 * too; otherwise the composition remains quarantined. The signed service
 * must call this BEFORE nx_host_terminal_retire / final owner release. */
static BOOL nx_host_composition_retire(NX_HOST_RELAY_COMPOSITION *c,const BYTE terminal[32]){
  if(!nx_host_composition_live(c)||!nx_host_terminal_fence_live(c->owner,terminal)||
     (c->attempted&&(!c->process||!c->job||
       !nx_installer_same_kernel_file(c->process,c->process_guard)||
       !nx_installer_same_kernel_file(c->job,c->job_guard)||
       !nx_owned_receiver_drained(c->process,c->job)))||
     ((c->node_process_guard||c->node_job_guard||c->stranded_writer)&&
       !nx_owned_receiver_drained(c->node_process_guard,c->node_job_guard)))
    return nx_host_composition_fail(c);
  HANDLE *slots[]={&c->stranded_writer,&c->from_python.read_end,&c->from_python.write_end,
    &c->to_python.read_end,&c->to_python.write_end,&c->process,&c->job,&c->process_guard,&c->job_guard,
    &c->node_process_guard,&c->node_job_guard};
  for(size_t i=0;i<sizeof(slots)/sizeof(slots[0]);++i){
    if(*slots[i]){if(!CloseHandle(*slots[i]))return nx_host_composition_fail(c);*slots[i]=NULL;}
  }
  c->retired=TRUE;return TRUE;
}
