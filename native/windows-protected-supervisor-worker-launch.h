/* Protected native host integration. Include after exact AI05 trusted_signature
 * and AI02 clock load custody. Only independently authenticated enrollment
 * may supply pins. No public CLI, generic executable selection or effect.
 */
#ifndef NX_PROTECTED_SUPERVISOR_WORKER_LAUNCH_H
#define NX_PROTECTED_SUPERVISOR_WORKER_LAUNCH_H
#include "windows-protected-supervisor-service-custody.h"
typedef struct NX_WORKER_IMAGE_ENROLLMENT {
  FILE_ID_INFO image_id,parent_id;
  publisher_pin publisher;
} NX_WORKER_IMAGE_ENROLLMENT;
typedef struct NX_WORKER_LAUNCH {
  NX_HELD_FILE image;
  NX_SCM_RUNTIME_OWNER *scm_owner;
  HANDLE parent_acl,job,process,retirement_job_guard,retirement_process_guard;
  NX_PRIVATE_CHANNEL input,output,errors;
  FILE_ID_INFO parent_id;
  wchar_t path[PATH_CAP];
  DWORD pid;
  ULONGLONG creation;
  BOOL started,unknown,signature_verified,ready,slot_taken,observer_active,observer_cleanup_pending,retirement_quarantined;
  NX_ORDINARY_BINDING launch_binding;
  BYTE launch_registration[32],launch_descriptor[32];
  NX_SUPERVISOR_WRITER launch_role;
  NX_INSTALLER_RELEASE_CUSTODY *installer;
  NX_INSTALLER_ORIGINAL_INTENT installer_intent;
  NX_ORDINARY_BINDING installer_binding;
  BOOL rollback_only,rollback_settlement;
  NX_HELD_FILE *rollback_terminal;
  HANDLE rollback_terminal_handle;
  FILE_ID_INFO rollback_terminal_id;
  BYTE rollback_terminal_sha[32],rollback_consumption[32],rollback_session[32];
  NX_ORDINARY_OUTCOME rollback_outcome;
  NX_HELD_FILE *rollback_ledger,*forward_archive;
  HANDLE rollback_ledger_handle,forward_archive_handle;
  FILE_ID_INFO rollback_ledger_id,forward_archive_id;
  BYTE rollback_ledger_sha[32],forward_archive_sha[32],forward_consumption[32],held_artifacts[32];
} NX_WORKER_LAUNCH;
static BOOL nx_owned_receiver_drained(HANDLE process,HANDLE job);
static BOOL nx_owned_receiver_retire_bounded(HANDLE process,HANDLE job,DWORD wait_ms);
static BOOL nx_installer_same_kernel_file(HANDLE a,HANDLE b);
static BOOL nx_worker_retirement_quarantine(NX_WORKER_LAUNCH *s){
  if(s){s->unknown=TRUE;s->retirement_quarantined=TRUE;}return FALSE;
}
static BOOL nx_worker_retirement_slots_match(NX_WORKER_LAUNCH *s){
  return s&&s->process&&s->job&&s->retirement_process_guard&&s->retirement_job_guard&&
    nx_noninheritable(s->process)&&nx_noninheritable(s->job)&&
    nx_noninheritable(s->retirement_process_guard)&&nx_noninheritable(s->retirement_job_guard)&&
    nx_installer_same_kernel_file(s->process,s->retirement_process_guard)&&
    nx_installer_same_kernel_file(s->job,s->retirement_job_guard);
}
/* Caller owns the original private context and must retain it on FALSE.
 * A quarantined owner is never reusable. No retry of termination through
 * the close path after uncertainty; separate authenticated retirement
 * can establish actual drain. No remote settlement or permanent fence. */
static BOOL nx_worker_launch_close(NX_WORKER_LAUNCH *s){
  if(!s)return FALSE;
  s->unknown=TRUE;
  if(s->observer_cleanup_pending)return FALSE;
  if(s->process){
    if(!nx_worker_retirement_slots_match(s)||
       !(s->retirement_quarantined?nx_owned_receiver_drained(s->retirement_process_guard,s->retirement_job_guard):
         nx_owned_receiver_retire_bounded(s->retirement_process_guard,s->retirement_job_guard,2000)))
      return nx_worker_retirement_quarantine(s);
  }else if(s->job){
    JOBOBJECT_BASIC_ACCOUNTING_INFORMATION info={0};
    if(s->retirement_process_guard||
       !QueryInformationJobObject(s->job,JobObjectBasicAccountingInformation,&info,sizeof(info),NULL)||
       info.ActiveProcesses)return nx_worker_retirement_quarantine(s);
  }else if(s->retirement_job_guard||s->retirement_process_guard)return nx_worker_retirement_quarantine(s);
  if(s->process){CloseHandle(s->process);s->process=NULL;}
  if(s->job){CloseHandle(s->job);s->job=NULL;}
  if(s->retirement_process_guard){CloseHandle(s->retirement_process_guard);s->retirement_process_guard=NULL;}
  if(s->retirement_job_guard){CloseHandle(s->retirement_job_guard);s->retirement_job_guard=NULL;}
  nx_v6_close_channel(&s->input);nx_v6_close_channel(&s->output);nx_v6_close_channel(&s->errors);
  if(s->parent_acl&&s->parent_acl!=INVALID_HANDLE_VALUE)CloseHandle(s->parent_acl);
  s->parent_acl=NULL;nx_v6_close_file(&s->image);s->signature_verified=FALSE;s->ready=FALSE;
  if(s->installer)nx_installer_release_fail(s->installer);
  return TRUE;
}
static BOOL nx_worker_launch_fail(NX_WORKER_LAUNCH *s){nx_worker_launch_close(s);return FALSE;}
static void nx_worker_hex(const BYTE *b,size_t n,wchar_t *out){
  static const wchar_t digits[]=L"0123456789abcdef";
  for(size_t i=0;i<n;++i){out[2*i]=digits[b[i]>>4];out[2*i+1]=digits[b[i]&15];}out[2*n]=0;
}
static BOOL nx_worker_image_live(NX_WORKER_LAUNCH *s){
  return s&&!s->unknown&&active()&&(!s->scm_owner||nx_scm_runtime_owner_live(s->scm_owner))&&nx_v6_recheck_file(&s->image)&&
    s->image.ancestor_count&&nx_clock_same_id(s->parent_acl,&s->parent_id)&&
    nx_clock_same_id(s->image.ancestors[s->image.ancestor_count-1],&s->parent_id)&&
    nx_supervisor_protected_file_acl(s->image.file)&&nx_supervisor_protected_file_acl(s->parent_acl);
}
static BOOL nx_worker_attach_scm_owner(NX_WORKER_LAUNCH *s,NX_SCM_RUNTIME_OWNER *owner){
  if(!s||s->started||s->unknown||s->image.file||s->scm_owner||!nx_scm_runtime_owner_live(owner))return nx_worker_launch_fail(s);
  s->scm_owner=owner;return TRUE;
}
static BOOL nx_worker_hold_signed_image(NX_WORKER_LAUNCH *s,const wchar_t *path,
    const NX_WORKER_IMAGE_ENROLLMENT *e){
  if(!s||s->unknown||s->image.file||!e||!nx_scm_runtime_owner_live(s->scm_owner)||
     !nx_r6_archive_same_id(&s->scm_owner->worker_id,&e->image_id)||!equal_hex(s->scm_owner->worker_sha,32,e->publisher.sha)||
     !active()||!valid_pin(e->publisher)||!plain_path(path))return nx_worker_launch_fail(s);
  wchar_t dir[PATH_CAP];BYTE digest[32];
  if(wcscpy_s(dir,PATH_CAP,path)||wcscpy_s(s->path,PATH_CAP,path))return nx_worker_launch_fail(s);
  wchar_t *slash=wcsrchr(dir,L'\\');
  if(!slash||slash<=dir+2||_wcsicmp(slash+1,L"windows-protected-supervisor-worker.exe"))return nx_worker_launch_fail(s);
  *slash=0;
  for(size_t i=0;i<32;++i){
    wchar_t a=e->publisher.sha[2*i],b=e->publisher.sha[2*i+1];
    digest[i]=(BYTE)(((a<=L'9'?a-L'0':a-L'a'+10)<<4)|(b<=L'9'?b-L'0':b-L'a'+10));
  }
  if(!nx_v6_hold_file(path,digest,&s->image)||!nx_r6_archive_same_id(&s->image.id,&e->image_id))return nx_worker_launch_fail(s);
  s->parent_acl=CreateFileW(dir,READ_CONTROL|FILE_LIST_DIRECTORY|FILE_READ_ATTRIBUTES,
    FILE_SHARE_READ|FILE_SHARE_WRITE,NULL,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,NULL);
  s->parent_id=e->parent_id;
  if(!nx_noninheritable(s->parent_acl)||!nx_no_reparse(s->parent_acl)||!nx_worker_image_live(s))return nx_worker_launch_fail(s);
  held_file f={0};f.file=s->image.file;f.path=s->path;f.max_bytes=LIMIT;
  IMAGE_DOS_HEADER dos;IMAGE_NT_HEADERS64 nt;
  if(!GetFileInformationByHandle(f.file,&f.id)||!embedded_pe(&f)||
     !read_at(f.file,0,&dos,sizeof(dos))||!read_at(f.file,dos.e_lfanew,&nt,sizeof(nt))||
     (nt.FileHeader.Characteristics&IMAGE_FILE_DLL)||!trusted_signature(&f,e->publisher)||!nx_worker_image_live(s))
    return nx_worker_launch_fail(s);
  s->signature_verified=TRUE;return TRUE;
}
/* Retain the already-held release context, not a path or review receipt.
 * It remains owned by the installer composition; the launcher must not
 * close or reopen its thirteen handles. No second writer fence. */
/* Windows stable identity commitment: hash canonical UTF8 JSON
 * ["nexowire.installer.ntfs-identity.v1",volume-hex,file-id-hex].
 * The outer list is the exact AI03 held-artifacts canonical codec.
 * Actual enrolled held handles, never path-based caller assertions. */
static BOOL nx_worker_held_artifacts(NX_INSTALLER_RELEASE_CUSTODY *c,BYTE out[32]){
  char body[4096];size_t pos=0;
  if(!nx_installer_release_live(c,FALSE))return FALSE;
  int n=sprintf_s(body,sizeof(body),"[\"nexowire.installer.held-artifacts.v1\",[");
  if(n<0)return FALSE;pos=(size_t)n;
  for(DWORD i=0;i<NX_INSTALLER_RELEASE_FILES;i++){
    const FILE_ID_INFO *id=&c->identities[i];wchar_t fid[33],fh[65],ih[65];char raw[160];BYTE digest[32];
    nx_worker_hex(id->FileId.Identifier,16,fid);nx_worker_hex(c->hashes[i],32,fh);
    n=sprintf_s(raw,sizeof(raw),"[\"nexowire.installer.ntfs-identity.v1\",\"%016llx\",\"%ls\"]",
      (unsigned long long)id->VolumeSerialNumber,fid);
    if(n<0||!nx_installer_sha256((const BYTE*)raw,(DWORD)n,digest))return FALSE;
    nx_worker_hex(digest,32,ih);
    n=sprintf_s(body+pos,sizeof(body)-pos,"%s{\"fileIdentitySha256\":\"%ls\",\"sha256\":\"%ls\"}",i?",":"",ih,fh);
    if(n<0)return FALSE;pos+=(size_t)n;
  }
  n=sprintf_s(body+pos,sizeof(body)-pos,"]]");
  return n==2&&nx_installer_sha256((const BYTE*)body,(DWORD)(pos+2),out);
}
static BOOL nx_worker_rollback_live(NX_WORKER_LAUNCH *s){
  if(!s->rollback_only)return TRUE;
  BYTE actual[32];NX_HELD_FILE *l=s->rollback_ledger,*a=s->forward_archive;
  NX_HELD_FILE *t=s->rollback_terminal;
  if(s->rollback_settlement&&(!t||t->file!=s->rollback_terminal_handle||
     !nx_r6_archive_same_id(&t->id,&s->rollback_terminal_id)||
     memcmp(t->sha256,s->rollback_terminal_sha,32)||!nx_v6_recheck_file(t)||
     !nx_supervisor_protected_file_acl(t->file)))return FALSE;
  return s->installer&&l&&a&&l->file==s->rollback_ledger_handle&&a->file==s->forward_archive_handle&&
    nx_r6_archive_same_id(&l->id,&s->rollback_ledger_id)&&nx_r6_archive_same_id(&a->id,&s->forward_archive_id)&&
    !memcmp(l->sha256,s->rollback_ledger_sha,32)&&!memcmp(a->sha256,s->forward_archive_sha,32)&&
    nx_v6_recheck_file(l)&&nx_v6_recheck_file(a)&&nx_supervisor_protected_file_acl(l->file)&&
    nx_supervisor_protected_file_acl(a->file)&&nx_worker_held_artifacts(s->installer,actual)&&
    !memcmp(actual,s->held_artifacts,32);
}
static BOOL nx_worker_installer_live(NX_WORKER_LAUNCH *s){
  if(!s||s->unknown)return FALSE;
  if(!s->installer)return TRUE;
  return nx_installer_release_live(s->installer,!active())&&
    nx_installer_original_match(s->installer,&s->installer_intent,
      s->installer_binding.operation_nonce,s->installer_binding.intent)&&nx_worker_rollback_live(s);
}
static BOOL nx_worker_attach_installer(NX_WORKER_LAUNCH *s,
    NX_INSTALLER_RELEASE_CUSTODY *c,const NX_INSTALLER_ORIGINAL_INTENT *intent,
    const NX_ORDINARY_BINDING *binding){
  if(!s||s->started||s->unknown||s->installer||!c||!intent||!binding||
     !nx_installer_release_live(c,!active())||
     !nx_ordinary_nonzero(binding->scope)||
     !nx_installer_original_match(c,intent,binding->operation_nonce,binding->intent))
    {nx_installer_release_fail(c);return nx_worker_launch_fail(s);}
  s->installer=c;s->installer_intent=*intent;s->installer_binding=*binding;
  return TRUE;
}
/* Five local AI03 observation stages, not an effect or rollback lane.
 * Raw ledger bytes are independent of the production evidence codec.
 * The private owner must authenticate the existing codec, session, peer,
 * anchor and permanent fence before exposing any observer result. */
typedef enum NX_INSTALLER_OBSERVER_STAGE {
  NX_OBSERVER_BEFORE_MEASUREMENT=0,NX_OBSERVER_AFTER_MEASUREMENT,
  NX_OBSERVER_BEFORE_SIGN,NX_OBSERVER_AFTER_SIGN,NX_OBSERVER_AFTER_OUTER_SIGN,
  NX_OBSERVER_STAGE_COUNT
} NX_INSTALLER_OBSERVER_STAGE;
typedef struct NX_INSTALLER_LOCAL_HELD_MEASUREMENT {
  NX_SCM_RUNTIME_MEASUREMENT runtime;
  BYTE ledger_sha[32],ledger_identity[32],held_artifacts[32],release_set[32];
} NX_INSTALLER_LOCAL_HELD_MEASUREMENT;
typedef struct NX_INSTALLER_OBSERVER_HOLD {
  NX_WORKER_LAUNCH *owner;
  NX_SCM_RUNTIME_OWNER *runtime_owner;
  NX_SCM_IDENTITY *identity;
  NX_SCM_INVENTORY *inventory;
  NX_INSTALLER_RELEASE_CUSTODY *artifacts;
  NX_HELD_FILE *ledger,*manifest,*signature;
  HANDLE ledger_handle,manifest_handle,signature_handle;
  FILE_ID_INFO ledger_id,manifest_id,signature_id;
  NX_INSTALLER_ORIGINAL_INTENT intent;
  NX_ORDINARY_BINDING binding;
  NX_INSTALLER_LOCAL_HELD_MEASUREMENT baseline;
  DWORD next_stage;
  ULONGLONG until;
  BOOL attached,failed,finished;
} NX_INSTALLER_OBSERVER_HOLD;
/* Local file projection uses actual SCM and retained handles, not a digest
 * passed by a request. It does NOT check signed executable/anchor provenance.
 * Only the production wrapper below may join it to the signed owner. */
static BOOL nx_installer_observer_local_measure(NX_INSTALLER_OBSERVER_HOLD *h,
    NX_INSTALLER_LOCAL_HELD_MEASUREMENT *out){
  if(!out)return FALSE;
  SecureZeroMemory(out,sizeof(*out));
  if(!h||!h->owner||!h->ledger||!h->manifest||!h->signature||
     !h->owner->observer_active||h->owner->started||h->owner->unknown||h->owner->rollback_only||
     h->owner->installer!=h->artifacts||!nx_worker_installer_live(h->owner)||
     memcmp(&h->intent,&h->owner->installer_intent,sizeof(h->intent))||
     memcmp(&h->binding,&h->owner->installer_binding,sizeof(h->binding))||
     !nx_scm_identity_live(h->identity)||!nx_scm_inventory_live(h->inventory)||
     h->ledger->file!=h->ledger_handle||h->manifest->file!=h->manifest_handle||h->signature->file!=h->signature_handle||
     !nx_r6_archive_same_id(&h->ledger->id,&h->ledger_id)||
     !nx_r6_archive_same_id(&h->manifest->id,&h->manifest_id)||
     !nx_r6_archive_same_id(&h->signature->id,&h->signature_id)||
     nx_r6_archive_same_id(&h->manifest_id,&h->signature_id)||
     nx_r6_archive_same_id(&h->ledger_id,&h->manifest_id)||nx_r6_archive_same_id(&h->ledger_id,&h->signature_id)||
     !nx_v6_recheck_file(h->ledger)||!nx_v6_recheck_file(h->manifest)||!nx_v6_recheck_file(h->signature)||
     !nx_supervisor_protected_file_acl(h->ledger->file)||!nx_supervisor_protected_file_acl(h->manifest->file)||
     !nx_supervisor_protected_file_acl(h->signature->file))return FALSE;
  LARGE_INTEGER size={0};
  if(!GetFileSizeEx(h->ledger->file,&size)||size.QuadPart<=0||size.QuadPart>8*1024*1024)return FALSE;
  for(DWORD n=0;n<h->inventory->count;n++){
    FILE_ID_INFO *id=&h->inventory->files[n].id;
    if(nx_r6_archive_same_id(&h->ledger_id,id)||nx_r6_archive_same_id(&h->manifest_id,id)||
       nx_r6_archive_same_id(&h->signature_id,id))return FALSE;
  }
  for(DWORD n=0;n<NX_INSTALLER_RELEASE_FILES;n++){
    if(nx_r6_archive_same_id(&h->ledger_id,&h->artifacts->identities[n])||
       !nx_supervisor_protected_file_acl(h->artifacts->files[n]->file))return FALSE;
  }
  NX_INSTALLER_LOCAL_HELD_MEASUREMENT next={0};
  wchar_t fid[33];char raw[160];nx_worker_hex(h->ledger_id.FileId.Identifier,16,fid);
  int n=sprintf_s(raw,sizeof(raw),"[\"nexowire.installer.ntfs-identity.v1\",\"%016llx\",\"%ls\"]",
    (unsigned long long)h->ledger_id.VolumeSerialNumber,fid);
  if(n<0||!nx_installer_sha256((const BYTE*)raw,(DWORD)n,next.ledger_identity)||
     !nx_worker_held_artifacts(h->artifacts,next.held_artifacts)||
     !nx_installer_release_digest(h->artifacts,next.release_set)||
     !nx_scm_inventory_measure(h->inventory,next.runtime.inventory_sha)||
     !nx_v6_recheck_file(h->ledger)||!nx_v6_recheck_file(h->manifest)||!nx_v6_recheck_file(h->signature)||
     !nx_worker_installer_live(h->owner)||!nx_scm_identity_live(h->identity))return FALSE;
  memcpy(next.runtime.manifest_sha,h->manifest->sha256,32);
  memcpy(next.runtime.signature_file_sha,h->signature->sha256,32);
  next.runtime.files=h->inventory->count;next.runtime.payload_bytes=h->inventory->bytes;
  /* Raw file digest only. Never equate to installer_intent.ledger_evidence. */
  memcpy(next.ledger_sha,h->ledger->sha256,32);
  *out=next;return TRUE;
}
static BOOL nx_installer_observer_fail(NX_INSTALLER_OBSERVER_HOLD *h){
  if(h){
    h->failed=TRUE;
    if(h->owner){h->owner->observer_active=FALSE;h->owner->unknown=TRUE;}
  }return FALSE;
}
/* Same local file hold used by the signed-owner wrapper and isolated LAB.
 * No positive admission path calls this helper as authority. */
static BOOL nx_installer_observer_hold_begin_files(NX_INSTALLER_OBSERVER_HOLD *h,
    NX_WORKER_LAUNCH *s,NX_HELD_FILE *ledger,NX_SCM_IDENTITY *identity,NX_SCM_INVENTORY *inventory,
    NX_HELD_FILE *manifest,NX_HELD_FILE *signature,DWORD remaining_ms){
  if(!h||h->attached||h->failed||h->finished||!s||s->observer_active||s->observer_cleanup_pending||
     !ledger||!identity||!inventory||!manifest||!signature||!remaining_ms||remaining_ms>2500)
    return nx_installer_observer_fail(h);
  h->until=GetTickCount64()+remaining_ms;h->owner=s;h->identity=identity;h->inventory=inventory;
  h->artifacts=s->installer;h->ledger=ledger;h->manifest=manifest;h->signature=signature;
  h->ledger_handle=ledger->file;h->ledger_id=ledger->id;h->manifest_handle=manifest->file;h->manifest_id=manifest->id;
  h->signature_handle=signature->file;h->signature_id=signature->id;
  h->intent=s->installer_intent;h->binding=s->installer_binding;s->observer_active=TRUE;
  if(!nx_installer_observer_local_measure(h,&h->baseline)||GetTickCount64()>=h->until)
    return nx_installer_observer_fail(h);
  h->attached=TRUE;return TRUE;
}
static BOOL nx_installer_observer_measurement_equal(const NX_INSTALLER_LOCAL_HELD_MEASUREMENT *a,
    const NX_INSTALLER_LOCAL_HELD_MEASUREMENT *b){
  return !memcmp(a->runtime.manifest_sha,b->runtime.manifest_sha,32)&&
    !memcmp(a->runtime.signature_file_sha,b->runtime.signature_file_sha,32)&&
    !memcmp(a->runtime.inventory_sha,b->runtime.inventory_sha,32)&&
    a->runtime.files==b->runtime.files&&a->runtime.payload_bytes==b->runtime.payload_bytes&&
    !memcmp(a->ledger_sha,b->ledger_sha,32)&&!memcmp(a->ledger_identity,b->ledger_identity,32)&&
    !memcmp(a->held_artifacts,b->held_artifacts,32)&&!memcmp(a->release_set,b->release_set,32);
}
static BOOL nx_installer_observer_hold_stage_files(NX_INSTALLER_OBSERVER_HOLD *h,
    NX_INSTALLER_OBSERVER_STAGE stage,NX_INSTALLER_LOCAL_HELD_MEASUREMENT *out){
  if(out)SecureZeroMemory(out,sizeof(*out));
  NX_INSTALLER_LOCAL_HELD_MEASUREMENT next={0};
  if(!h||!out||!h->attached||h->failed||h->finished||h->next_stage>=NX_OBSERVER_STAGE_COUNT||
     (DWORD)stage!=h->next_stage||GetTickCount64()>=h->until||
     !nx_installer_observer_local_measure(h,&next)||GetTickCount64()>=h->until||
     !nx_installer_observer_measurement_equal(&next,&h->baseline))return nx_installer_observer_fail(h);
  h->next_stage++;*out=next;return TRUE;
}
/* Full production native prerequisite, not a release or execution permit.
 * No alternate unsigned owner, callback or caller-controlled measurement. */
static BOOL nx_installer_observer_runtime_live(NX_INSTALLER_OBSERVER_HOLD *h){
  return h&&h->owner&&h->runtime_owner&&h->owner->scm_owner==h->runtime_owner&&
    h->identity==h->runtime_owner->identity&&h->inventory==h->runtime_owner->inventory&&
    h->manifest==h->runtime_owner->manifest&&h->signature==h->runtime_owner->signature&&
    nx_scm_runtime_owner_live(h->runtime_owner);
}
static BOOL nx_installer_observer_hold_begin(NX_INSTALLER_OBSERVER_HOLD *h,
    NX_WORKER_LAUNCH *s,NX_HELD_FILE *ledger,DWORD remaining_ms){
  ULONGLONG start=GetTickCount64();
  if(!h||!s||!remaining_ms||remaining_ms>2500||!nx_scm_runtime_owner_live(s->scm_owner))
    return nx_installer_observer_fail(h);
  NX_SCM_RUNTIME_OWNER *o=s->scm_owner;
  ULONGLONG elapsed=GetTickCount64()-start;
  if(elapsed>=remaining_ms)return nx_installer_observer_fail(h);
  if(!nx_installer_observer_hold_begin_files(h,s,ledger,o->identity,o->inventory,o->manifest,o->signature,(DWORD)(remaining_ms-elapsed)))
    return FALSE;
  /* Clamp even if scheduling delayed the call into begin_files. */
  if(h->until>start+remaining_ms)h->until=start+remaining_ms;
  h->runtime_owner=o;
  return nx_installer_observer_runtime_live(h)&&GetTickCount64()<h->until?TRUE:nx_installer_observer_fail(h);
}
static BOOL nx_installer_observer_hold_stage(NX_INSTALLER_OBSERVER_HOLD *h,
    NX_INSTALLER_OBSERVER_STAGE stage,NX_INSTALLER_LOCAL_HELD_MEASUREMENT *out){
  if(out)SecureZeroMemory(out,sizeof(*out));
  NX_INSTALLER_LOCAL_HELD_MEASUREMENT next={0};
  if(!out||!nx_installer_observer_runtime_live(h)||!nx_installer_observer_hold_stage_files(h,stage,&next)||
     !nx_installer_observer_runtime_live(h)||GetTickCount64()>=h->until)return nx_installer_observer_fail(h);
  *out=next;return TRUE;
}
/* Hold exit must occur only after AFTER_OUTER_SIGN. A local stage result
 * cannot prove signing happened; the existing observer owns that sequence.
 * Keep the owner active until final readback and explicit successful exit. */
static BOOL nx_installer_observer_hold_finish_files(NX_INSTALLER_OBSERVER_HOLD *h){
  NX_INSTALLER_LOCAL_HELD_MEASUREMENT next={0};
  if(!h||h->failed||h->finished||!h->attached||h->next_stage!=NX_OBSERVER_STAGE_COUNT||
     GetTickCount64()>=h->until||!nx_installer_observer_local_measure(h,&next)||
     GetTickCount64()>=h->until||!nx_installer_observer_measurement_equal(&next,&h->baseline))
    return nx_installer_observer_fail(h);
  h->finished=TRUE;h->owner->observer_active=FALSE;return TRUE;
}
static BOOL nx_installer_observer_hold_finish(NX_INSTALLER_OBSERVER_HOLD *h){
  if(!nx_installer_observer_runtime_live(h)||!nx_installer_observer_hold_finish_files(h)||
     !nx_installer_observer_runtime_live(h)||GetTickCount64()>=h->until)return nx_installer_observer_fail(h);
  return TRUE;
}
/* Private same-process HANDLE handoff for the existing pre-start observer.
 * The receiving CRT must adopt the duplicate, never the owner's original.
 * This is NOT a cross-process relay, session attestation or new authority.
 * All reads and native rehashes must be serialized: DuplicateHandle shares
 * the file object's seek position. The actual Python process attachment
 * still requires independently authenticated signed process custody. */
typedef struct NX_INSTALLER_LEDGER_VIEW {
  NX_INSTALLER_OBSERVER_HOLD *hold;
  HANDLE guard,view;
  DWORD thread;
  BOOL attached,finished,failed;
} NX_INSTALLER_LEDGER_VIEW;
static BOOL nx_installer_ledger_view_fail(NX_INSTALLER_LEDGER_VIEW *v){
  if(v){v->failed=TRUE;nx_installer_observer_fail(v->hold);}
  return FALSE;
}
/* CompareObjectHandles is a Windows 10+ API. Resolve only from the
 * already loaded system module; no fallback to path/digest comparison. */
typedef BOOL (WINAPI *NX_COMPARE_OBJECT_HANDLES)(HANDLE,HANDLE);
static BOOL nx_installer_same_kernel_file(HANDLE a,HANDLE b){
  HMODULE kernel=GetModuleHandleW(L"kernelbase.dll");
  FARPROC raw=kernel?GetProcAddress(kernel,"CompareObjectHandles"):NULL;
  NX_COMPARE_OBJECT_HANDLES compare=NULL;
  if(!raw||sizeof(raw)!=sizeof(compare))return FALSE;
  memcpy(&compare,&raw,sizeof(compare));
  return compare(a,b);
}
static BOOL nx_installer_ledger_view_live(NX_INSTALLER_LEDGER_VIEW *v,HANDLE crt_handle){
  FILE_ID_INFO id={0};NX_INSTALLER_OBSERVER_HOLD *h=v?v->hold:NULL;
  if(!v||!v->attached||v->failed||v->finished||v->thread!=GetCurrentThreadId()||
     !h||h->failed||h->finished||!h->attached||!h->owner||!h->owner->observer_active||
     GetTickCount64()>=h->until||!active()||crt_handle!=v->view||!v->guard||!h->ledger||
     h->ledger->file!=h->ledger_handle||!nx_r6_archive_same_id(&h->ledger->id,&h->ledger_id)||
     !nx_noninheritable(crt_handle)||!nx_no_reparse(crt_handle)||
     !nx_installer_same_kernel_file(v->guard,crt_handle)||!nx_installer_same_kernel_file(v->guard,h->ledger_handle)||
     !GetFileInformationByHandleEx(crt_handle,FileIdInfo,&id,sizeof(id))||
     !nx_r6_archive_same_id(&id,&h->ledger_id)||!nx_v6_recheck_file(h->ledger)||
     memcmp(h->ledger->sha256,h->baseline.ledger_sha,32)||
     !nx_supervisor_protected_file_acl(crt_handle)||GetTickCount64()>=h->until)
    return nx_installer_ledger_view_fail(v);
  return TRUE;
}
/* On success caller owns view via its receiving CRT. Guard stays native;
 * never close a stale/reused numeric descriptor on the caller's behalf. */
static BOOL nx_installer_ledger_view_open(NX_INSTALLER_LEDGER_VIEW *v,
    NX_INSTALLER_OBSERVER_HOLD *h,HANDLE *out){
  if(out)*out=NULL;
  if(!v||!h||!out||v->attached||v->failed||v->finished||!h->attached||h->failed||h->finished||
     h->next_stage||GetTickCount64()>=h->until||!h->ledger_handle)return nx_installer_ledger_view_fail(v);
  v->hold=h;v->thread=GetCurrentThreadId();
  HANDLE self=GetCurrentProcess();
  if(!DuplicateHandle(self,h->ledger_handle,self,&v->guard,0,FALSE,DUPLICATE_SAME_ACCESS)||
     !DuplicateHandle(self,h->ledger_handle,self,&v->view,0,FALSE,DUPLICATE_SAME_ACCESS)){
    if(v->guard)CloseHandle(v->guard);
    v->guard=NULL;return nx_installer_ledger_view_fail(v);
  }
  v->attached=TRUE;
  if(!nx_installer_ledger_view_live(v,v->view)){
    CloseHandle(v->view);CloseHandle(v->guard);v->view=NULL;v->guard=NULL;return FALSE;
  }
  *out=v->view;return TRUE;
}
/* AI03 finish_observation mapping: actual borrowed CRT HANDLE identity
 * checked immediately before the existing explicit native finish. No sixth
 * stage and no deadline renewal. Caller must keep its FD open until exit. */
static BOOL nx_installer_ledger_view_finish(NX_INSTALLER_LEDGER_VIEW *v,HANDLE crt_handle){
  if(!nx_installer_ledger_view_live(v,crt_handle)||!nx_installer_observer_hold_finish(v->hold))
    return nx_installer_ledger_view_fail(v);
  v->finished=TRUE;return TRUE;
}
static void nx_installer_ledger_view_close(NX_INSTALLER_LEDGER_VIEW *v){
  if(!v)return;
  if(!v->finished)nx_installer_ledger_view_fail(v);
  if(v->guard)CloseHandle(v->guard);
  v->guard=NULL;v->view=NULL;v->attached=FALSE;
}
/* Process-scoped custody for the existing pre-start observer owner.
 * No launch, transport or peer authentication here. The actual protected
 * host must own the original process/job from its signed startup, serialize
 * observation and authenticate the enrolled peer before dispatch. A remote
 * HANDLE is a locator in that process only, NEVER a host HANDLE or FD. */
typedef struct NX_OBSERVER_PROCESS_LEDGER {
  NX_INSTALLER_OBSERVER_HOLD *hold;
  NX_SCM_RUNTIME_OWNER *runtime;
  HANDLE process,job,guard,remote;
  HANDLE ancestors[NX_MAX_ANCESTORS];DWORD ancestor_count;
  HANDLE *original_process,*original_job;
  DWORD pid,thread;
  ULONGLONG creation;
  wchar_t image[PATH_CAP];
  BOOL attached,failed,finished;
} NX_OBSERVER_PROCESS_LEDGER;
static BOOL nx_observer_process_fail(NX_OBSERVER_PROCESS_LEDGER *v){
  if(v){v->failed=TRUE;nx_installer_observer_fail(v->hold);}
  return FALSE;
}
/* Supporting process identity only; mapped executable and authenticated
 * session provenance are not established by QueryFullProcessImageName. */
static BOOL nx_observer_process_identity_live(NX_OBSERVER_PROCESS_LEDGER *v){
  if(!v||!v->process||!v->job||v->pid==GetCurrentProcessId()||
     v->thread!=GetCurrentThreadId()||!nx_noninheritable(v->process)||
     !nx_noninheritable(v->job)||GetProcessId(v->process)!=v->pid||
     WaitForSingleObject(v->process,0)!=WAIT_TIMEOUT)return FALSE;
  wchar_t path[PATH_CAP];DWORD n=PATH_CAP,session=~0U;
  FILETIME c={0},e={0},k={0},u={0};BOOL inside=FALSE;
  JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits={0};
  if(!QueryFullProcessImageNameW(v->process,0,path,&n)||_wcsicmp(path,v->image)||
     !GetProcessTimes(v->process,&c,&e,&k,&u)||
     (((ULONGLONG)c.dwHighDateTime<<32)|c.dwLowDateTime)!=v->creation||
     !ProcessIdToSessionId(v->pid,&session)||session!=0||
     !IsProcessInJob(v->process,v->job,&inside)||!inside||
     !QueryInformationJobObject(v->job,JobObjectExtendedLimitInformation,&limits,sizeof(limits),NULL))return FALSE;
  DWORD flags=limits.BasicLimitInformation.LimitFlags;
  if(!(flags&JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE)||(flags&(JOB_OBJECT_LIMIT_BREAKAWAY_OK|JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK)))return FALSE;
  HANDLE token=NULL;union { ULONGLONG align; BYTE bytes[512]; } user={0};
  DWORD got=0;BOOL ok=OpenProcessToken(v->process,TOKEN_QUERY,&token)&&
    GetTokenInformation(token,TokenUser,user.bytes,(DWORD)sizeof(user.bytes),&got)&&
    IsWellKnownSid(((TOKEN_USER*)user.bytes)->User.Sid,WinLocalSystemSid)&&
    GetTokenInformation(token,TokenSessionId,&session,sizeof(session),&got)&&session==0;
  if(token)CloseHandle(token);return ok;
}
static BOOL nx_observer_process_ledger_live_files(NX_OBSERVER_PROCESS_LEDGER *v){
  NX_INSTALLER_OBSERVER_HOLD *h=v?v->hold:NULL;
  if(!v||!v->attached||v->failed||v->finished||!h||!h->attached||h->failed||h->finished||
     !h->owner||!h->owner->observer_active||!h->ledger||h->ledger->file!=h->ledger_handle||
     GetTickCount64()>=h->until||!active()||!nx_observer_process_identity_live(v)||
     !nx_v6_recheck_file(h->ledger)||memcmp(h->ledger->sha256,h->baseline.ledger_sha,32)||
     !nx_installer_same_kernel_file(v->guard,h->ledger_handle))return nx_observer_process_fail(v);
  HANDLE back=NULL;FILE_ID_INFO id={0};
  /* Duplicate BACK from the retained process object and compare the kernel
   * file object; do not interpret the target numeric value in this process. */
  BOOL ok=DuplicateHandle(v->process,v->remote,GetCurrentProcess(),&back,0,FALSE,DUPLICATE_SAME_ACCESS)&&
    nx_noninheritable(back)&&nx_installer_same_kernel_file(v->guard,back)&&
    GetFileInformationByHandleEx(back,FileIdInfo,&id,sizeof(id))&&nx_r6_archive_same_id(&id,&h->ledger_id)&&
    nx_supervisor_protected_file_acl(back);
  if(back)CloseHandle(back);
  return ok&&nx_observer_process_identity_live(v)&&GetTickCount64()<h->until?TRUE:nx_observer_process_fail(v);
}
/* Failure is sticky, not a release. After remote duplication, owner must
 * retain this context and original hold until confirmed receiver exit.
 * Never close a stale remote numeric slot. No timeout-as-drain. */
static BOOL nx_observer_process_ledger_close(NX_OBSERVER_PROCESS_LEDGER *v){
  if(!v)return FALSE;
  if(!v->finished)nx_observer_process_fail(v);
  if(v->remote&&(!v->process||WaitForSingleObject(v->process,0)!=WAIT_OBJECT_0))return FALSE;
  if(v->guard)CloseHandle(v->guard);
  while(v->ancestor_count)CloseHandle(v->ancestors[--v->ancestor_count]);
  if(v->process)CloseHandle(v->process);
  if(v->job)CloseHandle(v->job);
  if(v->remote&&v->hold&&v->hold->owner)v->hold->owner->observer_cleanup_pending=FALSE;
  v->guard=NULL;v->process=NULL;v->job=NULL;v->remote=NULL;v->attached=FALSE;v->hold=NULL;
  return TRUE;
}
static BOOL nx_observer_process_ledger_open_files(NX_OBSERVER_PROCESS_LEDGER *v,
    NX_INSTALLER_OBSERVER_HOLD *h,HANDLE process,HANDLE job,const wchar_t *image,HANDLE *out){
  if(out)*out=NULL;
  if(!v||!h||!out||v->attached||v->failed||v->finished||!h->attached||h->failed||
     h->finished||h->next_stage||!h->owner||h->owner->observer_cleanup_pending||GetTickCount64()>=h->until||!process||!job||
     !nx_noninheritable(process)||!nx_noninheritable(job)||!plain_path(image))return nx_observer_process_fail(v);
  v->hold=h;v->thread=GetCurrentThreadId();HANDLE self=GetCurrentProcess();
  FILETIME c={0},e={0},k={0},u={0};
  if(wcscpy_s(v->image,PATH_CAP,image)||
     !DuplicateHandle(self,process,self,&v->process,0,FALSE,DUPLICATE_SAME_ACCESS)||
     !DuplicateHandle(self,job,self,&v->job,0,FALSE,DUPLICATE_SAME_ACCESS)||
     !GetProcessTimes(v->process,&c,&e,&k,&u))goto fail;
  v->pid=GetProcessId(v->process);v->creation=((ULONGLONG)c.dwHighDateTime<<32)|c.dwLowDateTime;
  if(!nx_observer_process_identity_live(v)||!nx_v6_recheck_file(h->ledger)||
     !h->ledger->ancestor_count||h->ledger->ancestor_count>NX_MAX_ANCESTORS||
     !DuplicateHandle(self,h->ledger_handle,self,&v->guard,0,FALSE,DUPLICATE_SAME_ACCESS))goto fail;
  for(DWORD n=0;n<h->ledger->ancestor_count;n++){
    if(!DuplicateHandle(self,h->ledger->ancestors[n],self,&v->ancestors[n],0,FALSE,DUPLICATE_SAME_ACCESS))goto fail;
    v->ancestor_count++;
  }
  if(!DuplicateHandle(self,h->ledger_handle,v->process,&v->remote,GENERIC_READ,FALSE,0))goto fail;
  h->owner->observer_cleanup_pending=TRUE;
  v->attached=TRUE;
  if(!nx_observer_process_ledger_live_files(v))goto fail;
  *out=v->remote;return TRUE;
fail:
  nx_observer_process_ledger_close(v);return FALSE;
}
/* Signed owner prerequisite; actual startup and authenticated peer/session
 * composition remain mandatory. No new session or wire is created. */
static BOOL nx_observer_process_runtime_live(NX_OBSERVER_PROCESS_LEDGER *v){
  if(!v||!v->runtime||!nx_installer_observer_runtime_live(v->hold)||
     v->hold->runtime_owner!=v->runtime||!v->original_process||!v->original_job||
     !*v->original_process||!*v->original_job||
     !nx_installer_same_kernel_file(*v->original_process,v->process)||
     !nx_installer_same_kernel_file(*v->original_job,v->job))return FALSE;
  NX_SCM_RUNTIME_OWNER *o=v->runtime;
  if(o->python_index>=o->inventory->count)return FALSE;
  NX_HELD_FILE *f=&o->inventory->files[o->python_index];wchar_t path[PATH_CAP+4];
  return f->file==o->python_handle&&nx_r6_archive_same_id(&f->id,&o->python_id)&&
    !memcmp(f->sha256,o->python_sha,32)&&nx_v6_recheck_file(f)&&
    nx_scm_held_path(f->file,path,(DWORD)(sizeof(path)/sizeof(path[0])))&&!_wcsicmp(path+4,v->image);
}
static BOOL nx_observer_process_ledger_open(NX_OBSERVER_PROCESS_LEDGER *v,
    NX_INSTALLER_OBSERVER_HOLD *h,HANDLE *process,HANDLE *job,HANDLE *out){
  if(out)*out=NULL;
  if(!v||!h||!out||!process||!job||!*process||!*job||!nx_installer_observer_runtime_live(h))return nx_observer_process_fail(v);
  NX_SCM_RUNTIME_OWNER *o=h->runtime_owner;wchar_t path[PATH_CAP+4];
  if(o->python_index>=o->inventory->count||
     !nx_scm_held_path(o->python_handle,path,(DWORD)(sizeof(path)/sizeof(path[0]))))return nx_observer_process_fail(v);
  HANDLE remote=NULL;
  if(!nx_observer_process_ledger_open_files(v,h,*process,*job,path+4,&remote))return FALSE;
  v->original_process=process;v->original_job=job;v->runtime=o;
  if(!nx_observer_process_runtime_live(v)||GetTickCount64()>=h->until){
    nx_observer_process_ledger_close(v);return FALSE;
  }
  *out=remote;return TRUE;
}
static BOOL nx_observer_process_ledger_live(NX_OBSERVER_PROCESS_LEDGER *v){
  if(!nx_observer_process_runtime_live(v)||!nx_observer_process_ledger_live_files(v)||
     !nx_observer_process_runtime_live(v)||GetTickCount64()>=v->hold->until)return nx_observer_process_fail(v);
  return TRUE;
}
/* Local process/hold finish, no authentication or signing assertion.
 * Production must additionally pass the signed owner checks on both sides. */
static BOOL nx_observer_process_ledger_finish_files(NX_OBSERVER_PROCESS_LEDGER *v){
  if(!nx_observer_process_ledger_live_files(v)||!nx_installer_observer_hold_finish_files(v->hold)||
     !nx_observer_process_identity_live(v)||GetTickCount64()>=v->hold->until)return nx_observer_process_fail(v);
  v->finished=TRUE;return TRUE;
}
static BOOL nx_observer_process_ledger_finish(NX_OBSERVER_PROCESS_LEDGER *v){
  if(!nx_observer_process_ledger_live(v)||!nx_observer_process_ledger_finish_files(v)||
     !nx_observer_process_runtime_live(v)||GetTickCount64()>=v->hold->until){
    if(v)v->finished=FALSE;
    return nx_observer_process_fail(v);
  }
  return TRUE;
}
/* Private host hook correspondence only. These are not a dispatcher or an
 * authenticated session. The existing host must bind the actual peer,
 * session, nonce and request before using them; a supplied numeric value
 * can never replace the host's fixed remote slot. */
static BOOL nx_observer_process_ledger_presented_live(NX_OBSERVER_PROCESS_LEDGER *v,HANDLE presented){
  if(!v||!presented||presented!=v->remote)return nx_observer_process_fail(v);
  return nx_observer_process_ledger_live(v);
}
static BOOL nx_observer_process_ledger_presented_stage(NX_OBSERVER_PROCESS_LEDGER *v,HANDLE presented,
    NX_INSTALLER_OBSERVER_STAGE stage,NX_INSTALLER_LOCAL_HELD_MEASUREMENT *out){
  if(out)SecureZeroMemory(out,sizeof(*out));
  NX_INSTALLER_LOCAL_HELD_MEASUREMENT next={0};
  if(!out||!nx_observer_process_ledger_presented_live(v,presented)||
     !nx_installer_observer_hold_stage(v->hold,stage,&next)||
     !nx_observer_process_ledger_presented_live(v,presented))return nx_observer_process_fail(v);
  *out=next;return TRUE;
}
static BOOL nx_observer_process_ledger_presented_finish(NX_OBSERVER_PROCESS_LEDGER *v,HANDLE presented){
  return nx_observer_process_ledger_presented_live(v,presented)&&nx_observer_process_ledger_finish(v);
}
/* Transfer readback custody, separate from installer ledger and its 256MiB
 * hash policy. The existing role-specific provider must authenticate peer,
 * registration, original operation and independently accepted anchor/fence.
 * These private local primitives cannot grant I/O or certify a remote reply.
 * No mutation, target creation, publication, signer or new transport. */
#define NX_TRANSFER_DEFAULT_BYTES (4ULL*1024*1024*1024)
typedef struct NX_TRANSFER_READ_OBJECT {
  NX_HELD_FILE file; /* Retained ancestors/file only: no installer hash. */
  FILE_BASIC_INFO basic;
  FILE_ID_INFO parent_id;
  ULONGLONG size;
  wchar_t path[PATH_CAP];
} NX_TRANSFER_READ_OBJECT;
static BOOL nx_transfer_read_object_live(NX_TRANSFER_READ_OBJECT *f){
  if(!f||!f->file.file||!f->file.ancestor_count||!nx_noninheritable(f->file.file)||
     !nx_no_reparse(f->file.file))return FALSE;
  FILE_ID_INFO id={0},parent={0};FILE_BASIC_INFO basic={0};
  BY_HANDLE_FILE_INFORMATION info={0};LARGE_INTEGER size={0};wchar_t path[PATH_CAP+4];
  HANDLE dir=f->file.ancestors[f->file.ancestor_count-1];
  if(!GetFileInformationByHandle(f->file.file,&info)||info.nNumberOfLinks!=1||
     (info.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY)||
     !GetFileInformationByHandleEx(f->file.file,FileIdInfo,&id,sizeof(id))||
     !nx_r6_archive_same_id(&id,&f->file.id)||
     !GetFileInformationByHandleEx(f->file.file,FileBasicInfo,&basic,sizeof(basic))||
     basic.LastWriteTime.QuadPart!=f->basic.LastWriteTime.QuadPart||
     basic.ChangeTime.QuadPart!=f->basic.ChangeTime.QuadPart||
     !GetFileSizeEx(f->file.file,&size)||size.QuadPart<0||(ULONGLONG)size.QuadPart!=f->size||
     !GetFileInformationByHandleEx(dir,FileIdInfo,&parent,sizeof(parent))||
     !nx_r6_archive_same_id(&parent,&f->parent_id)||
     !nx_scm_held_path(f->file.file,path,(DWORD)(sizeof(path)/sizeof(path[0])))||
     _wcsicmp(path+4,f->path))return FALSE;
  for(DWORD n=0;n<f->file.ancestor_count;n++)
    if(!nx_noninheritable(f->file.ancestors[n])||!nx_no_reparse(f->file.ancestors[n]))return FALSE;
  return TRUE;
}
/* Path and expected identity originate from the trusted role owner, never
 * from MCP input. Existing source and stage only; no write/delete sharing.
 * Size is 64-bit, empty allowed, no full-file allocation or native rehash.
 * Actual bounded streaming/hash remains the existing AI07 held reader. */
static BOOL nx_transfer_read_object_open(NX_TRANSFER_READ_OBJECT *f,const wchar_t *path,
    const FILE_ID_INFO *expected,ULONGLONG extent,ULONGLONG policy){
  if(!f||f->file.file||!expected||!policy||policy>NX_TRANSFER_DEFAULT_BYTES||
     extent>policy||!plain_path(path)||!nx_canonical_path(path)||wcscpy_s(f->path,PATH_CAP,path))return FALSE;
  wchar_t copy[PATH_CAP];if(wcscpy_s(copy,PATH_CAP,path))return FALSE;
  wchar_t saved=copy[3];copy[3]=0;
  if(!nx_hold_ancestor(&f->file,copy))goto fail;
  copy[3]=saved;
  for(wchar_t *c=copy+3;*c;++c)if(*c==L'\\'){
    *c=0;if(!nx_hold_ancestor(&f->file,copy))goto fail;*c=L'\\';
  }
  f->file.file=CreateFileW(path,GENERIC_READ,FILE_SHARE_READ,NULL,OPEN_EXISTING,
    FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_SEQUENTIAL_SCAN,NULL);
  if(f->file.file==INVALID_HANDLE_VALUE||
     !GetFileInformationByHandleEx(f->file.file,FileIdInfo,&f->file.id,sizeof(f->file.id))||
     !nx_r6_archive_same_id(&f->file.id,expected)||
     !GetFileInformationByHandleEx(f->file.file,FileBasicInfo,&f->basic,sizeof(f->basic))||
     !GetFileInformationByHandleEx(f->file.ancestors[f->file.ancestor_count-1],FileIdInfo,&f->parent_id,sizeof(f->parent_id)))goto fail;
  f->size=extent;
  if(nx_transfer_read_object_live(f))return TRUE;
fail:
  nx_v6_close_file(&f->file);return FALSE;
}
typedef struct NX_TRANSFER_PROCESS_READBACK {
  NX_OBSERVER_PROCESS_LEDGER identity; /* reuse existing process identity checks only */
  NX_SCM_IDENTITY *service;
  NX_SCM_RUNTIME_OWNER *runtime;
  HANDLE *original_process,*original_job;
  NX_TRANSFER_READ_OBJECT object;
  ULONGLONG until;
  BOOL attached,failed,finished,quarantined;
} NX_TRANSFER_PROCESS_READBACK;
static BOOL nx_transfer_process_readback_fail(NX_TRANSFER_PROCESS_READBACK *v){
  if(v)v->failed=TRUE;return FALSE;
}
static BOOL nx_transfer_original_process_live(NX_TRANSFER_PROCESS_READBACK *v){
  return v&&v->original_process&&v->original_job&&*v->original_process&&*v->original_job&&
    nx_noninheritable(*v->original_process)&&nx_noninheritable(*v->original_job)&&
    nx_installer_same_kernel_file(*v->original_process,v->identity.process)&&
    nx_installer_same_kernel_file(*v->original_job,v->identity.job)&&nx_observer_process_identity_live(&v->identity);
}
static BOOL nx_transfer_process_readback_live(NX_TRANSFER_PROCESS_READBACK *v){
  if(!v||!v->attached||v->failed||v->finished||v->quarantined||GetTickCount64()>=v->until||
     !nx_scm_identity_live(v->service)||!nx_transfer_original_process_live(v)||
     !nx_transfer_read_object_live(&v->object)||
     !nx_installer_same_kernel_file(v->identity.guard,v->object.file.file))return nx_transfer_process_readback_fail(v);
  HANDLE back=NULL;FILE_ID_INFO id={0};
  BOOL ok=DuplicateHandle(v->identity.process,v->identity.remote,GetCurrentProcess(),&back,0,FALSE,DUPLICATE_SAME_ACCESS)&&
    nx_noninheritable(back)&&nx_installer_same_kernel_file(v->identity.guard,back)&&
    GetFileInformationByHandleEx(back,FileIdInfo,&id,sizeof(id))&&nx_r6_archive_same_id(&id,&v->object.file.id);
  if(back)CloseHandle(back);
  return ok&&nx_transfer_original_process_live(v)&&GetTickCount64()<v->until?TRUE:nx_transfer_process_readback_fail(v);
}
/* Local bounded retirement only, for an already-owned exact Job. Never
 * use PID lookup or caller-provided process selection. No permanent fence.
 * A failed wait/termination is not permission to destroy the owner. */
static BOOL nx_owned_receiver_drained(HANDLE process,HANDLE job){
  JOBOBJECT_BASIC_ACCOUNTING_INFORMATION info={0};
  return process&&job&&nx_noninheritable(process)&&nx_noninheritable(job)&&
    WaitForSingleObject(process,0)==WAIT_OBJECT_0&&
    QueryInformationJobObject(job,JobObjectBasicAccountingInformation,&info,sizeof(info),NULL)&&
    info.ActiveProcesses==0;
}
static BOOL nx_owned_receiver_retire_bounded(HANDLE process,HANDLE job,DWORD wait_ms){
  if(!process||!job||wait_ms>2000||!nx_noninheritable(process)||!nx_noninheritable(job))return FALSE;
  if(nx_owned_receiver_drained(process,job))return TRUE;
  DWORD state=WaitForSingleObject(process,0);BOOL inside=FALSE;
  JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits={0};
  if(state!=WAIT_TIMEOUT||!IsProcessInJob(process,job,&inside)||!inside||
     !QueryInformationJobObject(job,JobObjectExtendedLimitInformation,&limits,sizeof(limits),NULL))return FALSE;
  DWORD flags=limits.BasicLimitInformation.LimitFlags;
  ULONGLONG until=GetTickCount64()+wait_ms;
  if(!(flags&JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE)||(flags&(JOB_OBJECT_LIMIT_BREAKAWAY_OK|JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK))||
     !TerminateJobObject(job,1))return FALSE;
  ULONGLONG now=GetTickCount64();
  DWORD remain=now<until?(DWORD)(until-now):0;
  if(WaitForSingleObject(process,remain)!=WAIT_OBJECT_0)return FALSE;
  do{
    if(nx_owned_receiver_drained(process,job))return TRUE;
    if(GetTickCount64()>=until)break;
    Sleep(1);
  }while(GetTickCount64()<until);
  return FALSE;
}
static BOOL nx_transfer_retained_owner(NX_TRANSFER_PROCESS_READBACK *v){
  return v&&v->original_process&&v->original_job&&*v->original_process&&*v->original_job&&
    nx_noninheritable(*v->original_process)&&nx_noninheritable(*v->original_job)&&
    nx_installer_same_kernel_file(*v->original_process,v->identity.process)&&
    nx_installer_same_kernel_file(*v->original_job,v->identity.job)&&
    v->identity.thread==GetCurrentThreadId();
}
static BOOL nx_transfer_quarantine(NX_TRANSFER_PROCESS_READBACK *v){
  if(v){v->quarantined=TRUE;v->failed=TRUE;}return FALSE;
}
/* A status-only exit poll is also bounded. A live or wrong owner is
 * uncertainty; keep all guards and prevent reattach/reuse. */
static BOOL nx_transfer_retirement_observed(NX_TRANSFER_PROCESS_READBACK *v){
  return nx_transfer_retained_owner(v)&&nx_owned_receiver_drained(v->identity.process,v->identity.job)?
    TRUE:nx_transfer_quarantine(v);
}
static BOOL nx_transfer_retire_bounded(NX_TRANSFER_PROCESS_READBACK *v,DWORD wait_ms){
  return nx_transfer_retained_owner(v)&&
    nx_owned_receiver_retire_bounded(v->identity.process,v->identity.job,wait_ms)?
    TRUE:nx_transfer_quarantine(v);
}
/* A local finish is not receiver closure or durable settlement. Keep the
 * original file/ancestor/process/job exclusion even after explicit finish.
 * Caller must retain the containing owner and handle FALSE as deferred. */
static BOOL nx_transfer_process_readback_close(NX_TRANSFER_PROCESS_READBACK *v){
  if(!v)return FALSE;
  if(!v->finished)v->failed=TRUE;
  if(v->identity.remote&&(!nx_transfer_retained_owner(v)||!nx_owned_receiver_drained(v->identity.process,v->identity.job)))return nx_transfer_quarantine(v);
  if(v->identity.guard)CloseHandle(v->identity.guard);
  if(v->identity.process)CloseHandle(v->identity.process);
  if(v->identity.job)CloseHandle(v->identity.job);
  v->identity.guard=NULL;v->identity.process=NULL;v->identity.job=NULL;v->identity.remote=NULL;
  /* Remote slot belongs to receiver. Host must retain original Job and
   * ensure receiver cleanup before releasing exclusion on ambiguous exit. */
  nx_v6_close_file(&v->object.file);v->attached=FALSE;return TRUE;
}
static BOOL nx_transfer_process_readback_open(NX_TRANSFER_PROCESS_READBACK *v,NX_SCM_IDENTITY *service,
    HANDLE *process,HANDLE *job,const wchar_t *image,const wchar_t *path,const FILE_ID_INFO *expected,
    ULONGLONG extent,ULONGLONG policy,ULONGLONG until,HANDLE *out){
  if(out)*out=NULL;
  if(!v||!out||v->attached||v->failed||v->finished||!service||!process||!job||
     !*process||!*job||GetTickCount64()>=until||!plain_path(image))return nx_transfer_process_readback_fail(v);
  v->service=service;v->original_process=process;v->original_job=job;v->until=until;
  NX_OBSERVER_PROCESS_LEDGER *p=&v->identity;HANDLE self=GetCurrentProcess();
  FILETIME c={0},e={0},k={0},u={0};p->thread=GetCurrentThreadId();
  if(!nx_scm_identity_live(service)||wcscpy_s(p->image,PATH_CAP,image)||
     !DuplicateHandle(self,*process,self,&p->process,0,FALSE,DUPLICATE_SAME_ACCESS)||
     !DuplicateHandle(self,*job,self,&p->job,0,FALSE,DUPLICATE_SAME_ACCESS)||
     !GetProcessTimes(p->process,&c,&e,&k,&u))goto fail;
  p->pid=GetProcessId(p->process);p->creation=((ULONGLONG)c.dwHighDateTime<<32)|c.dwLowDateTime;
  if(!nx_transfer_original_process_live(v)||!nx_transfer_read_object_open(&v->object,path,expected,extent,policy)||
     !DuplicateHandle(self,v->object.file.file,self,&p->guard,0,FALSE,DUPLICATE_SAME_ACCESS)||
     !DuplicateHandle(self,v->object.file.file,p->process,&p->remote,GENERIC_READ,FALSE,0))goto fail;
  v->attached=TRUE;
  if(!nx_transfer_process_readback_live(v))goto fail;
  *out=p->remote;return TRUE;
fail:
  v->failed=TRUE;
  if(!v->identity.remote)nx_transfer_process_readback_close(v);
  return FALSE;
}
/* Signed Node role prerequisite. The existing authenticated session and
 * role-specific original operation must be checked by its owner separately. */
static BOOL nx_transfer_node_runtime_live(NX_TRANSFER_PROCESS_READBACK *v){
  NX_SCM_RUNTIME_OWNER *o=v?v->runtime:NULL;wchar_t path[PATH_CAP+4];
  if(!o||!nx_scm_runtime_owner_live(o)||o->identity!=v->service||o->node_index>=o->inventory->count)return FALSE;
  NX_HELD_FILE *f=&o->inventory->files[o->node_index];
  return f->file==o->node_handle&&nx_r6_archive_same_id(&f->id,&o->node_id)&&
    !memcmp(f->sha256,o->node_sha,32)&&nx_v6_recheck_file(f)&&
    nx_scm_held_path(f->file,path,(DWORD)(sizeof(path)/sizeof(path[0])))&&!_wcsicmp(path+4,v->identity.image);
}
typedef struct NX_TRANSFER_SOURCE_READBACK { NX_TRANSFER_PROCESS_READBACK read; } NX_TRANSFER_SOURCE_READBACK;
typedef enum NX_TRANSFER_PARENT_CHECK {
  NX_PARENT_NONE=0,NX_PARENT_INPUT,NX_PARENT_PATH,NX_PARENT_SPLIT,NX_PARENT_OPEN,
  NX_PARENT_HANDLE_FLAGS,NX_PARENT_INHERIT,NX_PARENT_ATTRIBUTES,NX_PARENT_NOT_DIRECTORY,
  NX_PARENT_REPARSE,NX_PARENT_FILE_ID,NX_PARENT_ID_MISMATCH,NX_PARENT_ACL,NX_PARENT_OK
} NX_TRANSFER_PARENT_CHECK;
typedef struct NX_TRANSFER_TARGET_STAGE_READBACK {
  NX_TRANSFER_PROCESS_READBACK read; FILE_ID_INFO parent; HANDLE parent_acl;
  NX_TRANSFER_PARENT_CHECK parent_check; DWORD parent_error,receipt_dependents;
} NX_TRANSFER_TARGET_STAGE_READBACK;
/* SOURCE only. No target claim or target write access. */
static BOOL nx_transfer_source_readback_open(NX_TRANSFER_SOURCE_READBACK *s,NX_SCM_RUNTIME_OWNER *o,
    HANDLE *process,HANDLE *job,const wchar_t *path,const FILE_ID_INFO *id,ULONGLONG extent,
    ULONGLONG policy,ULONGLONG until,HANDLE *out){
  if(out)*out=NULL;
  wchar_t image[PATH_CAP+4];
  if(!s||!out||!nx_scm_runtime_owner_live(o)||
     !nx_scm_held_path(o->node_handle,image,(DWORD)(sizeof(image)/sizeof(image[0]))))return FALSE;
  if(!nx_transfer_process_readback_open(&s->read,o->identity,process,job,image+4,path,id,extent,policy,until,out))return FALSE;
  s->read.runtime=o;
  if(nx_transfer_node_runtime_live(&s->read)&&GetTickCount64()<until)return TRUE;
  *out=NULL;return nx_transfer_process_readback_fail(&s->read);
}
/* TARGET existing stage only, independently pinned parent identity and
 * stage identity. No absent-name proof, write, rename or publication. */
static BOOL nx_transfer_target_stage_parent_live(NX_TRANSFER_TARGET_STAGE_READBACK *t){
  FILE_ID_INFO id={0};wchar_t actual[PATH_CAP+4],parent[PATH_CAP];
  if(!t||!t->parent_acl||!t->read.object.file.ancestor_count||
     wcscpy_s(parent,PATH_CAP,t->read.object.path))return FALSE;
  wchar_t *slash=wcsrchr(parent,L'\\');if(!slash||slash==parent+2)return FALSE;*slash=0;
  return nx_noninheritable(t->parent_acl)&&nx_no_reparse(t->parent_acl)&&
    GetFileInformationByHandleEx(t->parent_acl,FileIdInfo,&id,sizeof(id))&&
    nx_r6_archive_same_id(&id,&t->parent)&&nx_r6_archive_same_id(&t->parent,&t->read.object.parent_id)&&
    nx_scm_held_path(t->parent_acl,actual,(DWORD)(sizeof(actual)/sizeof(actual[0])))&&!_wcsicmp(actual+4,parent)&&
    nx_supervisor_protected_file_acl(t->read.object.file.file)&&nx_supervisor_protected_file_acl(t->parent_acl);
}
/* Directory semantics: FILE_ADD_FILE/FILE_ADD_SUBDIRECTORY alias
 * FILE_WRITE_DATA/FILE_APPEND_DATA. Existing ACL verifier also rejects
 * FILE_DELETE_CHILD and non-admin ACL/owner changes. No relaxed policy. */
static BOOL nx_transfer_target_stage_pin_parent(NX_TRANSFER_TARGET_STAGE_READBACK *t,const wchar_t *stage,
    const FILE_ID_INFO *expected){
  wchar_t path[PATH_CAP];FILE_ID_INFO id={0};FILE_ATTRIBUTE_TAG_INFO tag={0};DWORD flags=0;
  if(!t)return FALSE;
  t->parent_check=NX_PARENT_INPUT;t->parent_error=0;
  if(t->parent_acl||!expected||!stage)return FALSE;
  t->parent_check=NX_PARENT_PATH;
  if(!plain_path(stage)||wcscpy_s(path,PATH_CAP,stage))return FALSE;
  t->parent_check=NX_PARENT_SPLIT;
  wchar_t *slash=wcsrchr(path,L'\\');if(!slash||slash==path+2)return FALSE;*slash=0;
  t->parent_check=NX_PARENT_OPEN;
  HANDLE dir=CreateFileW(path,READ_CONTROL|FILE_LIST_DIRECTORY|FILE_READ_ATTRIBUTES,
    FILE_SHARE_READ|FILE_SHARE_WRITE,NULL,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,NULL);
  if(dir==INVALID_HANDLE_VALUE){t->parent_error=GetLastError();return FALSE;}
  t->parent_check=NX_PARENT_HANDLE_FLAGS;
  if(!GetHandleInformation(dir,&flags)){t->parent_error=GetLastError();goto fail;}
  t->parent_check=NX_PARENT_INHERIT;if(flags&HANDLE_FLAG_INHERIT)goto fail;
  t->parent_check=NX_PARENT_ATTRIBUTES;
  if(!GetFileInformationByHandleEx(dir,FileAttributeTagInfo,&tag,sizeof(tag))){t->parent_error=GetLastError();goto fail;}
  t->parent_check=NX_PARENT_NOT_DIRECTORY;if(!(tag.FileAttributes&FILE_ATTRIBUTE_DIRECTORY))goto fail;
  t->parent_check=NX_PARENT_REPARSE;if(tag.FileAttributes&FILE_ATTRIBUTE_REPARSE_POINT)goto fail;
  t->parent_check=NX_PARENT_FILE_ID;
  if(!GetFileInformationByHandleEx(dir,FileIdInfo,&id,sizeof(id))){t->parent_error=GetLastError();goto fail;}
  t->parent_check=NX_PARENT_ID_MISMATCH;if(!nx_r6_archive_same_id(&id,expected))goto fail;
  t->parent_check=NX_PARENT_ACL;
  BOOL acl_ok=nx_supervisor_protected_file_acl(dir);
#ifdef NX_TRANSFER_PARENT_LAB_INSPECT
  /* Compile-time disposable fixture diagnostics only, never an admission
   * callback. Inspect the SAME live handle, before closing it. */
  NX_TRANSFER_PARENT_LAB_INSPECT(dir,expected,&id,acl_ok);
#endif
  if(!acl_ok)goto fail;
  t->parent=*expected;t->parent_acl=dir;t->parent_check=NX_PARENT_OK;return TRUE;
fail:
  CloseHandle(dir);return FALSE;
}
static BOOL nx_transfer_target_stage_readback_close(NX_TRANSFER_TARGET_STAGE_READBACK *t){
  if(!t||t->receipt_dependents||!nx_transfer_process_readback_close(&t->read))return FALSE;
  if(t->parent_acl){CloseHandle(t->parent_acl);t->parent_acl=NULL;}
  return TRUE;
}
static BOOL nx_transfer_target_stage_readback_open(NX_TRANSFER_TARGET_STAGE_READBACK *t,NX_SCM_RUNTIME_OWNER *o,
    HANDLE *process,HANDLE *job,const wchar_t *stage,const FILE_ID_INFO *id,const FILE_ID_INFO *parent,
    ULONGLONG extent,ULONGLONG policy,ULONGLONG until,HANDLE *out){
  if(out)*out=NULL;
  wchar_t image[PATH_CAP+4];
  if(!t||!parent||!out||!nx_scm_runtime_owner_live(o)||
     !nx_scm_held_path(o->node_handle,image,(DWORD)(sizeof(image)/sizeof(image[0]))))return FALSE;
  if(!nx_transfer_target_stage_pin_parent(t,stage,parent))return FALSE;
  if(!nx_transfer_process_readback_open(&t->read,o->identity,process,job,image+4,stage,id,extent,policy,until,out)){
    nx_transfer_target_stage_readback_close(t);return FALSE;
  }
  t->read.runtime=o;
  if(nx_transfer_target_stage_parent_live(t)&&nx_transfer_node_runtime_live(&t->read)&&GetTickCount64()<until)return TRUE;
  *out=NULL;return nx_transfer_process_readback_fail(&t->read);
}
/* Local explicit finish only, to be called AFTER existing authenticated
 * response/signature checks, not proof of those checks. No generic permit. */
static BOOL nx_transfer_source_readback_finish(NX_TRANSFER_SOURCE_READBACK *s){
  if(!s||!nx_transfer_process_readback_live(&s->read)||!nx_transfer_node_runtime_live(&s->read)||
     GetTickCount64()>=s->read.until)return s?nx_transfer_process_readback_fail(&s->read):FALSE;
  s->read.finished=TRUE;return TRUE;
}
static BOOL nx_transfer_target_stage_readback_finish(NX_TRANSFER_TARGET_STAGE_READBACK *t){
  if(!t||!nx_transfer_process_readback_live(&t->read)||!nx_transfer_target_stage_parent_live(t)||
     !nx_transfer_node_runtime_live(&t->read)||GetTickCount64()>=t->read.until)
    return t?nx_transfer_process_readback_fail(&t->read):FALSE;
  t->read.finished=TRUE;return TRUE;
}
/* Separate TARGET receipt namespace/receipt readback. The authenticated
 * original operation owner supplies the independently enrolled directory
 * and exact original request receipt path, then the independently observed
 * persisted receipt identity. This is READBACK ONLY, not name reservation,
 * publication, signature verification or a settlement/cleanup grant.
 * Keep this context independently of receiver exit until the original
 * continuation and applicable reconciliation policy permit local release. */
#define NX_TRANSFER_RECEIPT_MAX 16384ULL
typedef struct NX_TRANSFER_RECEIPT_READBACK {
  NX_TRANSFER_TARGET_STAGE_READBACK *target;
  NX_HELD_FILE directory;
  NX_TRANSFER_READ_OBJECT receipt;
  wchar_t path[PATH_CAP],parent[PATH_CAP];
  FILE_ID_INFO parent_id,target_parent_id;
  HANDLE original_writer;
  BYTE original_bytes_sha[32];
  BOOL attached,receipt_held,failed,original_handoff;
} NX_TRANSFER_RECEIPT_READBACK;
static BOOL nx_transfer_receipt_readback_fail(NX_TRANSFER_RECEIPT_READBACK *r){
  if(r)r->failed=TRUE;return FALSE;
}
static BOOL nx_transfer_receipt_directory_live(NX_TRANSFER_RECEIPT_READBACK *r){
  wchar_t actual[PATH_CAP+4];FILE_ID_INFO id={0};FILE_ATTRIBUTE_TAG_INFO tag={0};
  if(!r||!r->attached||r->failed||!r->target||!r->directory.file||
     !r->directory.ancestor_count||!nx_noninheritable(r->directory.file)||
     !GetFileInformationByHandleEx(r->directory.file,FileAttributeTagInfo,&tag,sizeof(tag))||
     !(tag.FileAttributes&FILE_ATTRIBUTE_DIRECTORY)||(tag.FileAttributes&FILE_ATTRIBUTE_REPARSE_POINT)||
     !GetFileInformationByHandleEx(r->directory.file,FileIdInfo,&id,sizeof(id))||
     !nx_r6_archive_same_id(&id,&r->parent_id)||nx_r6_archive_same_id(&id,&r->target_parent_id)||
     !nx_r6_archive_same_id(&r->target->parent,&r->target_parent_id)||
     !nx_scm_held_path(r->directory.file,actual,(DWORD)(sizeof(actual)/sizeof(actual[0])))||
     _wcsicmp(actual+4,r->parent)||!nx_supervisor_protected_file_acl(r->directory.file))
    return nx_transfer_receipt_readback_fail(r);
  for(DWORD n=0;n<r->directory.ancestor_count;n++)
    if(!nx_noninheritable(r->directory.ancestors[n])||!nx_no_reparse(r->directory.ancestors[n]))
      return nx_transfer_receipt_readback_fail(r);
  return TRUE;
}
/* Case-insensitive component containment, not a pathname prefix alias. */
static BOOL nx_transfer_namespace_contains(const wchar_t *a,const wchar_t *b){
  size_t n=wcslen(a);return !_wcsnicmp(a,b,n)&&(b[n]==0||b[n]==L'\\');
}
static BOOL nx_transfer_receipt_readback_close(NX_TRANSFER_RECEIPT_READBACK *r){
  if(!r)return FALSE;
  /* Never allow receiver-local cleanup to drop these independent guards.
   * The host may invoke this only after the original continuation is
   * resolved or its existing recovery authority allows local release. */
  if(r->target&&r->target->read.identity.remote&&
     (!nx_transfer_retained_owner(&r->target->read)||
      !nx_owned_receiver_drained(r->target->read.identity.process,r->target->read.identity.job)))return FALSE;
  if(r->attached&&(!r->target||!r->target->receipt_dependents))return FALSE;
  nx_v6_close_file(&r->receipt.file);
  if(r->original_writer){CloseHandle(r->original_writer);r->original_writer=NULL;}
  nx_v6_close_file(&r->directory);
  if(r->attached)r->target->receipt_dependents--;
  r->target=NULL;r->attached=FALSE;r->receipt_held=FALSE;r->failed=TRUE;return TRUE;
}
static BOOL nx_transfer_receipt_directory_open(NX_TRANSFER_RECEIPT_READBACK *r,
    NX_TRANSFER_TARGET_STAGE_READBACK *t,const wchar_t *path,const FILE_ID_INFO *expected){
  wchar_t target_parent[PATH_CAP],copy[PATH_CAP];NX_SCM_DIRECTORY pinned={0};
  NX_SCM_INVENTORY one={0};one.dirs=&pinned;
  if(!r||r->attached||r->failed||r->directory.file||r->directory.ancestor_count||!t||!expected||
     t->receipt_dependents==MAXDWORD||!nx_transfer_process_readback_live(&t->read)||!nx_transfer_target_stage_parent_live(t)||
     !nx_canonical_path(path)||wcscpy_s(r->path,PATH_CAP,path)||wcscpy_s(r->parent,PATH_CAP,path)||
     wcscpy_s(target_parent,PATH_CAP,t->read.object.path))return nx_transfer_receipt_readback_fail(r);
  wchar_t *slash=wcsrchr(r->parent,L'\\'),*target_slash=wcsrchr(target_parent,L'\\');
  if(!slash||slash==r->parent+2||!target_slash||target_slash==target_parent+2)goto fail;
  *slash=0;*target_slash=0;
  if(nx_transfer_namespace_contains(r->parent,target_parent)||nx_transfer_namespace_contains(target_parent,r->parent)||
     nx_r6_archive_same_id(expected,&t->parent)||!plain_path(r->parent)||wcscpy_s(copy,PATH_CAP,r->parent))goto fail;
  wchar_t saved=copy[3];copy[3]=0;
  if(!nx_hold_ancestor(&r->directory,copy))goto fail;
  copy[3]=saved;
  for(wchar_t *c=copy+3;*c;++c)if(*c==L'\\'){
    *c=0;if(!nx_hold_ancestor(&r->directory,copy))goto fail;*c=L'\\';
  }
  if(!nx_scm_inventory_dir(&one,r->parent))goto fail;
  r->directory.file=pinned.handle;
  if(!nx_r6_archive_same_id(&pinned.id,expected))goto fail;
  r->parent_id=*expected;r->target_parent_id=t->parent;r->target=t;r->attached=TRUE;
  if(nx_transfer_receipt_directory_live(r)&&nx_transfer_target_stage_parent_live(t)&&
     nx_transfer_process_readback_live(&t->read)){t->receipt_dependents++;return TRUE;}
fail:
  /* No remote receipt delivery has occurred. Only our local, incomplete
   * receipt directory attachment is released; original stage is untouched. */
  nx_v6_close_file(&r->directory);r->target=NULL;r->attached=FALSE;return nx_transfer_receipt_readback_fail(r);
}
/* Point-in-time absent-name observation only. A trusted equal-privilege
 * writer can create the name after this check. No exclusive reservation. */
static BOOL nx_transfer_receipt_absent_readback(NX_TRANSFER_RECEIPT_READBACK *r){
  if(!r||r->receipt_held||!nx_transfer_receipt_directory_live(r)||
     !nx_transfer_target_stage_parent_live(r->target)||!nx_transfer_process_readback_live(&r->target->read))
    return nx_transfer_receipt_readback_fail(r);
  DWORD attr=GetFileAttributesW(r->path);
  if(attr!=INVALID_FILE_ATTRIBUTES||GetLastError()!=ERROR_FILE_NOT_FOUND||
     !nx_transfer_receipt_directory_live(r)||!nx_transfer_process_readback_live(&r->target->read))
    return nx_transfer_receipt_readback_fail(r);
  return TRUE;
}
static BOOL nx_transfer_receipt_object_live(NX_TRANSFER_RECEIPT_READBACK *r){
  if(!r||!r->receipt_held||!nx_transfer_receipt_directory_live(r)||
     !nx_transfer_read_object_live(&r->receipt)||
     !nx_r6_archive_same_id(&r->receipt.parent_id,&r->parent_id)||
     !nx_supervisor_protected_file_acl(r->receipt.file.file))return nx_transfer_receipt_readback_fail(r);
  return TRUE;
}
/* Historical status-only reopen for recovery/readback; NEVER original
 * descriptor handoff or continuous custody. Original operation must use
 * the separate handoff below while the CREATE_NEW writer is still held. */
static BOOL nx_transfer_receipt_object_open(NX_TRANSFER_RECEIPT_READBACK *r,
    const FILE_ID_INFO *expected,ULONGLONG extent){
  if(!r||r->receipt_held||!expected||!extent||extent>NX_TRANSFER_RECEIPT_MAX||
     !nx_transfer_receipt_directory_live(r)||!nx_transfer_process_readback_live(&r->target->read)||
     !nx_transfer_target_stage_parent_live(r->target)||
     !nx_transfer_read_object_open(&r->receipt,r->path,expected,extent,NX_TRANSFER_RECEIPT_MAX))
    return nx_transfer_receipt_readback_fail(r);
  r->receipt_held=TRUE;
  return nx_transfer_receipt_object_live(r)&&nx_transfer_process_readback_live(&r->target->read)?
    TRUE:nx_transfer_receipt_readback_fail(r);
}
/* Original writer handoff: existing authenticated owner serializes all
 * writes, flushes and verifies original signed bytes before this call.
 * Move the actual original writer HANDLE into private host custody AND
 * retain a read-only same-object duplicate. No receipt path reopen.
 * Source share mode (no WRITE/DELETE) and absence of other writer
 * duplicates are owner/creation prerequisites, not inferred from ID.
 * On failure the original slot remains owned by caller. */
static BOOL nx_transfer_receipt_bytes_live(NX_TRANSFER_RECEIPT_READBACK *r){
  LARGE_INTEGER zero={0},pos={0};BYTE digest[32];
  if(!r||!r->receipt_held||!r->original_handoff||!r->original_writer||
     !nx_installer_same_kernel_file(r->original_writer,r->receipt.file.file)||
     !nx_transfer_receipt_object_live(r)||
     !SetFilePointerEx(r->receipt.file.file,zero,&pos,FILE_CURRENT))return nx_transfer_receipt_readback_fail(r);
  BOOL hashed=nx_hash_file(r->receipt.file.file,digest);
  BOOL restored=SetFilePointerEx(r->receipt.file.file,pos,NULL,FILE_BEGIN);
  return hashed&&restored&&!memcmp(digest,r->original_bytes_sha,32)&&
    nx_transfer_receipt_object_live(r)?TRUE:nx_transfer_receipt_readback_fail(r);
}
static BOOL nx_transfer_receipt_original_handoff(NX_TRANSFER_RECEIPT_READBACK *r,HANDLE *writer,
    const FILE_ID_INFO *expected,ULONGLONG extent,const BYTE bytes_sha[32]){
  if(!r||r->receipt_held||r->original_writer||!writer||!*writer||!expected||!bytes_sha||
     !nx_ordinary_nonzero(bytes_sha)||!extent||extent>NX_TRANSFER_RECEIPT_MAX||
     !nx_noninheritable(*writer)||!nx_transfer_receipt_directory_live(r)||
     !nx_transfer_process_readback_live(&r->target->read)||!nx_transfer_target_stage_parent_live(r->target))
    return nx_transfer_receipt_readback_fail(r);
  NX_TRANSFER_READ_OBJECT *f=&r->receipt;HANDLE self=GetCurrentProcess();
  if(f->file.file||f->file.ancestor_count||r->directory.ancestor_count>=NX_MAX_ANCESTORS||
     wcscpy_s(f->path,PATH_CAP,r->path))return nx_transfer_receipt_readback_fail(r);
  for(DWORD n=0;n<r->directory.ancestor_count;n++){
    if(!DuplicateHandle(self,r->directory.ancestors[n],self,&f->file.ancestors[n],0,FALSE,DUPLICATE_SAME_ACCESS))goto fail;
    f->file.ancestor_count++;
  }
  if(!DuplicateHandle(self,r->directory.file,self,&f->file.ancestors[f->file.ancestor_count],0,FALSE,DUPLICATE_SAME_ACCESS))goto fail;
  f->file.ancestor_count++;
  if(!DuplicateHandle(self,*writer,self,&f->file.file,GENERIC_READ,FALSE,0)||
     !nx_installer_same_kernel_file(*writer,f->file.file)||
     !GetFileInformationByHandleEx(f->file.file,FileIdInfo,&f->file.id,sizeof(f->file.id))||
     !nx_r6_archive_same_id(&f->file.id,expected)||
     !GetFileInformationByHandleEx(f->file.file,FileBasicInfo,&f->basic,sizeof(f->basic)))goto fail;
  f->parent_id=r->parent_id;f->size=extent;
  r->receipt_held=TRUE;r->original_handoff=TRUE;r->original_writer=*writer;
  memcpy(r->original_bytes_sha,bytes_sha,32);
  if(!nx_transfer_receipt_bytes_live(r)||!nx_transfer_process_readback_live(&r->target->read)||
     !nx_transfer_target_stage_parent_live(r->target))goto fail;
  *writer=NULL;return TRUE;
fail:
  /* Never close the caller's original writer on failed handoff. */
  r->original_writer=NULL;r->original_handoff=FALSE;r->receipt_held=FALSE;
  nx_v6_close_file(&f->file);return nx_transfer_receipt_readback_fail(r);
}
/* Local combined retained-object check, including after receiver exit.
 * Not a signed finish, external settlement result or permission to release.
 * Live authenticated operations must also use the existing live checks
 * and original deadline; this only demonstrates retained custody. */
static BOOL nx_transfer_receipt_combined_retained(NX_TRANSFER_RECEIPT_READBACK *r){
  return r&&r->target&&r->target->receipt_dependents&&
    nx_transfer_retained_owner(&r->target->read)&&
    nx_installer_same_kernel_file(r->target->read.identity.guard,r->target->read.object.file.file)&&
    nx_transfer_read_object_live(&r->target->read.object)&&nx_transfer_target_stage_parent_live(r->target)&&
    nx_transfer_receipt_bytes_live(r)?TRUE:nx_transfer_receipt_readback_fail(r);
}
/* Only a fresh installer owner may attach rollback custody. Forward
 * archive and current ledger are held independently and cannot alias any
 * release artifact. This does not prove consent, signature or permanence. */
static BOOL nx_worker_attach_rollback(NX_WORKER_LAUNCH *s,NX_HELD_FILE *ledger,NX_HELD_FILE *archive,
    const BYTE forward[32]){
  if(!s||!s->installer||s->started||s->unknown||s->observer_active||s->rollback_only||s->installer_intent.action>2||
     !ledger||!archive||!forward||!nx_ordinary_nonzero(forward)||
     !nx_v6_recheck_file(ledger)||!nx_v6_recheck_file(archive)||
     nx_r6_archive_same_id(&ledger->id,&archive->id))return nx_worker_launch_fail(s);
  for(DWORD i=0;i<NX_INSTALLER_RELEASE_FILES;i++)
    if(nx_r6_archive_same_id(&ledger->id,&s->installer->identities[i])||
       nx_r6_archive_same_id(&archive->id,&s->installer->identities[i]))return nx_worker_launch_fail(s);
  s->rollback_only=TRUE;s->rollback_ledger=ledger;s->forward_archive=archive;
  s->rollback_ledger_handle=ledger->file;s->forward_archive_handle=archive->file;
  s->rollback_ledger_id=ledger->id;s->forward_archive_id=archive->id;
  memcpy(s->rollback_ledger_sha,ledger->sha256,32);memcpy(s->forward_archive_sha,archive->sha256,32);
  memcpy(s->forward_consumption,forward,32);
  if(!nx_worker_held_artifacts(s->installer,s->held_artifacts)||!nx_worker_rollback_live(s))
    return nx_worker_launch_fail(s);
  return TRUE;
}
/* Separate settlement-only enrollment. Retain the real terminal archive
 * in addition to the original forward archive and current ledger.
 * The pinned independent signer and provider verify contents, not this flag. */
static BOOL nx_worker_attach_rollback_settlement(NX_WORKER_LAUNCH *s,NX_HELD_FILE *terminal,
    const BYTE consumed[32],const BYTE session[32],NX_ORDINARY_OUTCOME outcome){
  if(!s||!s->rollback_only||s->started||s->unknown||s->observer_active||s->rollback_settlement||
     !terminal||!consumed||!session||!nx_ordinary_nonzero(consumed)||!nx_ordinary_nonzero(session)||
     !memcmp(consumed,s->forward_consumption,32)||
     (outcome!=NX_ORDINARY_APPLIED&&outcome!=NX_ORDINARY_NO_EFFECT)||
     !nx_v6_recheck_file(terminal)||nx_r6_archive_same_id(&terminal->id,&s->rollback_ledger_id)||
     nx_r6_archive_same_id(&terminal->id,&s->forward_archive_id))return nx_worker_launch_fail(s);
  for(DWORD i=0;i<NX_INSTALLER_RELEASE_FILES;i++)
    if(nx_r6_archive_same_id(&terminal->id,&s->installer->identities[i]))return nx_worker_launch_fail(s);
  s->rollback_settlement=TRUE;s->rollback_terminal=terminal;s->rollback_terminal_handle=terminal->file;
  s->rollback_terminal_id=terminal->id;memcpy(s->rollback_terminal_sha,terminal->sha256,32);
  memcpy(s->rollback_consumption,consumed,32);memcpy(s->rollback_session,session,32);
  s->rollback_outcome=outcome;
  return nx_worker_rollback_live(s)?TRUE:nx_worker_launch_fail(s);
}
static BOOL nx_worker_process_live(NX_WORKER_LAUNCH *s){
  wchar_t image[PATH_CAP];DWORD length=PATH_CAP;FILETIME c={0},e={0},k={0},u={0};
  BOOL inside=FALSE;JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits={0};
  if(!s||!s->signature_verified||!nx_worker_retirement_slots_match(s)||!nx_worker_image_live(s)||!nx_worker_installer_live(s)||GetProcessId(s->process)!=s->pid||
     !nx_noninheritable(s->process)||!nx_noninheritable(s->job)||WaitForSingleObject(s->process,0)!=WAIT_TIMEOUT||
     !QueryFullProcessImageNameW(s->process,0,image,&length)||_wcsicmp(image,s->path)||
     !GetProcessTimes(s->process,&c,&e,&k,&u)||(((ULONGLONG)c.dwHighDateTime<<32)|c.dwLowDateTime)!=s->creation||
     !IsProcessInJob(s->process,s->job,&inside)||!inside||
     !QueryInformationJobObject(s->job,JobObjectExtendedLimitInformation,&limits,sizeof(limits),NULL))return FALSE;
  DWORD flags=limits.BasicLimitInformation.LimitFlags;
  return (flags&JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE)&&!(flags&(JOB_OBJECT_LIMIT_BREAKAWAY_OK|JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK));
}
/* Read one bounded worker frame. A closing worker may exit after flushing
 * its final reply, but all other replies require live custody on both sides. */
static BOOL nx_worker_read_frame(NX_WORKER_LAUNCH *s,char *reply,size_t cap,BOOL closing){
  if(!s||!reply||cap<2)return FALSE;
  ULONGLONG until=GetTickCount64()+2000;size_t used=0;
  while(GetTickCount64()<until&&active()){
    DWORD available=0,got=0;
    if(!closing&&WaitForSingleObject(s->process,0)!=WAIT_TIMEOUT)return FALSE;
    if(!PeekNamedPipe(s->output.read_end,NULL,0,NULL,&available,NULL))return FALSE;
    if(!available){Sleep(1);continue;}
    if(used>=cap-1||!ReadFile(s->output.read_end,reply+used,1,&got,NULL)||got!=1)return FALSE;
    if(reply[used++]=='\n'){reply[used]=0;return TRUE;}
  }
  return FALSE;
}
static BOOL nx_worker_line_equal(const char *raw,const char *expected){
  size_t n=strlen(expected);return !strncmp(raw,expected,n)&&
    (!strcmp(raw+n,"\n")||!strcmp(raw+n,"\r\n"));
}
static BOOL nx_worker_await_ready(NX_WORKER_LAUNCH *s){
  char reply[64];
  if(!s||!s->started||s->ready||!nx_worker_process_live(s)||
     !nx_worker_read_frame(s,reply,sizeof(reply),FALSE)||!nx_worker_line_equal(reply,"HELD_STATUS_ONLY")||
     !nx_worker_process_live(s))return FALSE;
  s->ready=TRUE;return TRUE;
}
/* Private fixed worker launch; both command builders are closed schemas.
 * Job containment is not evidence of permanent quiescence. */
static BOOL nx_worker_start_fixed(NX_WORKER_LAUNCH *s,wchar_t *command){
  if(!s||!s->signature_verified||s->started||s->observer_active||s->observer_cleanup_pending||!nx_worker_image_live(s))return nx_worker_launch_fail(s);
  PROCESS_INFORMATION pi={0};STARTUPINFOEXW si={0};SIZE_T bytes=0;BOOL attrs=FALSE,ok=FALSE;
  LPPROC_THREAD_ATTRIBUTE_LIST list=NULL;JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits={0};
  wchar_t system[PATH_CAP],windows[PATH_CAP],env[PATH_CAP*3];
  DWORD wn=GetWindowsDirectoryW(windows,PATH_CAP),sn=GetSystemDirectoryW(system,PATH_CAP);
  if(!wn||wn>=PATH_CAP||!sn||sn>=PATH_CAP)goto done;
  int n=swprintf_s(env,sizeof(env)/sizeof(env[0]),L"PATH=%ls%cSystemRoot=%ls%cWINDIR=%ls%c",system,0,windows,0,windows,0);
  if(n<0)goto done;
  if(!nx_v6_open_channel(&s->input)||!nx_v6_open_channel(&s->output)||!nx_v6_open_channel(&s->errors))goto done;
  HANDLE inherit[3]={s->input.read_end,s->output.write_end,s->errors.write_end};
  for(DWORD i=0;i<3;++i)if(!SetHandleInformation(inherit[i],HANDLE_FLAG_INHERIT,HANDLE_FLAG_INHERIT))goto done;
  InitializeProcThreadAttributeList(NULL,2,0,&bytes);if(!bytes)goto done;
  list=HeapAlloc(GetProcessHeap(),0,bytes);if(!list)goto done;
  if(!InitializeProcThreadAttributeList(list,2,0,&bytes))goto done;
  attrs=TRUE;
  if(!UpdateProcThreadAttribute(list,0,PROC_THREAD_ATTRIBUTE_HANDLE_LIST,inherit,sizeof(inherit),NULL,NULL))goto done;
  s->job=CreateJobObjectW(NULL,NULL);if(!s->job)goto done;
  limits.BasicLimitInformation.LimitFlags=JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
  if(!SetInformationJobObject(s->job,JobObjectExtendedLimitInformation,&limits,sizeof(limits)))goto done;
  /* Atomically enroll the root in its Job at process creation. */
  if(!UpdateProcThreadAttribute(list,0,PROC_THREAD_ATTRIBUTE_JOB_LIST,&s->job,sizeof(s->job),NULL,NULL))goto done;
  si.StartupInfo.cb=sizeof(si);si.StartupInfo.dwFlags=STARTF_USESTDHANDLES;
  si.StartupInfo.hStdInput=inherit[0];si.StartupInfo.hStdOutput=inherit[1];si.StartupInfo.hStdError=inherit[2];si.lpAttributeList=list;
  if(!CreateProcessW(s->path,command,NULL,NULL,TRUE,CREATE_SUSPENDED|CREATE_NO_WINDOW|
       CREATE_UNICODE_ENVIRONMENT|EXTENDED_STARTUPINFO_PRESENT,env,system,&si.StartupInfo,&pi))goto done;
  s->process=pi.hProcess;s->pid=pi.dwProcessId;
  /* Retain exact process/job objects before any verification or resume.
   * If duplication fails the original context is quarantined, not freed. */
  if(!DuplicateHandle(GetCurrentProcess(),s->job,GetCurrentProcess(),&s->retirement_job_guard,0,FALSE,DUPLICATE_SAME_ACCESS)||
     !DuplicateHandle(GetCurrentProcess(),s->process,GetCurrentProcess(),&s->retirement_process_guard,0,FALSE,DUPLICATE_SAME_ACCESS))
    goto done;
  FILETIME c={0},x={0},k={0},u={0};
  if(!GetProcessTimes(s->process,&c,&x,&k,&u))goto done;
  s->creation=((ULONGLONG)c.dwHighDateTime<<32)|c.dwLowDateTime;
  if(!nx_worker_process_live(s))goto done;
  CloseHandle(s->input.read_end);s->input.read_end=NULL;
  CloseHandle(s->output.write_end);s->output.write_end=NULL;
  CloseHandle(s->errors.write_end);s->errors.write_end=NULL;
  if(ResumeThread(pi.hThread)!=1||!nx_worker_process_live(s))goto done;
  s->started=TRUE;ok=nx_worker_await_ready(s);
done:
  /* Failure retirement is exclusively nx_worker_launch_fail/close below. */
  if(pi.hThread)CloseHandle(pi.hThread);
  if(attrs)DeleteProcThreadAttributeList(list);
  if(list)HeapFree(GetProcessHeap(),0,list);
  return ok?TRUE:nx_worker_launch_fail(s);
}
/* Private fixed worker launch; image held throughout child lifetime, exact
 * handle allowlist. This Job is containment, never permanent fence proof.
 */
static BOOL nx_worker_start_ordinary(NX_WORKER_LAUNCH *s,NX_SUPERVISOR_WRITER role,
    const wchar_t *descriptor,const NX_SUPERVISOR_ENROLLED_FILE *e,const NX_ORDINARY_BINDING *b){
  if(!s||!s->signature_verified||s->started||!nx_worker_image_live(s)||!nx_supervisor_role_valid(role)||
     !nx_canonical_path(descriptor)||!nx_supervisor_enrollment_valid(e)||!b||
     !nx_ordinary_nonzero(b->scope)||!nx_ordinary_nonzero(b->operation_nonce)||!nx_ordinary_nonzero(b->intent)||
     (s->installer&&(role!=NX_SUPERVISOR_MANUAL||!nx_worker_installer_live(s)||
       memcmp(b,&s->installer_binding,sizeof(*b))||memcmp(e->registration_sha256,s->installer_intent.registration,32))))return nx_worker_launch_fail(s);
  wchar_t sha[65],fid[33],reg[65],scope[65],nonce[65],intent[65],command[PATH_CAP*3];
  nx_worker_hex(e->descriptor_sha256,32,sha);nx_worker_hex(e->id.FileId.Identifier,16,fid);
  nx_worker_hex(e->registration_sha256,32,reg);nx_worker_hex(b->scope,32,scope);
  nx_worker_hex(b->operation_nonce,32,nonce);nx_worker_hex(b->intent,32,intent);
  if(swprintf_s(command,sizeof(command)/sizeof(command[0]),L"\"%ls\" %ls %u \"%ls\" %ls %016llx %ls %ls %ls %ls %ls",
    s->path,s->rollback_settlement?L"--installer-rollback-settle":s->rollback_only?L"--installer-rollback":L"--ordinary",(unsigned)role,descriptor,sha,(unsigned long long)e->id.VolumeSerialNumber,fid,reg,scope,nonce,intent)<0)
    return nx_worker_launch_fail(s);
  s->launch_binding=*b;s->launch_role=role;
  memcpy(s->launch_registration,e->registration_sha256,32);memcpy(s->launch_descriptor,e->descriptor_sha256,32);
  return nx_worker_start_fixed(s,command);
}
static BOOL nx_worker_start_history(NX_WORKER_LAUNCH *s,NX_SUPERVISOR_WRITER role,
    const wchar_t *descriptor,const NX_SUPERVISOR_ENROLLED_FILE *e,
    const wchar_t *archive,const FILE_ID_INFO *archive_id,const NX_R6_HISTORY_BINDING *h){
  if(!s||!s->signature_verified||s->started||s->installer||!nx_worker_image_live(s)||
     !nx_supervisor_role_valid(role)||!nx_canonical_path(descriptor)||!nx_canonical_path(archive)||
     !nx_supervisor_enrollment_valid(e)||!archive_id||nx_r6_archive_same_id(&e->id,archive_id)||
     !nx_r6_history_valid(h)||memcmp(e->registration_sha256,h->registration,32))
    return nx_worker_launch_fail(s);
  wchar_t sha[65],fid[33],reg[65],scope[65],nonce[65],intent[65],reservation[65],
    file_id[65],terminal[65],request[65],principal[65],archive_fid[33],command[PATH_CAP*4];
  nx_worker_hex(e->descriptor_sha256,32,sha);nx_worker_hex(e->id.FileId.Identifier,16,fid);
  nx_worker_hex(h->registration,32,reg);nx_worker_hex(h->scope,32,scope);
  nx_worker_hex(h->operation_nonce,32,nonce);nx_worker_hex(h->intent,32,intent);
  nx_worker_hex(h->reservation,32,reservation);nx_worker_hex(h->file_identity,32,file_id);
  nx_worker_hex(h->terminal_archive,32,terminal);nx_worker_hex(h->request,32,request);
  nx_worker_hex(h->principal,32,principal);nx_worker_hex(archive_id->FileId.Identifier,16,archive_fid);
  if(swprintf_s(command,sizeof(command)/sizeof(command[0]),
    L"\"%ls\" --historical %u \"%ls\" %ls %016llx %ls %ls %ls %ls %ls %ls %ls %ls %ls %ls \"%ls\" %016llx %ls %ls",
    s->path,(unsigned)role,descriptor,sha,(unsigned long long)e->id.VolumeSerialNumber,fid,reg,scope,nonce,intent,
    reservation,file_id,terminal,request,principal,archive,(unsigned long long)archive_id->VolumeSerialNumber,
    archive_fid,h->outcome==1?L"NO_EFFECT":L"APPLIED")<0)return nx_worker_launch_fail(s);
  memcpy(s->launch_binding.scope,h->scope,32);memcpy(s->launch_binding.operation_nonce,h->operation_nonce,32);
  memcpy(s->launch_binding.intent,h->intent,32);s->launch_role=role;
  memcpy(s->launch_registration,e->registration_sha256,32);memcpy(s->launch_descriptor,e->descriptor_sha256,32);
  return nx_worker_start_fixed(s,command);
}
/* A protected host can relay a single worker observation over the actual
 * inherited pipes. Every command and reply is bracketed by the original
 * image/Job/installer custody checks. No public IPC or effect execution.
 * The caller is serialized and must authenticate external receipts first.
 */
static BOOL nx_worker_write_command(NX_WORKER_LAUNCH *s,const char *command){
  if(!s||!command||!s->started||!s->ready||!nx_worker_process_live(s))return FALSE;
  size_t n=strlen(command);char frame[352];DWORD sent=0;
  if(!n||n>350||strchr(command,'\n')||strchr(command,'\r'))return FALSE;
  memcpy(frame,command,n);frame[n++]='\n';
  return nx_noninheritable(s->input.write_end)&&nx_noninheritable(s->output.read_end)&&
     WriteFile(s->input.write_end,frame,(DWORD)n,&sent,NULL)&&sent==(DWORD)n;
}
static BOOL nx_worker_relay_observation(NX_WORKER_LAUNCH *s,const char *command){
  char reply[64];
  /* No legacy unacknowledged take on a protected host relay. */
  if(!command||(s&&s->rollback_settlement&&strcmp(command,"CHECK")&&strncmp(command,"ROLLBACK_SETTLE_",16))||
     (s&&s->rollback_only&&!s->rollback_settlement&&(!strncmp(command,"ROLLBACK_SETTLE_",16)||(strcmp(command,"CHECK")&&strncmp(command,"ROLLBACK_",9))))||
     (s&&!s->rollback_only&&!strncmp(command,"ROLLBACK_",9))||!strcmp(command,"CLOSE")||!strncmp(command,"EFFECT_TAKE ",12)||!strcmp(command,"EFFECT_TAKE")||!nx_worker_write_command(s,command)||
     !nx_worker_read_frame(s,reply,sizeof(reply),FALSE)||!nx_worker_line_equal(reply,"MATCHED_STATUS_ONLY")||
     !nx_worker_process_live(s))return nx_worker_launch_fail(s);
  if(!strncmp(command,"EFFECT_TAKE_DELIVERED ",22)||!strncmp(command,"ROLLBACK_TAKE_DELIVERED ",24))s->slot_taken=TRUE;
  return TRUE;
}
static BOOL nx_worker_relay_close(NX_WORKER_LAUNCH *s,char reply[64]){
  DWORD exit_code=1;
  if(!nx_worker_write_command(s,"CLOSE")||!nx_worker_read_frame(s,reply,64,TRUE)||
     (!nx_worker_line_equal(reply,"CLOSED_UNKNOWN")&&!nx_worker_line_equal(reply,"CLOSED_SETTLED_STATUS_ONLY"))||
     WaitForSingleObject(s->process,2000)!=WAIT_OBJECT_0||!GetExitCodeProcess(s->process,&exit_code)||exit_code)
    return nx_worker_launch_fail(s);
  /* Close is local cleanup. It cannot settle remote authority. */
  return nx_worker_launch_close(s);
}
static BOOL nx_worker_pipe_write(HANDLE pipe,const char *text){
  DWORD n=(DWORD)strlen(text),written=0;
  return n&&n<=1024&&WriteFile(pipe,text,n,&written,NULL)&&written==n;
}
/* Actual retained Job/root observation. An explicit retirement command
 * terminates the original contained root; no reopen by PID, no local
 * permanent-fence assertion. The independent external authority must
 * establish durable old-operation fencing before any settlement/rollback. */
static BOOL nx_worker_retire_observe(NX_WORKER_LAUNCH *s,char reply[512]){
  if(!s||s->rollback_settlement||!s->slot_taken||!nx_worker_process_live(s))return nx_worker_launch_fail(s);
  if(!TerminateJobObject(s->job,1))return nx_worker_retirement_quarantine(s);
  ULONGLONG until=GetTickCount64()+5000;
  while(active()&&GetTickCount64()<until){
    if(nx_supervisor_observe_old_job_empty(s->job,s->process,s->pid,s->creation)){
      wchar_t scope[65],nonce[65],intent[65];
      nx_worker_hex(s->launch_binding.scope,32,scope);nx_worker_hex(s->launch_binding.operation_nonce,32,nonce);
      nx_worker_hex(s->launch_binding.intent,32,intent);
      if(sprintf_s(reply,512,"OLD_JOB_EMPTY_STATUS_ONLY %u %ls %ls %ls %lu %llu\n",
          (unsigned)s->launch_role,scope,nonce,intent,(unsigned long)s->pid,(unsigned long long)s->creation)<0)
        return nx_worker_launch_fail(s);
      return nx_worker_launch_close(s);
    }
    Sleep(10);
  }
  return nx_worker_retirement_quarantine(s);
}
/* Private host-to-Python relay. These handles are retained from the actual
 * protected child launch; no named/public endpoint. The launcher continues
 * to own the worker, original Job, image and optional installer artifacts.
 * The caller owns authenticated Python image/peer provenance and isolation.
 */
static BOOL nx_worker_serve_relay(NX_WORKER_LAUNCH *s,HANDLE from_python,HANDLE to_python,HANDLE python_process){
  if(!s||!s->ready||!nx_worker_process_live(s)||from_python==to_python||
     !nx_noninheritable(from_python)||!nx_noninheritable(to_python)||
     GetFileType(from_python)!=FILE_TYPE_PIPE||GetFileType(to_python)!=FILE_TYPE_PIPE||
     !python_process||!nx_noninheritable(python_process)||WaitForSingleObject(python_process,0)!=WAIT_TIMEOUT)
    return nx_worker_launch_fail(s);
  wchar_t scope[65],nonce[65],intent[65],reg[65],descriptor[65],image[65];wchar_t release[65]=L"NONE";char hello[1024];
  nx_worker_hex(s->launch_binding.scope,32,scope);nx_worker_hex(s->launch_binding.operation_nonce,32,nonce);
  nx_worker_hex(s->launch_binding.intent,32,intent);nx_worker_hex(s->launch_registration,32,reg);
  nx_worker_hex(s->launch_descriptor,32,descriptor);nx_worker_hex(s->image.sha256,32,image);
  if(s->installer)nx_worker_hex(s->installer_intent.release_set,32,release);
  if(s->rollback_only){
    wchar_t ledger[65],archive[65],forward[65],held[65];
    nx_worker_hex(s->rollback_ledger_sha,32,ledger);nx_worker_hex(s->forward_archive_sha,32,archive);
    nx_worker_hex(s->forward_consumption,32,forward);nx_worker_hex(s->held_artifacts,32,held);
    if(s->rollback_settlement){
      wchar_t terminal[65],consumed[65],session[65];
      nx_worker_hex(s->rollback_terminal_sha,32,terminal);nx_worker_hex(s->rollback_consumption,32,consumed);
      nx_worker_hex(s->rollback_session,32,session);
      if(sprintf_s(hello,sizeof(hello),"HELD_ROLLBACK_SETTLE_STATUS_ONLY %u %ls %ls %ls %ls %ls %ls %ls %ls %ls %ls %ls %ls %ls %ls %ls %lu\n",
        (unsigned)s->launch_role,scope,nonce,intent,reg,descriptor,image,release,ledger,archive,forward,held,
        consumed,session,s->rollback_outcome==NX_ORDINARY_APPLIED?L"APPLIED":L"NO_EFFECT",terminal,(unsigned long)s->pid)<0||
        !nx_worker_pipe_write(to_python,hello))return nx_worker_launch_fail(s);
    }else if(sprintf_s(hello,sizeof(hello),"HELD_ROLLBACK_STATUS_ONLY %u %ls %ls %ls %ls %ls %ls %ls %ls %ls %ls %ls %lu\n",
      (unsigned)s->launch_role,scope,nonce,intent,reg,descriptor,image,release,ledger,archive,forward,held,(unsigned long)s->pid)<0||
      !nx_worker_pipe_write(to_python,hello))return nx_worker_launch_fail(s);
  }else if(sprintf_s(hello,sizeof(hello),"HELD_STATUS_ONLY %u %ls %ls %ls %ls %ls %ls %ls %lu\n",
       (unsigned)s->launch_role,scope,nonce,intent,reg,descriptor,image,release,(unsigned long)s->pid)<0||
     !nx_worker_pipe_write(to_python,hello))return nx_worker_launch_fail(s);
  char command[352];size_t used=0;
  while(active()&&WaitForSingleObject(python_process,0)==WAIT_TIMEOUT){
    DWORD available=0,got=0;
    if(WaitForSingleObject(s->process,0)!=WAIT_TIMEOUT||
       !PeekNamedPipe(from_python,NULL,0,NULL,&available,NULL))break;
    if(!available){Sleep(1);continue;}
    if(used>=sizeof(command)-1||!ReadFile(from_python,command+used,1,&got,NULL)||got!=1)break;
    if(command[used]=='\n'){
      command[used]=0;
      if(!strcmp(command,"RETIRE_FOR_OBSERVATION")){
        char reply[512];
        if(nx_worker_retire_observe(s,reply)&&nx_worker_pipe_write(to_python,reply))return TRUE;
        break;
      }
      if(!strcmp(command,"CLOSE")){
        char reply[64];
        if(nx_worker_relay_close(s,reply)&&nx_worker_pipe_write(to_python,reply))return TRUE;
        break;
      }
      if(!nx_worker_relay_observation(s,command)||!nx_worker_pipe_write(to_python,"MATCHED_STATUS_ONLY\n"))break;
      used=0;
    }else if((unsigned char)command[used]<32||(unsigned char)command[used]>126)break;
    else ++used;
  }
  return nx_worker_launch_fail(s);
}
#endif
