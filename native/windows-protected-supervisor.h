/* Native protected supervisor composition, no production authority issuer.
 * Include accepted custody.c, writer-fence.h, ordinary session, R5 guard,
 * R6 history and archive in this order before this file. Private state in
 * the protected supervisor only; no user IPC accepts a path/role/receipt
 * as enrollment or grants an effect. The independent provider is mandatory.
 */
#ifndef NEXOWIRE_WINDOWS_PROTECTED_SUPERVISOR_H
#define NEXOWIRE_WINDOWS_PROTECTED_SUPERVISOR_H
#include <aclapi.h>
typedef enum NX_SUPERVISOR_WRITER {
  NX_SUPERVISOR_PRELOGIN_AGENT=1,NX_SUPERVISOR_SYSTEM_HUB,
  NX_SUPERVISOR_NATIVE_AGENT,NX_SUPERVISOR_SCHEDULER_FORWARD,
  NX_SUPERVISOR_SCHEDULER_RELEASE,NX_SUPERVISOR_MANUAL
} NX_SUPERVISOR_WRITER;
typedef enum NX_SUPERVISOR_MODE {
  NX_SUPERVISOR_EMPTY=0,NX_SUPERVISOR_ORDINARY,NX_SUPERVISOR_HISTORICAL,
  NX_SUPERVISOR_UNKNOWN,NX_SUPERVISOR_CLOSED
} NX_SUPERVISOR_MODE;
typedef struct NX_SUPERVISOR_ENROLLED_FILE {
  FILE_ID_INFO id;
  BYTE descriptor_sha256[32];
  BYTE registration_sha256[32];
} NX_SUPERVISOR_ENROLLED_FILE;
typedef struct NX_PROTECTED_SUPERVISOR {
  NX_SUPERVISOR_MODE mode;
  NX_SUPERVISOR_WRITER role;
  NX_SUPERVISOR_ENROLLED_FILE enrollment;
  NX_ORDINARY_SESSION ordinary;
  NX_R5_WRITER_BOUNDARY r5;
  NX_R6_HISTORY_ARCHIVE history;
} NX_PROTECTED_SUPERVISOR;
static BOOL nx_supervisor_role_valid(NX_SUPERVISOR_WRITER role){
  return role>=NX_SUPERVISOR_PRELOGIN_AGENT&&role<=NX_SUPERVISOR_MANUAL;
}
static BOOL nx_supervisor_trusted_sid(PSID sid){
  return sid&&IsValidSid(sid)&&(IsWellKnownSid(sid,WinLocalSystemSid)||
    IsWellKnownSid(sid,WinBuiltinAdministratorsSid));
}
/* Actual descriptor ACL readback from the held handle, not a path or
 * boolean. Strict policy for protected file: no non-admin write grants,
 * no unsupported DACL ACEs, no null DACL. Does NOT prove signer provenance,
 * ancestor enrollment or independence from equal-HIGH/admin/restore actors. */
static BOOL nx_supervisor_protected_file_acl(HANDLE h){
  PSECURITY_DESCRIPTOR sd=NULL;PSID owner=NULL;PACL dacl=NULL;
  if(!h||h==INVALID_HANDLE_VALUE)return FALSE;
  DWORD rc=GetSecurityInfo(h,SE_FILE_OBJECT,OWNER_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION,
    &owner,NULL,&dacl,NULL,&sd);
  BOOL ok=FALSE;
  if(rc!=ERROR_SUCCESS||!sd||!IsValidSecurityDescriptor(sd)||
     !nx_supervisor_trusted_sid(owner)||!dacl||!IsValidAcl(dacl))goto done;
  SECURITY_DESCRIPTOR_CONTROL control=0;DWORD revision=0;
  if(!GetSecurityDescriptorControl(sd,&control,&revision)||!(control&SE_DACL_PROTECTED))goto done;
  const DWORD writes=FILE_WRITE_DATA|FILE_APPEND_DATA|FILE_WRITE_EA|FILE_WRITE_ATTRIBUTES|
    FILE_DELETE_CHILD|DELETE|WRITE_DAC|WRITE_OWNER|GENERIC_WRITE|GENERIC_ALL;
  for(DWORD i=0;i<dacl->AceCount;++i){
    void *raw=NULL;
    if(!GetAce(dacl,i,&raw)||!raw)goto done;
    ACE_HEADER *head=(ACE_HEADER*)raw;
    if(head->AceType!=ACCESS_ALLOWED_ACE_TYPE&&head->AceType!=ACCESS_DENIED_ACE_TYPE)goto done;
    if(head->AceSize<sizeof(ACCESS_ALLOWED_ACE))goto done;
    ACCESS_ALLOWED_ACE *ace=(ACCESS_ALLOWED_ACE*)raw;
    PSID sid=(PSID)&ace->SidStart;
    const DWORD sidBytes=(DWORD)head->AceSize-(DWORD)FIELD_OFFSET(ACCESS_ALLOWED_ACE,SidStart);
    if(!IsValidSid(sid)||GetLengthSid(sid)>sidBytes)goto done;
    if(head->AceType==ACCESS_ALLOWED_ACE_TYPE&&(ace->Mask&writes)&&!nx_supervisor_trusted_sid(sid))goto done;
  }
  ok=TRUE;
done:
  if(sd)LocalFree(sd);
  return ok;
}
static BOOL nx_supervisor_fail(NX_PROTECTED_SUPERVISOR *s){
  if(s){
    s->mode=NX_SUPERVISOR_UNKNOWN;
    if(s->ordinary.phase!=NX_ORDINARY_EMPTY)nx_r5_unknown(&s->r5,&s->ordinary);
    if(s->history.history.phase!=NX_R6_HISTORY_EMPTY)nx_r6_archive_fail(&s->history);
  }
  return FALSE;
}
static BOOL nx_supervisor_enrollment_valid(const NX_SUPERVISOR_ENROLLED_FILE *e){
  return e&&nx_ordinary_nonzero(e->descriptor_sha256)&&nx_ordinary_nonzero(e->registration_sha256);
}
static BOOL nx_supervisor_enrollment_live(const NX_SUPERVISOR_ENROLLED_FILE *e,const NX_HELD_FILE *f){
  return e&&f&&nx_r6_archive_same_id(&e->id,&f->id)&&
    !memcmp(e->descriptor_sha256,f->sha256,32)&&nx_v6_recheck_file(f)&&
    nx_supervisor_protected_file_acl(f->file);
}
static void nx_supervisor_close(NX_PROTECTED_SUPERVISOR *s){
  if(!s)return;
  BOOL complete=s->mode==NX_SUPERVISOR_ORDINARY&&s->ordinary.phase==NX_ORDINARY_SETTLED;
  if(s->ordinary.phase!=NX_ORDINARY_EMPTY)nx_ordinary_close(&s->ordinary);
  if(s->history.history.phase!=NX_R6_HISTORY_EMPTY)nx_r6_archive_close(&s->history);
  // Closure is local cleanup only; unresolved authority records are retained.
  s->mode=complete?NX_SUPERVISOR_CLOSED:NX_SUPERVISOR_UNKNOWN;
}
static BOOL nx_supervisor_open_ordinary(NX_PROTECTED_SUPERVISOR *s,NX_SUPERVISOR_WRITER role,
    const wchar_t *path,const NX_SUPERVISOR_ENROLLED_FILE *e,const NX_ORDINARY_BINDING *b){
  if(!s||s->mode!=NX_SUPERVISOR_EMPTY||!nx_supervisor_role_valid(role)||
    !nx_supervisor_enrollment_valid(e))return nx_supervisor_fail(s);
  s->role=role;s->enrollment=*e;
  if(!nx_ordinary_begin(&s->ordinary,path,e->descriptor_sha256,&e->id,b)||
    !nx_supervisor_enrollment_live(e,&s->ordinary.fence.held)){
    nx_supervisor_fail(s);nx_supervisor_close(s);return FALSE;
  }
  s->mode=NX_SUPERVISOR_ORDINARY;return TRUE;
}
/* Native observation of the exact authenticated reserve/settle request.
 * A protected transport must subsequently verify the response signature and
 * independent effect admission. No transport or effect callback is exposed. */
static BOOL nx_supervisor_begin_rpc(NX_PROTECTED_SUPERVISOR *s,const NX_ORDINARY_BINDING *b,
    const NX_ORDINARY_TERMINAL *t,const BYTE request[32],const BYTE principal[32]){
  if(!s||s->mode!=NX_SUPERVISOR_ORDINARY||
     !nx_supervisor_enrollment_live(&s->enrollment,&s->ordinary.fence.held)||
     !nx_ordinary_sent(&s->ordinary,b,t)||!nx_r5_begin(&s->r5,&s->ordinary,request,principal))
    return nx_supervisor_fail(s);
  return TRUE;
}
static BOOL nx_supervisor_rpc_stage(NX_PROTECTED_SUPERVISOR *s,DWORD stage,
    const BYTE request[32],const BYTE principal[32]){
  if(!s||s->mode!=NX_SUPERVISOR_ORDINARY||
     !nx_supervisor_enrollment_live(&s->enrollment,&s->ordinary.fence.held)||
     !nx_r5_assert(&s->r5,&s->ordinary,stage,request,principal))return nx_supervisor_fail(s);
  return TRUE;
}
static BOOL nx_supervisor_rpc_end(NX_PROTECTED_SUPERVISOR *s,const BYTE request[32],const BYTE principal[32]){
  if(!s||s->mode!=NX_SUPERVISOR_ORDINARY||
     !nx_supervisor_enrollment_live(&s->enrollment,&s->ordinary.fence.held)||
     !nx_r5_end(&s->r5,&s->ordinary,request,principal))return nx_supervisor_fail(s);
  return TRUE; /* completed local observation, NOT verified receipt */
}
static BOOL nx_supervisor_open_history(NX_PROTECTED_SUPERVISOR *s,NX_SUPERVISOR_WRITER role,
    const wchar_t *descriptor,const NX_SUPERVISOR_ENROLLED_FILE *e,
    const wchar_t *archive,const FILE_ID_INFO *archive_id,const NX_R6_HISTORY_BINDING *b){
  if(!s||s->mode!=NX_SUPERVISOR_EMPTY||!nx_supervisor_role_valid(role)||!nx_supervisor_enrollment_valid(e)||
     !b||memcmp(e->registration_sha256,b->registration,32))return nx_supervisor_fail(s);
  s->role=role;s->enrollment=*e;
  if(!nx_r6_archive_begin(&s->history,descriptor,e->descriptor_sha256,&e->id,archive,archive_id,b)||
     !nx_supervisor_enrollment_live(e,&s->history.history.fence.held)||
     !nx_supervisor_protected_file_acl(s->history.archive.file)){
    nx_supervisor_fail(s);nx_supervisor_close(s);return FALSE;
  }
  s->mode=NX_SUPERVISOR_HISTORICAL;return TRUE;
}
static BOOL nx_supervisor_history_stage(NX_PROTECTED_SUPERVISOR *s,DWORD stage,const NX_R6_HISTORY_BINDING *b){
  if(!s||s->mode!=NX_SUPERVISOR_HISTORICAL||
     !nx_supervisor_enrollment_live(&s->enrollment,&s->history.history.fence.held)||
     !nx_supervisor_protected_file_acl(s->history.archive.file)||
     !nx_r6_archive_assert(&s->history,stage,b))return nx_supervisor_fail(s);
  return TRUE;
}
static BOOL nx_supervisor_history_end(NX_PROTECTED_SUPERVISOR *s,const NX_R6_HISTORY_BINDING *b){
  if(!s||s->mode!=NX_SUPERVISOR_HISTORICAL||
     !nx_supervisor_enrollment_live(&s->enrollment,&s->history.history.fence.held)||
     !nx_supervisor_protected_file_acl(s->history.archive.file)||
     !nx_r6_archive_end(&s->history,b))return nx_supervisor_fail(s);
  return TRUE; /* not a permanent old-operation fence or settlement permit */
}
/* Supporting native observer only. Caller supplies handles held from the
 * original protected Job, not reopened PIDs or marker text. The original
 * process must be signaled and the actual Job empty with no breakaway.
 * A later process could still issue an effect until an independent durable
 * authority permanently fences the old operation; never issue that proof. */
static BOOL nx_supervisor_observe_old_job_empty(HANDLE job,HANDLE root,DWORD pid,ULONGLONG creation){
  FILETIME c={0},e={0},k={0},u={0};
  JOBOBJECT_BASIC_ACCOUNTING_INFORMATION a={0};
  JOBOBJECT_EXTENDED_LIMIT_INFORMATION l={0};
  BOOL inside=FALSE;
  if(!job||!root||!pid||!creation||!nx_noninheritable(job)||!nx_noninheritable(root)||
     GetProcessId(root)!=pid||!GetProcessTimes(root,&c,&e,&k,&u)||
     (((ULONGLONG)c.dwHighDateTime<<32)|c.dwLowDateTime)!=creation||
     WaitForSingleObject(root,0)!=WAIT_OBJECT_0||
     !IsProcessInJob(root,job,&inside)||!inside||
     !QueryInformationJobObject(job,JobObjectBasicAccountingInformation,&a,sizeof(a),NULL)||
     !QueryInformationJobObject(job,JobObjectExtendedLimitInformation,&l,sizeof(l),NULL))return FALSE;
  DWORD flags=l.BasicLimitInformation.LimitFlags;
  return a.ActiveProcesses==0&&(flags&JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE)&&
    !(flags&(JOB_OBJECT_LIMIT_BREAKAWAY_OK|JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK));
}
#endif
