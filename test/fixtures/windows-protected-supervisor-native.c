/* Acceptance-only, no product writer, external permit or permanent proof. */
#include "../../native/windows-scheduled-v6-custody.c"
#include "../../native/windows-scheduled-v6-writer-fence.h"
#include "../../native/windows-ordinary-writer-fence-session.h"
#include "../../native/windows-ordinary-writer-r5-boundary.h"
#include "../../native/windows-ordinary-writer-r6-history.h"
#include "../../native/windows-ordinary-writer-r6-archive.h"
#include "../../native/windows-protected-supervisor.h"
#include <sddl.h>
#include <stdio.h>
static int fail(const char *why){fprintf(stderr,"NX_SUPERVISOR_NATIVE FAIL %s error=%lu\n",why,GetLastError());return 1;}
int wmain(int argc,wchar_t **argv){
  if(argc!=2)return 2;
  PSECURITY_DESCRIPTOR sd=NULL;
  if(!ConvertStringSecurityDescriptorToSecurityDescriptorW(
    L"O:BAG:BAD:P(A;;FA;;;BA)(A;;FA;;;SY)",SDDL_REVISION_1,&sd,NULL))return fail("sddl");
  SECURITY_ATTRIBUTES sa={sizeof(sa),sd,FALSE};
  HANDLE file=CreateFileW(argv[1],GENERIC_READ|GENERIC_WRITE,0,&sa,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,NULL);
  LocalFree(sd);
  if(file==INVALID_HANDLE_VALUE)return fail("file");
  const char value[]="disposable independent enrollment fixture";
  DWORD written=0;
  NX_SUPERVISOR_ENROLLED_FILE enrollment={0};
  BOOL ok=WriteFile(file,value,(DWORD)sizeof(value),&written,NULL)&&written==sizeof(value)&&FlushFileBuffers(file)&&
    GetFileInformationByHandleEx(file,FileIdInfo,&enrollment.id,sizeof(enrollment.id))&&
    nx_hash_file(file,enrollment.descriptor_sha256)&&nx_supervisor_protected_file_acl(file);
  CloseHandle(file);
  if(!ok)return fail("acl or identity");
  memset(enrollment.registration_sha256,0x55,32);
  NX_ORDINARY_BINDING b={0};memset(b.scope,0x11,32);memset(b.operation_nonce,0x22,32);memset(b.intent,0x33,32);
  for(int role=NX_SUPERVISOR_PRELOGIN_AGENT;role<=NX_SUPERVISOR_MANUAL;++role){
    NX_PROTECTED_SUPERVISOR s={0},other={0};
    if(!nx_supervisor_open_ordinary(&s,(NX_SUPERVISOR_WRITER)role,argv[1],&enrollment,&b))return fail("open");
    if(nx_supervisor_open_ordinary(&other,NX_SUPERVISOR_MANUAL,argv[1],&enrollment,&b))return fail("competing");
    if(!nx_supervisor_enrollment_live(&s.enrollment,&s.ordinary.fence.held))return fail("live");
    nx_supervisor_close(&s);
    if(s.mode!=NX_SUPERVISOR_UNKNOWN||nx_supervisor_open_ordinary(&s,(NX_SUPERVISOR_WRITER)role,argv[1],&enrollment,&b))
      return fail("sticky unknown");
  }
  puts("NX_SUPERVISOR_NATIVE six_role_shared_enrolled_ntfs_exclusion PASS");
  NX_PROTECTED_SUPERVISOR wrong={0};NX_SUPERVISOR_ENROLLED_FILE altered=enrollment;
  altered.id.FileId.Identifier[0]^=1;
  if(nx_supervisor_open_ordinary(&wrong,NX_SUPERVISOR_MANUAL,argv[1],&altered,&b))return fail("foreign id");
  puts("NX_SUPERVISOR_NATIVE foreign_enrolled_file_identity_denied PASS");
  NX_PROTECTED_SUPERVISOR rpc={0};BYTE req[32],principal[32];memset(req,0x66,32);memset(principal,0x77,32);
  if(!nx_supervisor_open_ordinary(&rpc,NX_SUPERVISOR_MANUAL,argv[1],&enrollment,&b)||
     !nx_supervisor_begin_rpc(&rpc,&b,NULL,req,principal)||
     !nx_supervisor_rpc_stage(&rpc,0,req,principal))return fail("rpc begin");
  if(nx_supervisor_rpc_stage(&rpc,0,req,principal)||rpc.mode!=NX_SUPERVISOR_UNKNOWN)
    return fail("replay");
  nx_supervisor_close(&rpc);
  puts("NX_SUPERVISOR_NATIVE supervisor_stage_replay_sticky_unknown PASS");
  NX_PROTECTED_SUPERVISOR status={0};
  if(!nx_supervisor_open_ordinary(&status,NX_SUPERVISOR_NATIVE_AGENT,argv[1],&enrollment,&b)||
     !nx_supervisor_begin_rpc(&status,&b,NULL,req,principal))return fail("status begin");
  for(DWORD i=0;i<NX_R5_STAGE_COUNT;++i)if(!nx_supervisor_rpc_stage(&status,i,req,principal))return fail("stage");
  if(!nx_supervisor_rpc_end(&status,req,principal)||status.ordinary.phase!=NX_ORDINARY_RESERVE_SENT)
    return fail("status-only");
  nx_supervisor_close(&status);
  puts("NX_SUPERVISOR_NATIVE local_complete_not_authenticated_reservation_or_effect PASS");
  if(nx_supervisor_observe_old_job_empty(NULL,GetCurrentProcess(),GetCurrentProcessId(),1))
    return fail("invalid old job");
  puts("NX_SUPERVISOR_NATIVE invalid_old_job_not_quiescence PASS");
  return 0;
}
