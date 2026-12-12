/* AI01 protected service executable and private composition root.
 * Unsigned build contains NO signer/provider and cannot activate dispatch.
 * A production binding must be compiled from an independently approved
 * signed release; this file never loads one from argv, environment or DLL.
 */
#define wmain nx_installer_review_entry_not_called
#include "windows-native-installer.c"
#undef wmain
#include "windows-recovery-precise-clock-load-custody.h"
#include "windows-protected-supervisor-worker-launch.h"
#include "windows-protected-supervisor-host-owner.h"
#include "windows-protected-supervisor-host-composition.c"
#include "windows-protected-supervisor-provider-lifetime.c"
#include "windows-protected-supervisor-receipt-dispatch.c"
#include "windows-protected-supervisor-receipt-wire.c"

/* The installer/AI03 owner must supply both functions in the same native
 * service composition, not through a public transport or user-controlled
 * plugin. This unsigned candidate intentionally contains no provider.
 */
#ifdef NX_HOST_SIGNED_PROVIDER_HEADER
#include NX_HOST_SIGNED_PROVIDER_HEADER
#else
static BOOL nx_host_provision_bootstrap(NX_HOST_PRESTART_ENROLLMENT *e,
    const NX_HOST_AUTHORITY_V1 **authority,void **opaque){
  (void)e;(void)authority;(void)opaque;
  return FALSE;
}
static BOOL nx_host_provision_dispatch(NX_HOST_OWNER *owner){
  (void)owner;return FALSE;
}
static BOOL nx_host_provision_reconcile(NX_HOST_OWNER *owner){
  (void)owner;return FALSE;
}
#endif

#ifndef NX_HOST_UNIT_TEST
static SERVICE_STATUS_HANDLE nx_host_scm_handle=NULL;
static SERVICE_STATUS nx_host_scm_status={0};
static BOOL nx_host_report(DWORD state,DWORD win32,DWORD specific){
  if(!nx_host_scm_handle)return FALSE;
  nx_host_scm_status.dwServiceType=SERVICE_WIN32_OWN_PROCESS;
  nx_host_scm_status.dwCurrentState=state;
  nx_host_scm_status.dwControlsAccepted=0; /* no unauthenticated STOP grant */
  nx_host_scm_status.dwWin32ExitCode=win32;
  nx_host_scm_status.dwServiceSpecificExitCode=specific;
  nx_host_scm_status.dwCheckPoint=0;
  nx_host_scm_status.dwWaitHint=state==SERVICE_START_PENDING?5000:0;
  return SetServiceStatus(nx_host_scm_handle,&nx_host_scm_status);
}
static DWORD WINAPI nx_host_control(DWORD code,DWORD event,void *data,void *context){
  (void)event;(void)data;(void)context;
  /* Ordinary SCM STOP is not an independent terminal authority. */
  return code==SERVICE_CONTROL_INTERROGATE?NO_ERROR:ERROR_CALL_NOT_IMPLEMENTED;
}
static void WINAPI nx_host_service_main(DWORD argc,LPWSTR *argv){
  (void)argc;(void)argv;
  nx_host_scm_handle=RegisterServiceCtrlHandlerExW(
    L"NexowireProtectedSupervisor",nx_host_control,NULL);
  if(!nx_host_scm_handle)return;
  if(!nx_host_report(SERVICE_START_PENDING,NO_ERROR,0))return;
  NX_HOST_PRESTART_ENROLLMENT enrollment={0};
  const NX_HOST_AUTHORITY_V1 *authority=NULL;
  void *authority_context=NULL;
  /* This is the ONLY bootstrap site, before any worker or Node dispatch.
   * No signer/provisioner means a stopped, non-authorizing service. */
  NX_HOST_PROVIDER_LIFETIME provider={0};
  if(!nx_host_provision_bootstrap(&enrollment,&authority,&authority_context)||
     !nx_host_provider_lifetime_bind(&provider,authority,authority_context)){
    nx_host_report(SERVICE_STOPPED,ERROR_SERVICE_SPECIFIC_ERROR,0x4e580101u);
    return;
  }
  deadline=GetTickCount64()+NX_NATIVE_GATE_MS;
  if(!nx_host_report(SERVICE_RUNNING,NO_ERROR,0))return;
  NX_HOST_OWNER *owner=nx_host_owner_create();
  if(!owner){
    nx_host_report(SERVICE_STOPPED,ERROR_NOT_ENOUGH_MEMORY,0);return;
  }
  BOOL admitted=nx_host_provider_lifetime_prestart(&provider,owner,&enrollment);
  if(!admitted){
    if(nx_host_owner_cancel_unarmed(&owner)){
      nx_host_report(SERVICE_STOPPED,ERROR_SERVICE_SPECIFIC_ERROR,0x4e580102u);
      return;
    }
    /* Retained ambiguous custody must never be destroyed on failure. */
    nx_host_defer(owner);
  }else if(!nx_host_provider_lifetime_owner(&provider,owner)||!nx_host_provision_dispatch(owner)||
           !nx_host_provider_lifetime_owner(&provider,owner)){
    nx_host_defer(owner);
  }
  /* No silent free or service restart for ambiguous originals. The exact
   * independent provider must reconcile/retire the original operation.
   * A terminal owner may be released; a deferred owner remains resident.
   */
  for(;;){
    if(owner->phase==NX_HOST_TERMINAL&&!nx_host_composition_release_ready(owner))
      nx_host_defer(owner);
    if(!nx_host_provider_lifetime_owner(&provider,owner))nx_host_defer(owner);
    else if(owner->phase==NX_HOST_TERMINAL&&
       nx_host_composition_release_ready(owner)&&nx_host_owner_release_terminal(&owner))break;
    else if(owner->phase!=NX_HOST_TERMINAL){
      (void)nx_host_provision_reconcile(owner);
      if(!nx_host_provider_lifetime_owner(&provider,owner))nx_host_defer(owner);
    }
    Sleep(250);
  }
  nx_host_report(SERVICE_STOPPED,NO_ERROR,0);
}
int wmain(int argc,wchar_t **argv){
  /* This EXE is only an SCM service. Never a public CLI dispatcher. */
  if(argc!=1||!argv||!argv[0])return 64;
  SERVICE_TABLE_ENTRYW services[2]={
    {L"NexowireProtectedSupervisor",nx_host_service_main},{NULL,NULL}};
  return StartServiceCtrlDispatcherW(services)?0:65;
}
#endif
