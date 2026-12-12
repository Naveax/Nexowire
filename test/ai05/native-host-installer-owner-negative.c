/* Actual host composition compiled into a disposable negative-only test.
 * No native stage creation, SCM registration, signer or provider mock. */
#define NX_HOST_UNIT_TEST
#include "../../native/windows-protected-supervisor-host.c"
int wmain(void){
  NX_HOST_OWNER *o=nx_host_owner_create();
  if(!o)return 1;
  if(nx_host_installer_signed_composition_present()||
     nx_host_installer_stage_begin(o,NULL,NULL,NULL)||
     nx_host_installer_stage_child(o,0,NULL,0,NULL)||
     nx_host_installer_stage_retire(o,NULL))return 2;
  puts("NX_AI05_UNSIGNED_HOST_INSTALLER_STAGE_DENIED");
  /* Exercise the actual enclosing owner's lifetime predicate. This armed
   * fixture flag is not a creation or terminal proof. */
  o->installer_stage_parent.armed=TRUE;
  if(nx_host_owner_cancel_unarmed(&o)||!o||!o->installer_stage_parent.armed)return 3;
  puts("NX_AI05_HOST_ARMED_STAGE_NOT_FREED");
  o->installer_stage_parent.armed=FALSE;
  if(!nx_host_owner_cancel_unarmed(&o)||o)return 4;
  puts("NX_AI05_HOST_UNARMED_FIXTURE_RELEASED");
  return 0;
}
