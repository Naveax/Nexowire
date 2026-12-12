/* AI05 V8 disposable MSVC fixture. Pure read-only predicates only.
 * No ProgramData, signer, mock authority, stage create, SCM, or real effects. */
#define wmain nx_ai05_unused_installer_main
#include "../../native/windows-native-installer.c"
#undef wmain
#pragma warning(push)
#pragma warning(disable:4505)
#include "../../native/windows-installer-stage-create.h"
#pragma warning(pop)
int wmain(void){
  BYTE payload[4]={0x10u,0x20u,0x30u,0x40u},digest[32]={0},wrong[32]={0};
  NX_STAGE_CREATE_OWNER c={0};
  FILE_ID_INFO id={0};
  HANDLE offered=GetCurrentProcess(),old=offered;
  if(!nx_installer_sha256(payload,(DWORD)sizeof(payload),digest)||
     !nx_stage_child_payload_live(0u,payload,(DWORD)sizeof(payload),digest)||
     !nx_stage_child_payload_live(3u,payload,(DWORD)sizeof(payload),digest))return 2;
  puts("NX_AI05_PAYLOAD_MATCH_NO_EFFECT");
  memcpy(wrong,digest,sizeof(wrong));wrong[0]^=0x80u;
  if(nx_stage_child_payload_live(0u,payload,(DWORD)sizeof(payload),wrong)||
     nx_stage_child_payload_live(0u,NULL,4u,digest)||
     nx_stage_child_payload_live(0u,payload,0u,digest)||
     nx_stage_child_payload_live(0u,payload,1048577u,digest)||
     nx_stage_child_payload_live(NX_STAGE_CHILDREN,payload,4u,digest))return 3;
  puts("NX_AI05_PAYLOAD_INVALID_DENIED_BEFORE_EFFECT");
  if(!nx_stage_child_payload_live(4u,NULL,0u,NULL)||
     nx_stage_child_payload_live(4u,payload,4u,digest)||
     nx_stage_child_payload_live(4u,NULL,0u,digest)||
     nx_stage_child_payload_live(4u,payload,0u,NULL))return 4;
  puts("NX_AI05_DIRECTORY_SHAPE_NO_EFFECT");
  if(!nx_stage_create_owner_unarmed_empty(&c)||
     nx_stage_create_owner_released(&c))return 5;
  puts("NX_AI05_OWNER_EMPTY_POSITIVE");
  c.parent=offered;
  if(nx_stage_create_owner_unarmed_empty(&c))return 6;
  c.parent=NULL;c.parent_guard=offered;
  if(nx_stage_create_owner_unarmed_empty(&c))return 7;
  c.parent_guard=NULL;c.ancestor=offered;
  if(nx_stage_create_owner_unarmed_empty(&c))return 8;
  c.ancestor=NULL;c.ancestor_guard=offered;
  if(nx_stage_create_owner_unarmed_empty(&c))return 9;
  c.ancestor_guard=NULL;c.armed=TRUE;
  if(nx_stage_create_owner_unarmed_empty(&c))return 10;
  c.armed=FALSE;c.closed=TRUE;
  if(nx_stage_create_owner_unarmed_empty(&c)||nx_stage_create_owner_released(&c))return 11;
  c.closed=FALSE;c.failed=TRUE;
  if(nx_stage_create_owner_unarmed_empty(&c))return 12;
  c.failed=FALSE;c.provider=&c;
  if(nx_stage_create_owner_unarmed_empty(&c))return 13;
  c.provider=NULL;
  puts("NX_AI05_ORIGINAL_AND_GUARD_CUSTODY_DENIES_FREE");
  if(nx_stage_parent_take(&c,&offered,&id)||offered!=old||c.armed||
     nx_stage_precreate_live(&c,NX_STAGE_CHILDREN,0u,NULL)||
     !nx_stage_create_owner_unarmed_empty(&c))return 14;
  puts("NX_AI05_LEGACY_PARENT_AND_ABSENT_PROVIDER_DENIED");
  return 0;
}
