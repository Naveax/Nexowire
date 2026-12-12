/* AI07 private native producer adapter. Include after exact AI01 owner
 * header (122c0528...). Existing authenticated dispatcher calls this only
 * for its enrolled original Node receiver, never from a public RPC.
 * The delivery slot must be address-stable in that same owner composition
 * and retained on FALSE until independent reconciliation. */
#ifndef NX07_NODE_WRITER_BRIDGE_H
#define NX07_NODE_WRITER_BRIDGE_H
static BOOL nx07_capture_node_writer(NX_HOST_OWNER *o,HANDLE *delivery,
    HANDLE remote,DWORD pid,ULONGLONG creation,DWORD session,const FILE_ID_INFO *id){
  FILETIME ct,et,kt,ut;ULARGE_INTEGER born;DWORD observed_session=0;BOOL member=FALSE;
  if(!nx_host_address_live(o)||!delivery||*delivery||!remote||!id||
     !o->original_node_process||!o->original_node_job||!o->receipt_attached||
     o->phase==NX_HOST_DEFERRED||!pid||GetProcessId(o->original_node_process)!=pid||
     !GetProcessTimes(o->original_node_process,&ct,&et,&kt,&ut)||
     !ProcessIdToSessionId(pid,&observed_session)||observed_session!=session||
     !IsProcessInJob(o->original_node_process,o->original_node_job,&member)||!member||
     !nx_transfer_process_readback_live(&o->stage.read))return FALSE;
  born.LowPart=ct.dwLowDateTime;born.HighPart=ct.dwHighDateTime;
  if(born.QuadPart!=creation)return FALSE;
  /* No CLOSE_SOURCE: Node original remains live through authenticated finish. */
  if(!DuplicateHandle(o->original_node_process,remote,GetCurrentProcess(),delivery,0,FALSE,DUPLICATE_SAME_ACCESS))
    return nx_host_defer(o);
  if(!nx_host_receipt_writer_capture(o,delivery,remote,id))return nx_host_defer(o);
  return TRUE;
}
static BOOL nx07_adopt_node_writer(NX_HOST_OWNER *o,const FILE_ID_INFO *id,
    ULONGLONG extent,const BYTE bytes_sha[32]){
  if(!nx_host_address_live(o))return FALSE;
  if(!nx_host_receipt_writer_adopt(o,&o->pending_writer,id,extent,bytes_sha))
    return nx_host_defer(o);
  return TRUE;
}
#endif
