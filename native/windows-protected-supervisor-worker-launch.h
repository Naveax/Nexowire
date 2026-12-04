/* Protected native host integration. Include after exact AI05 trusted_signature
 * and AI02 clock load custody. Only independently authenticated enrollment
 * may supply pins. No public CLI, generic executable selection or effect.
 */
#ifndef NX_PROTECTED_SUPERVISOR_WORKER_LAUNCH_H
#define NX_PROTECTED_SUPERVISOR_WORKER_LAUNCH_H
typedef struct NX_WORKER_IMAGE_ENROLLMENT {
  FILE_ID_INFO image_id,parent_id;
  publisher_pin publisher;
} NX_WORKER_IMAGE_ENROLLMENT;
typedef struct NX_WORKER_LAUNCH {
  NX_HELD_FILE image;
  HANDLE parent_acl,job,process;
  NX_PRIVATE_CHANNEL input,output,errors;
  FILE_ID_INFO parent_id;
  wchar_t path[PATH_CAP];
  DWORD pid;
  ULONGLONG creation;
  BOOL started,unknown,signature_verified;
  NX_INSTALLER_RELEASE_CUSTODY *installer;
  NX_INSTALLER_ORIGINAL_INTENT installer_intent;
  NX_ORDINARY_BINDING installer_binding;
} NX_WORKER_LAUNCH;
static void nx_worker_launch_close(NX_WORKER_LAUNCH *s){
  if(!s)return;
  if(s->job){TerminateJobObject(s->job,1);CloseHandle(s->job);s->job=NULL;}
  if(s->process){WaitForSingleObject(s->process,2000);CloseHandle(s->process);s->process=NULL;}
  nx_v6_close_channel(&s->input);nx_v6_close_channel(&s->output);nx_v6_close_channel(&s->errors);
  if(s->parent_acl&&s->parent_acl!=INVALID_HANDLE_VALUE)CloseHandle(s->parent_acl);
  s->parent_acl=NULL;nx_v6_close_file(&s->image);s->unknown=TRUE;s->signature_verified=FALSE;
  if(s->installer)nx_installer_release_fail(s->installer);
}
static BOOL nx_worker_launch_fail(NX_WORKER_LAUNCH *s){nx_worker_launch_close(s);return FALSE;}
static void nx_worker_hex(const BYTE *b,size_t n,wchar_t *out){
  static const wchar_t digits[]=L"0123456789abcdef";
  for(size_t i=0;i<n;++i){out[2*i]=digits[b[i]>>4];out[2*i+1]=digits[b[i]&15];}out[2*n]=0;
}
static BOOL nx_worker_image_live(NX_WORKER_LAUNCH *s){
  return s&&!s->unknown&&active()&&nx_v6_recheck_file(&s->image)&&
    s->image.ancestor_count&&nx_clock_same_id(s->parent_acl,&s->parent_id)&&
    nx_clock_same_id(s->image.ancestors[s->image.ancestor_count-1],&s->parent_id)&&
    nx_supervisor_protected_file_acl(s->image.file)&&nx_supervisor_protected_file_acl(s->parent_acl);
}
static BOOL nx_worker_hold_signed_image(NX_WORKER_LAUNCH *s,const wchar_t *path,
    const NX_WORKER_IMAGE_ENROLLMENT *e){
  if(!s||s->unknown||s->image.file||!e||!active()||!valid_pin(e->publisher)||!plain_path(path))return nx_worker_launch_fail(s);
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
static BOOL nx_worker_installer_live(NX_WORKER_LAUNCH *s){
  if(!s||s->unknown)return FALSE;
  if(!s->installer)return TRUE;
  return nx_installer_release_live(s->installer,!active())&&
    nx_installer_original_match(s->installer,&s->installer_intent,
      s->installer_binding.operation_nonce,s->installer_binding.intent);
}
static BOOL nx_worker_attach_installer(NX_WORKER_LAUNCH *s,
    NX_INSTALLER_RELEASE_CUSTODY *c,const NX_INSTALLER_ORIGINAL_INTENT *intent,
    const NX_ORDINARY_BINDING *binding){
  if(!s||s->started||s->unknown||s->installer||!c||!intent||!binding||
     !nx_installer_release_live(c,!active())||
     !nx_ordinary_nonzero(binding->scope)||
     !nx_installer_original_match(c,intent,binding->operation_nonce,binding->intent))
    return nx_worker_launch_fail(s);
  s->installer=c;s->installer_intent=*intent;s->installer_binding=*binding;
  return TRUE;
}
static BOOL nx_worker_process_live(NX_WORKER_LAUNCH *s){
  wchar_t image[PATH_CAP];DWORD length=PATH_CAP;FILETIME c={0},e={0},k={0},u={0};
  BOOL inside=FALSE;JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits={0};
  if(!s||!s->signature_verified||!s->process||!s->job||!nx_worker_image_live(s)||!nx_worker_installer_live(s)||GetProcessId(s->process)!=s->pid||
     !nx_noninheritable(s->process)||!nx_noninheritable(s->job)||WaitForSingleObject(s->process,0)!=WAIT_TIMEOUT||
     !QueryFullProcessImageNameW(s->process,0,image,&length)||_wcsicmp(image,s->path)||
     !GetProcessTimes(s->process,&c,&e,&k,&u)||(((ULONGLONG)c.dwHighDateTime<<32)|c.dwLowDateTime)!=s->creation||
     !IsProcessInJob(s->process,s->job,&inside)||!inside||
     !QueryInformationJobObject(s->job,JobObjectExtendedLimitInformation,&limits,sizeof(limits),NULL))return FALSE;
  DWORD flags=limits.BasicLimitInformation.LimitFlags;
  return (flags&JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE)&&!(flags&(JOB_OBJECT_LIMIT_BREAKAWAY_OK|JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK));
}
/* Private fixed worker launch; both command builders are closed schemas.
 * Job containment is not evidence of permanent quiescence. */
static BOOL nx_worker_start_fixed(NX_WORKER_LAUNCH *s,wchar_t *command){
  if(!s||!s->signature_verified||s->started||!nx_worker_image_live(s))return nx_worker_launch_fail(s);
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
  InitializeProcThreadAttributeList(NULL,1,0,&bytes);if(!bytes)goto done;
  list=HeapAlloc(GetProcessHeap(),0,bytes);if(!list)goto done;
  if(!InitializeProcThreadAttributeList(list,1,0,&bytes))goto done;
  attrs=TRUE;
  if(!UpdateProcThreadAttribute(list,0,PROC_THREAD_ATTRIBUTE_HANDLE_LIST,inherit,sizeof(inherit),NULL,NULL))goto done;
  s->job=CreateJobObjectW(NULL,NULL);if(!s->job)goto done;
  limits.BasicLimitInformation.LimitFlags=JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
  if(!SetInformationJobObject(s->job,JobObjectExtendedLimitInformation,&limits,sizeof(limits)))goto done;
  si.StartupInfo.cb=sizeof(si);si.StartupInfo.dwFlags=STARTF_USESTDHANDLES;
  si.StartupInfo.hStdInput=inherit[0];si.StartupInfo.hStdOutput=inherit[1];si.StartupInfo.hStdError=inherit[2];si.lpAttributeList=list;
  if(!CreateProcessW(s->path,command,NULL,NULL,TRUE,CREATE_SUSPENDED|CREATE_NO_WINDOW|
       CREATE_UNICODE_ENVIRONMENT|EXTENDED_STARTUPINFO_PRESENT,env,system,&si.StartupInfo,&pi))goto done;
  s->process=pi.hProcess;s->pid=pi.dwProcessId;
  FILETIME c={0},x={0},k={0},u={0};
  if(!GetProcessTimes(s->process,&c,&x,&k,&u))goto done;
  s->creation=((ULONGLONG)c.dwHighDateTime<<32)|c.dwLowDateTime;
  if(!AssignProcessToJobObject(s->job,s->process)||!nx_worker_process_live(s))goto done;
  CloseHandle(s->input.read_end);s->input.read_end=NULL;
  CloseHandle(s->output.write_end);s->output.write_end=NULL;
  CloseHandle(s->errors.write_end);s->errors.write_end=NULL;
  if(ResumeThread(pi.hThread)!=1||!nx_worker_process_live(s))goto done;
  s->started=TRUE;ok=TRUE;
done:
  if(!ok&&pi.hProcess)TerminateProcess(pi.hProcess,1);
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
  if(swprintf_s(command,sizeof(command)/sizeof(command[0]),L"\"%ls\" --ordinary %u \"%ls\" %ls %016llx %ls %ls %ls %ls %ls",
    s->path,(unsigned)role,descriptor,sha,(unsigned long long)e->id.VolumeSerialNumber,fid,reg,scope,nonce,intent)<0)
    return nx_worker_launch_fail(s);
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
  return nx_worker_start_fixed(s,command);
}
/* A protected host can relay a single worker observation over the actual
 * inherited pipes. Every command and reply is bracketed by the original
 * image/Job/installer custody checks. No public IPC or effect execution.
 * The caller is serialized and must authenticate external receipts first.
 */
static BOOL nx_worker_relay_observation(NX_WORKER_LAUNCH *s,const char *command){
  if(!s||!command||!s->started||!nx_worker_process_live(s))return nx_worker_launch_fail(s);
  size_t n=strlen(command);
  if(!n||n>350||strchr(command,'\n')||strchr(command,'\r')||!strcmp(command,"CLOSE"))
    return nx_worker_launch_fail(s);
  char frame[352],reply[64];DWORD sent=0,got=0,available=0;
  memcpy(frame,command,n);frame[n++]='\n';
  if(!nx_noninheritable(s->input.write_end)||!nx_noninheritable(s->output.read_end)||
     !WriteFile(s->input.write_end,frame,(DWORD)n,&sent,NULL)||sent!=(DWORD)n)
    return nx_worker_launch_fail(s);
  ULONGLONG until=GetTickCount64()+2000;
  size_t used=0;
  while(GetTickCount64()<until&&active()){
    if(!nx_worker_process_live(s)||!PeekNamedPipe(s->output.read_end,NULL,0,NULL,&available,NULL))
      return nx_worker_launch_fail(s);
    if(!available){Sleep(1);continue;}
    if(used>=sizeof(reply)-1||!ReadFile(s->output.read_end,reply+used,1,&got,NULL)||got!=1)
      return nx_worker_launch_fail(s);
    if(reply[used++]=='\n'){
      reply[used]=0;
      if(strcmp(reply,"MATCHED_STATUS_ONLY\n")&&strcmp(reply,"MATCHED_STATUS_ONLY\r\n"))
        return nx_worker_launch_fail(s);
      if(!nx_worker_process_live(s))return nx_worker_launch_fail(s);
      return TRUE;
    }
  }
  return nx_worker_launch_fail(s);
}
#endif
