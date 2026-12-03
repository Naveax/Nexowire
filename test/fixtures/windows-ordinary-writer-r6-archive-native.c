/* Acceptance-only adapter. DROP_ARCHIVE is a negative fault injection and
 * must never be exposed in any protected production protocol. */
#define wmain nx_previous_history_fixture_main
#include "windows-ordinary-writer-r6-history-native.c"
#undef wmain
#include "../../native/windows-ordinary-writer-r6-archive.h"
int wmain(int argc,wchar_t **argv){
  if(argc<2||wcscmp(argv[1],L"--historical-archive"))
    return nx_previous_history_fixture_main(argc,argv);
  if(argc!=19)return 6;
  BYTE sha[32]={0};FILE_ID_INFO id={0},aid={0};
  NX_R6_HISTORY_BINDING b={0};NX_R6_HISTORY_ARCHIVE a={0};
  if(!decode(argv[3],sha,32)||!volume(argv[4],&id.VolumeSerialNumber)||
     !decode(argv[5],id.FileId.Identifier,16)||!decode(argv[6],b.scope,32)||
     !decode(argv[7],b.operation_nonce,32)||!decode(argv[8],b.intent,32)||
     !decode(argv[9],b.reservation,32)||!decode(argv[10],b.file_identity,32)||
     !decode(argv[11],b.terminal_archive,32)||!decode(argv[12],b.registration,32)||
     !decode(argv[13],b.request,32)||!decode(argv[14],b.principal,32)||
     !volume(argv[17],&aid.VolumeSerialNumber)||!decode(argv[18],aid.FileId.Identifier,16))return 7;
  if(!wcscmp(argv[15],L"NO_EFFECT"))b.outcome=1;
  else if(!wcscmp(argv[15],L"APPLIED"))b.outcome=2;
  else return 7;
  if(!nx_r6_archive_begin(&a,argv[2],sha,&id,argv[16],&aid,&b)){
    reply("DENIED_UNKNOWN");return 8;
  }
  reply("HELD_STATUS_ONLY");
  wchar_t line[256],op[16],req[65],principal[65],extra[2];
  while(fgetws(line,256,stdin)){
    if(!wcscmp(line,L"CLOSE\n")){
      BOOL complete=a.history.phase==NX_R6_HISTORY_COMPLETE;
      nx_r6_archive_close(&a);reply(complete?"OS_CLOSED_STATUS_ONLY":"OS_CLOSED_UNKNOWN");return 0;
    }
    if(!wcscmp(line,L"DROP_ARCHIVE\n")){
      nx_v6_close_file(&a.archive);reply("ARCHIVE_DROPPED");continue;
    }
    NX_R6_HISTORY_BINDING check=b;DWORD stage=0;BOOL ok=FALSE;
    int n=swscanf_s(line,L"%15ls %lu %64ls %64ls %1ls",op,(unsigned)16,&stage,
      req,(unsigned)65,principal,(unsigned)65,extra,(unsigned)2);
    if(wcschr(line,L'\n')&&n==4&&decode(req,check.request,32)&&decode(principal,check.principal,32)){
      if(!wcscmp(op,L"STEP"))ok=nx_r6_archive_assert(&a,stage,&check);
      else if(!wcscmp(op,L"END")&&stage==NX_R6_HISTORY_STAGES)ok=nx_r6_archive_end(&a,&check);
    }
    if(!ok){nx_r6_archive_close(&a);reply("DENIED_UNKNOWN");return 10;}
    reply("MATCHED_STATUS_ONLY");
  }
  nx_r6_archive_close(&a);return 11;
}
