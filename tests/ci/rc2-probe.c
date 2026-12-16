#include <windows.h>
#include <stdio.h>
#include <winternl.h>

// Compare the cwdstuff::set open options independently of the MSYS call.
static ULONG root_status(ACCESS_MASK access, ULONG extra) {
    UNICODE_STRING path;
    RtlInitUnicodeString(&path, L"\\??\\C:\\");
    OBJECT_ATTRIBUTES oa;
    InitializeObjectAttributes(&oa, &path, OBJ_CASE_INSENSITIVE | OBJ_INHERIT, NULL, NULL);
    IO_STATUS_BLOCK io;
    HANDLE dir;
    NTSTATUS status = NtOpenFile(&dir, SYNCHRONIZE | access, &oa, &io,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT | extra);
    if (status >= 0) CloseHandle(dir);
    return (ULONG)status;
}
#define FN(name,ret,args) ret (*name) args = (void*)GetProcAddress(lib,#name); if(!name) return
__declspec(dllexport) void probe_ipc(void *interp, void *cv) {
    HMODULE lib=GetModuleHandleW(L"msys-2.0.dll");
    if(!lib) return;
    FN(write,int,(int,const void*,int));
    FN(__errno,int*,(void));
    FN(sem_open,void*,(const char*,int,...));
    FN(sem_unlink,int,(const char*));
    FN(sem_close,int,(void*));
    FN(shm_open,int,(const char*,int,int));
    FN(shm_unlink,int,(const char*));
    FN(close,int,(int));

    char sem[80],shm[80];
    sprintf_s(sem,sizeof sem,"/rc403-sem-%lu-%llu",GetCurrentProcessId(),GetTickCount64());
    sprintf_s(shm,sizeof shm,"/rc403-shm-%lu-%llu",GetCurrentProcessId(),GetTickCount64());
    const int create_exclusive=0x0200|0x0800;
    void *s=sem_open(sem,create_exclusive,0600,1);
    int se=s?0:*__errno();
    int sc=s?sem_close(s):0;
    int su=s?sem_unlink(sem):0;
    int fd=shm_open(shm,create_exclusive|2,0600);
    int fe=fd<0?*__errno():0;
    int fc=fd<0?0:close(fd);
    int fu=fd<0?0:shm_unlink(shm);
    char line[180];
    int n=sprintf_s(line,sizeof line,"sem_open=%d shm_open=%d close=%d,%d unlink=%d,%d\n",se,fe,sc,fc,su,fu);
    write(1,line,n);
    n=sprintf_s(line,sizeof line,"root list=%08lx traverse=%08lx backup=%08lx sync=%08lx\n",
        root_status(FILE_LIST_DIRECTORY,0),root_status(FILE_TRAVERSE,0),
        root_status(FILE_TRAVERSE,FILE_OPEN_FOR_BACKUP_INTENT),root_status(0,0));
    write(1,line,n);
}
