#include "framework.h"

typedef BOOL(WINAPI* WriteProcessMemory_t)(HANDLE, LPVOID, LPCVOID, SIZE_T, SIZE_T*);

static WriteProcessMemory_t OriginalWriteProcessMemory = nullptr;
static BYTE g_originalBytes[14] = { 0 };
static void* g_trampoline = nullptr;
static HANDLE g_hookMutex = nullptr;

static void WriteDump(LPCVOID lpBuffer, SIZE_T nSize, LPVOID lpBaseAddress)
{
    if (!lpBuffer || nSize == 0)
        return;

    WaitForSingleObject(g_hookMutex, INFINITE);

    char path[MAX_PATH] = "C:\\wpm-intercept";
    CreateDirectoryA(path, NULL);

    static LONG counter = 0;
    char filename[MAX_PATH];
    SYSTEMTIME st;
    GetLocalTime(&st);
    snprintf(filename, MAX_PATH, "%s\\wpm_%04d%02d%02d_%02d%02d%02d_%ld_%p.bin",
        path, st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond,
        InterlockedIncrement(&counter), lpBaseAddress);

    FILE* f = NULL;
    if (fopen_s(&f, filename, "wb") == 0 && f)
    {
        fwrite(lpBuffer, 1, nSize, f);
        fclose(f);
        printf("[wpm intercept] dumped %zu bytes to %s\n", nSize, filename);
    }

    ReleaseMutex(g_hookMutex);
}

static BOOL WINAPI HookedWriteProcessMemory(
    HANDLE hProcess, LPVOID lpBaseAddress, LPCVOID lpBuffer,
    SIZE_T nSize, SIZE_T* lpNumberOfBytesWritten)
{
    WriteDump(lpBuffer, nSize, lpBaseAddress);
    return OriginalWriteProcessMemory(hProcess, lpBaseAddress, lpBuffer, nSize, lpNumberOfBytesWritten);
}

static bool InstallHook()
{
    HMODULE hKernel = GetModuleHandleA("kernel32.dll");
    if (!hKernel) return false;

    void* target = (void*)GetProcAddress(hKernel, "WriteProcessMemory");
    if (!target) return false;

    memcpy(g_originalBytes, target, 14);

    g_trampoline = VirtualAlloc(NULL, 28, MEM_COMMIT, PAGE_EXECUTE_READWRITE);
    if (!g_trampoline) return false;

    memcpy(g_trampoline, target, 14);

    uint8_t* tramp = (uint8_t*)g_trampoline;
    // JMP [RIP+0] -- jump to the 8 byte address at RIP+6
    tramp[14] = 0xFF;
    tramp[15] = 0x25;
    *(uint32_t*)&tramp[16] = 0;
    *(uint64_t*)&tramp[18] = (uint64_t)((uint8_t*)target + 14);

    OriginalWriteProcessMemory = (WriteProcessMemory_t)g_trampoline;

    DWORD oldProtect;
    if (!VirtualProtect(target, 14, PAGE_EXECUTE_READWRITE, &oldProtect))
    {
        VirtualFree(g_trampoline, 0, MEM_RELEASE);
        g_trampoline = nullptr;
        OriginalWriteProcessMemory = nullptr;
        return false;
    }

    uint8_t hook[14];
    hook[0] = 0xFF;
    hook[1] = 0x25;
    *(uint32_t*)&hook[2] = 0;
    *(uint64_t*)&hook[6] = (uint64_t)HookedWriteProcessMemory;

    memcpy(target, hook, 14);
    VirtualProtect(target, 14, oldProtect, &oldProtect);

    return true;
}

static void UninstallHook()
{
    HMODULE hKernel = GetModuleHandleA("kernel32.dll");
    if (!hKernel) return;

    void* target = (void*)GetProcAddress(hKernel, "WriteProcessMemory");
    if (!target) return;

    DWORD oldProtect;
    VirtualProtect(target, 14, PAGE_EXECUTE_READWRITE, &oldProtect);
    memcpy(target, g_originalBytes, 14);
    VirtualProtect(target, 14, oldProtect, &oldProtect);

    if (g_trampoline)
    {
        VirtualFree(g_trampoline, 0, MEM_RELEASE);
        g_trampoline = nullptr;
    }
    OriginalWriteProcessMemory = nullptr;
}

static void SetupConsole()
{
    if (GetConsoleWindow())
        return;

    int choice = MessageBoxA(NULL,
        "do you want to open a console dont open one if the program uses one already",
        "wpm-intercept", MB_YESNO | MB_ICONQUESTION | MB_TOPMOST | MB_SETFOREGROUND);

    if (choice == IDNO)
        return;

    if (AllocConsole())
    {
        FILE* fp;
        freopen_s(&fp, "CONOUT$", "w", stdout);
        freopen_s(&fp, "CONOUT$", "w", stderr);
        SetConsoleTitleA("wpm intercept console");
    }
}

BOOL APIENTRY DllMain(HMODULE hModule, DWORD reason, LPVOID lpReserved)
{
    switch (reason)
    {
    case DLL_PROCESS_ATTACH:
        DisableThreadLibraryCalls(hModule);
        SetupConsole();
        g_hookMutex = CreateMutexA(NULL, FALSE, "WpmInterceptMutex");
        InstallHook();
        if (g_hookMutex && OriginalWriteProcessMemory)
            printf("[wpm intercept] hook installed dumping wpm calls to c wpm intercept\n");
        break;
    case DLL_PROCESS_DETACH:
        UninstallHook();
        if (g_hookMutex)
            CloseHandle(g_hookMutex);
        break;
    }
    return TRUE;
}
