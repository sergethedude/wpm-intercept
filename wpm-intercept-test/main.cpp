#include <windows.h>
#include <cstdio>
#include <cwchar>
#include <cstdlib>
#include <cstring>

static const char* g_loremIpsum =
    "lorem ipsum dolor sit amet consectetur adipiscing elit "
    "sed do eiusmod tempor incididunt ut labore et dolore magna aliqua "
    "ut enim ad minim veniam quis nostrud exercitation ullamco laboris "
    "nisi ut aliquip ex ea commodo consequat duis aute irure dolor in "
    "reprehenderit in voluptate velit esse cillum dolore eu fugiat nulla "
    "pariatur excepteur sint occaecat cupidatat non proident sunt in "
    "culpa qui officia deserunt mollit anim id est laborum ";

static const SIZE_T DATA_SIZE = 500 * 1024; // 500 kb jst random data for testing purposes

int wmain(int argc, wchar_t* argv[])
{
    if (argc > 1 && wcscmp(argv[1], L"--child") == 0)
    {
        wprintf(L"[child] sleeping for 120 seconds\n");
        Sleep(120000);
        return 0;
    }

    wchar_t exePath[MAX_PATH];
    GetModuleFileNameW(NULL, exePath, MAX_PATH);

    wchar_t cmdLine[MAX_PATH + 32];
    swprintf_s(cmdLine, L"\"%s\" --child", exePath);

    STARTUPINFOW si = { sizeof(si) };
    PROCESS_INFORMATION pi;

    if (!CreateProcessW(exePath, cmdLine, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi))
    {
        wprintf(L"[-] failed to create child process error %lu\n", GetLastError());
        return 1;
    }

    wprintf(L"[+] child process created pid %lu\n", pi.dwProcessId);
    wprintf(L"[+] inject wpm intercept dll into pid %lu now\n", pi.dwProcessId);
    wprintf(L"[+] then press enter to trigger writeprocessmemory\n");
    getchar();

    HANDLE hProcess = OpenProcess(PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ, FALSE, pi.dwProcessId);
    if (!hProcess)
    {
        wprintf(L"[-] failed to open child process error %lu\n", GetLastError());
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        return 1;
    }

    LPVOID remoteAddr = VirtualAllocEx(hProcess, NULL, DATA_SIZE, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!remoteAddr)
    {
        wprintf(L"[-] virtualallocex failed error %lu\n", GetLastError());
        CloseHandle(hProcess);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        return 1;
    }

    char* buffer = (char*)malloc(DATA_SIZE);
    if (!buffer)
    {
        wprintf(L"[-] malloc failed\n");
        VirtualFreeEx(hProcess, remoteAddr, 0, MEM_RELEASE);
        CloseHandle(hProcess);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        return 1;
    }

    size_t loremLen = strlen(g_loremIpsum);
    for (size_t i = 0; i < DATA_SIZE; i++)
        buffer[i] = g_loremIpsum[i % loremLen];
    buffer[DATA_SIZE - 1] = '\0';

    wprintf(L"[+] generated 500 kb of lorem ipsum data\n");

    SIZE_T bytesWritten = 0;
    wprintf(L"[+] calling writeprocessmemory to 0x%p %zu bytes\n", remoteAddr, DATA_SIZE);

    BOOL result = WriteProcessMemory(hProcess, remoteAddr, buffer, DATA_SIZE, &bytesWritten);

    if (result)
        wprintf(L"[+] writeprocessmemory succeeded %zu bytes written\n", bytesWritten);
    else
        wprintf(L"[-] writeprocessmemory failed error %lu\n", GetLastError());

    free(buffer);
    VirtualFreeEx(hProcess, remoteAddr, 0, MEM_RELEASE);
    CloseHandle(hProcess);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);

    wprintf(L"[+] done\n");
    return 0;
}
