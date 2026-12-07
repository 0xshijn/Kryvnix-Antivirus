
#include <windows.h>
#include <stdio.h>

const char SIG_MARKER[]   = "DEMO_MALWARE_SIGNATURE";
const char FAKE_PS_CMD[]  = "powershell -enc SQBFAFgAIAAoACcASwByAHkAdgBuAGkAeAAgAEQAZQBtAG8AJwApAA==";
const char FAKE_REG_RUN[] = "Software\\Microsoft\\Windows\\CurrentVersion\\Run";
const char FAKE_C2_URL[]  = "http://demo-c2.example.invalid/beacon/stage2.bin";

/* Referenced via volatile flag so MinGW keeps real PE IAT entries while NEVER running at runtime */
static void never_executed_import_anchor(volatile int flag) {
    if (flag == 0x7FFFFFFF) {
        HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, 0);
        LPVOID mem = VirtualAllocEx(h, NULL, 64, MEM_RESERVE, PAGE_READONLY);
        WriteProcessMemory(h, mem, SIG_MARKER, 4, NULL);
        CreateRemoteThread(h, NULL, 0, NULL, NULL, CREATE_SUSPENDED, NULL);
        HKEY k = NULL;
        RegSetValueExA(k, "KryvnixDemo", 0, REG_SZ, (const BYTE *)FAKE_REG_RUN, 4);
        if (IsDebuggerPresent()) {
            OutputDebugStringA(FAKE_PS_CMD);
        }
        CloseHandle(h);
    }
}

int main(int argc, char **argv) {
    volatile int run_anchor = 0;
    (void)argv;
    if (run_anchor == 0x7FFFFFFF && argc == -999999) {
        never_executed_import_anchor(run_anchor);
    }
    printf("Kryvnix Antivirus Academic Demo - Harmless Static PE Sample.\n");
    printf("Markers (harmless text): %.12s | %.12s | %.12s | %.12s\n",
           SIG_MARKER, FAKE_PS_CMD, FAKE_REG_RUN, FAKE_C2_URL);
    return 0;
}
