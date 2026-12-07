
#include <windows.h>
#include <shellapi.h>
#include <stdio.h>

/* Harmless Academic Decoy PE: displays the embedded invoice PDF so users see
   how real-world .pdf.exe decoys open a genuine document to avoid suspicion. */
static int open_embedded_resource(const char *out_filename) {
    HRSRC res = FindResourceA(NULL, MAKEINTRESOURCEA(101), RT_RCDATA);
    if (!res) return 1;
    HGLOBAL loaded = LoadResource(NULL, res);
    if (!loaded) return 1;
    DWORD size = SizeofResource(NULL, res);
    const void *data = LockResource(loaded);
    if (!data || size == 0) return 1;

    char temp_dir[MAX_PATH];
    DWORD len = GetTempPathA(MAX_PATH, temp_dir);
    if (len == 0 || len >= MAX_PATH) return 1;

    char out_path[MAX_PATH];
    snprintf(out_path, sizeof(out_path), "%s%s", temp_dir, out_filename);

    HANDLE hf = CreateFileA(out_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) return 1;
    DWORD written = 0;
    WriteFile(hf, data, size, &written, NULL);
    CloseHandle(hf);

    ShellExecuteA(NULL, "open", out_path, NULL, NULL, SW_SHOWNORMAL);
    return 0;
}

int WINAPI WinMain(HINSTANCE hInst, HINSTANCE hPrev, LPSTR lpCmd, int nShow) {
    (void)hInst; (void)hPrev; (void)lpCmd; (void)nShow;
    return open_embedded_resource("HoaDon_Thang12_Preview.pdf");
}
