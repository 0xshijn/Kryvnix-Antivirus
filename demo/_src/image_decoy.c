
#include <windows.h>
#include <shellapi.h>
#include <stdio.h>

/* Mẫu thử học thuật 100% VÔ HẠI (kỹ thuật Decoy .jpg.exe):
   Khi người dùng bấm đúp, chương trình chỉ trích xuất ảnh gốc đã nhúng sẵn trong tài nguyên RCDATA (ID 101)
   ra thư mục %TEMP% rồi mở xem bình thường bằng ứng dụng ảnh mặc định — không thực hiện hành vi gây hại nào. */
static int open_embedded_resource(const char *out_filename) {
    // 1. Tìm và nạp ảnh nhúng sẵn trong section tài nguyên (.rsrc / RCDATA)
    HRSRC res = FindResourceA(NULL, MAKEINTRESOURCEA(101), RT_RCDATA);
    if (!res) return 1;
    HGLOBAL loaded = LoadResource(NULL, res);
    if (!loaded) return 1;
    DWORD size = SizeofResource(NULL, res);
    const void *data = LockResource(loaded);
    if (!data || size == 0) return 1;

    // 2. Ghi tệp ảnh tạm vào thư mục %TEMP%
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

    // 3. Mở ảnh bằng trình xem ảnh mặc định của Windows để minh họa cách ngụy trang
    ShellExecuteA(NULL, "open", out_path, NULL, NULL, SW_SHOWNORMAL);
    return 0;
}

int WINAPI WinMain(HINSTANCE hInst, HINSTANCE hPrev, LPSTR lpCmd, int nShow) {
    (void)hInst; (void)hPrev; (void)lpCmd; (void)nShow;
    return open_embedded_resource("AnhDemo_Preview.jpg");
}
