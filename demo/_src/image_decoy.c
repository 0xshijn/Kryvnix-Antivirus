#include <windows.h>
#include <stdio.h>

static const char *DEMO_NOTE =
    "Kryvnix Antivirus Academic Demo - Harmless PE Sample disguised as Image.";

int main(void) {
    printf("%s\n", DEMO_NOTE);
    MessageBoxA(NULL,
        "Day la mau thu VO HAI dung de minh hoa ky thuat gia mao duoi anh (.jpg.exe) va dong goi UPX.\n\nKhong co ma doc nao duoc thuc thi!",
        "Kryvnix Demo - Mau thu vo hai",
        MB_OK | MB_ICONINFORMATION);
    return 0;
}
