#include <windows.h>
#include <stdio.h>

static const char *DEMO_NOTE =
    "Kryvnix Antivirus Academic Demo - Harmless PE Sample disguised as PDF Invoice.";

int main(void) {
    printf("%s\n", DEMO_NOTE);
    MessageBoxA(NULL,
        "Day la mau thu VO HAI dung de minh hoa tep PE gia mao hoa don PDF (.pdf.exe) va dong goi UPX.\n\nKhong co ma doc nao duoc thuc thi!",
        "Kryvnix Demo - Hoa don PDF gia mao (Vo hai)",
        MB_OK | MB_ICONINFORMATION);
    return 0;
}
