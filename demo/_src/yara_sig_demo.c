
#include <stdio.h>

/* Mẫu thử học thuật 100% VÔ HẠI (Mục 5.2): chỉ chứa chuỗi ký tự DEMO_MALWARE_SIGNATURE để kiểm chứng Bước 6 (Luật YARA) */
static const char *SIGNATURE_MARKER = "DEMO_MALWARE_SIGNATURE";

int main(void) {
    printf("Kryvnix Academic Demo (Harmless) - Marker: %s\n", SIGNATURE_MARKER);
    return 0;
}
