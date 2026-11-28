#include <string.h>

static char last[64];

const char *lib_store(const char *value) {
    char tmp[64];
    strncpy(tmp, value, sizeof(tmp) - 1);
    tmp[sizeof(tmp) - 1] = '\0';
    strncpy(last, tmp, sizeof(last) - 1);
    last[sizeof(last) - 1] = '\0';
    return last;
}

int lib_length(void) {
    return (int)strlen(last);
}
