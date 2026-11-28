#include <stdio.h>
#include <string.h>

static void greet(const char *name) {
    char buf[64];
    snprintf(buf, sizeof(buf), "hello %s", name);
    puts(buf);
}

int main(int argc, char **argv) {
    char copy[32];
    const char *arg = argc > 1 ? argv[1] : "world";
    strcpy(copy, arg);
    greet(copy);
    return 0;
}
