/* A program that the toy device starts for one request. FLAWED removes its length check. */
#include <stdio.h>
#include <string.h>

__attribute__((noinline)) void tool_copy(char *slot, const char *name, size_t length) {
#ifndef FLAWED
    if (length > 31) length = 31;
#endif
    memcpy(slot, name, length);
    slot[length] = 0;
}

__attribute__((noinline)) void tool_run(const char *name) {
    char slot[32];
    tool_copy(slot, name, strlen(name));
    puts(slot);
}

int main(int count, char **words) {
    if (count > 1) tool_run(words[1]);
    return 0;
}
