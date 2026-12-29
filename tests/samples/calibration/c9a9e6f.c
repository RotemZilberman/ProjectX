#include <stdio.h>
#include <stdlib.h>
#include <string.h>
int ping_host(void) {
    const char *host = getenv("QUERY_STRING");
    char line[256];
    if (host == NULL || strlen(host) > 64) return -1;
    if (strspn(host, "0123456789.") != strlen(host)) return -1;
    snprintf(line, sizeof line, "ping -c 1 %s", host);
    return system(line);
}
