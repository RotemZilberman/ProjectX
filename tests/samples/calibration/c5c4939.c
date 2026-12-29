#include <stdio.h>
#include <syslog.h>
#include <unistd.h>
void log_client(int fd) {
    char text[128];
    ssize_t got = read(fd, text, sizeof text - 1);
    if (got <= 0) return;
    text[got] = 0;
    syslog(LOG_INFO, "%s", text);
}
