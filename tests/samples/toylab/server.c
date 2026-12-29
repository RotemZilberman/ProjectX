/* Toy device for testing the proof stage. FLAWED adds one flaw per route. Never deploy it. */
#include <arpa/inet.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

static char request[8192], reply[8192], token[17];

__attribute__((noinline)) void copy_name(char *slot, const char *name, size_t length) {
#ifndef FLAWED
    if (length > 31) length = 31;
#endif
    memcpy(slot, name, length);
    slot[length] = 0;
}

__attribute__((noinline)) void route_copy(const char *value) {
    char slot[32];
    copy_name(slot, value, strlen(value));
    snprintf(reply, sizeof reply, "hello %s", slot);
}

__attribute__((noinline)) void route_ping(const char *value) {
    char line[512];
#ifndef FLAWED
    if (strspn(value, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.") != strlen(value)) { strcpy(reply, "bad host"); return; }
#endif
    snprintf(line, sizeof line, "echo '%.400s' >/dev/null", value);
    snprintf(reply, sizeof reply, "status %d", system(line));
}

__attribute__((noinline)) void route_file(const char *value) {
    char path[512];
#ifndef FLAWED
    if (strstr(value, "..")) { strcpy(reply, "refused"); return; }
#endif
    snprintf(path, sizeof path, "/srv/www/%.400s", value);
    int file = open(path, O_RDONLY);
    ssize_t got = file < 0 ? 0 : read(file, reply, sizeof reply - 1);
    reply[got > 0 ? got : 0] = 0;
    if (file >= 0) close(file);
}

__attribute__((noinline)) void route_note(const char *value) {
#ifdef FLAWED
    snprintf(reply, sizeof reply, value);
#else
    snprintf(reply, sizeof reply, "%s", value);
#endif
}

__attribute__((noinline)) int route_settings(int admin) {
#ifndef FLAWED
    if (!admin) return 403;
#endif
    (void)admin;
    strcpy(reply, "device-settings v1");
    return 200;
}

/* Leaks the token that opens /panel. */
__attribute__((noinline)) int route_info(void) {
#ifndef FLAWED
    return 403;
#endif
    sprintf(reply, "uptime=1;token=%s;", token);
    return 200;
}

/* Starts another program for one request, as a CGI does. */
__attribute__((noinline)) void route_tool(const char *value) {
    pid_t child = fork();
    if (!child) { execl("/usr/bin/toytool", "toytool", value, (char *)0); _exit(1); }
    int state = 0;
    waitpid(child, &state, 0);
    snprintf(reply, sizeof reply, "tool %d", state);
}

/* One text message over UDP. The Contact line takes the same way as /copy. */
__attribute__((noinline)) int sip_message(char *text) {
    char *name = strstr(text, "\r\nContact: "), *end = name ? strstr(name + 2, "\r\n") : NULL;
    if (!end) return 400;
    *end = 0;
    route_copy(name + 11);
    return 200;
}

__attribute__((noinline)) void never_called(const char *value) { char slot[8]; strcpy(slot, value); puts(slot); }

typedef void (*handler)(const char *);
static const struct { const char *name; handler call; } routes[] = {
    {"/copy?v=", route_copy}, {"/ping?v=", route_ping}, {"/file?v=", route_file}, {"/note?v=", route_note}, {"/tool?v=", route_tool}};

static void decode(char *text) {
    char *out = text;
    for (; *text; text++, out++) {
        unsigned value;
        if (*text == '%' && sscanf(text + 1, "%2x", &value) == 1) { *out = (char)value; text += 2; } else *out = *text;
    }
    *out = 0;
}

/* A frame that returns, so that a damaged return address has an effect. */
__attribute__((noinline)) int dispatch(char *path) {
    for (size_t i = 0; i < sizeof routes / sizeof *routes; i++)
        if (!strncmp(path, routes[i].name, strlen(routes[i].name))) {
            char *value = path + strlen(routes[i].name);
            decode(value);
            routes[i].call(value);
            return 200;
        }
    return 404;
}

int main(void) {
    int one = 1, server = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in where = {.sin_family = AF_INET, .sin_port = htons(8080)};
    setsockopt(server, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    if (bind(server, (void *)&where, sizeof where) || listen(server, 8)) return 1;
    int udp = socket(AF_INET, SOCK_DGRAM, 0), noise = open("/dev/urandom", O_RDONLY);
    where.sin_port = htons(5060);
    if (bind(udp, (void *)&where, sizeof where)) return 1;
    unsigned char raw[8];
    if (read(noise, raw, 8) != 8) return 1;
    for (int i = 0; i < 8; i++) sprintf(token + 2 * i, "%02x", raw[i]);
    fprintf(stderr, "toy ready\n");
    for (;;) {
        struct pollfd ready[2] = {{server, POLLIN, 0}, {udp, POLLIN, 0}};
        if (poll(ready, 2, -1) < 1) continue;
        if (ready[1].revents) {
            struct sockaddr_in from;
            socklen_t size = sizeof from;
            ssize_t got = recvfrom(udp, request, sizeof request - 1, 0, (void *)&from, &size);
            request[got > 0 ? got : 0] = 0;
            int length = sprintf(request, "SIP/2.0 %d X\r\n\r\n", sip_message(request));
            sendto(udp, request, length, 0, (void *)&from, size);
        }
        if (!ready[0].revents) continue;
        int client = accept(server, NULL, NULL), status = 404;
        ssize_t got = read(client, request, sizeof request - 1);
        request[got > 0 ? got : 0] = 0;
        int admin = strstr(request, "X-Role: admin") != NULL;
        char *path = strchr(request, ' '), *end = path ? strchr(path + 1, ' ') : NULL;
        reply[0] = 0;
        if (end) {
            *end = 0;
            path++;
            if (!strcmp(path, "/")) { status = 200; strcpy(reply, "toy"); }
            if (!strcmp(path, "/settings")) status = route_settings(admin);
            if (!strcmp(path, "/info")) status = route_info();
            if (!strcmp(path, "/panel")) {
                char wanted[40];
                sprintf(wanted, "X-Token: %s", token);
                status = admin || strstr(end + 1, wanted) ? 200 : 403;
                if (status == 200) strcpy(reply, "panel v1");
            }
            if (!strcmp(path, "/reboot")) status = admin ? 200 : 403;
            if (status == 404) status = dispatch(path);
        }
        dprintf(client, "HTTP/1.1 %d X\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s", status, strlen(reply), reply);
        close(client);
    }
}
