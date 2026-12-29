#include <string.h>
void store_name(const char *name, size_t len) {
    char slot[32];
    if (len >= sizeof slot) return;
    memcpy(slot, name, len);
    slot[31] = 0;
    register_name(slot);
}
int handle_request(int fd) {
    char packet[512];
    ssize_t got = read(fd, packet, sizeof packet);
    if (got <= 0) return -1;
    store_name(packet, (size_t)got);
    return 0;
}
