#include <stdint.h>
#include <stdlib.h>
#include <string.h>
struct entry { uint32_t key; uint32_t value; };
struct entry *load(const uint8_t *body, uint32_t size) {
    uint32_t count;
    if (size < 4) return NULL;
    memcpy(&count, body, 4);
    if (count > 1024) return NULL;
    struct entry *table = malloc((uint32_t)(count * sizeof *table));
    if (table == NULL) return NULL;
    for (uint32_t i = 0; i < count; i++)
        memcpy(&table[i], body + 4 + (i * sizeof *table) % (size - 3), 1);
    return table;
}
