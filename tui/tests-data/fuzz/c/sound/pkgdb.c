#include "pkgdb.h"
#include <stdlib.h>
#include <string.h>

struct reader {
    const uint8_t *data;
    size_t size, at;
    int failed;
};

static uint32_t number(struct reader *r, size_t bytes) {
    if (r->failed || bytes > r->size - r->at) {
        r->failed = 1;
        return 0;
    }
    uint32_t value = 0;
    for (size_t i = 0; i < bytes; i++) value |= (uint32_t)r->data[r->at++] << (8 * i);
    return value;
}

static void text(struct reader *r, char out[256]) {
    uint32_t n = number(r, 1);
    if (r->failed || n > r->size - r->at) {
        r->failed = 1;
        n = 0;
    }
    memcpy(out, r->data + r->at, n);
    out[n] = 0;
    r->at += n;
}

int pkg_parse_files(const uint8_t *data, size_t size, pkg_entry entry, void *to) {
    struct reader r = {data, size, 0, 0};
    if (size < 12 || memcmp(data, "PKG1", 4) != 0) return -1;
    r.at = 4;
    uint32_t count = number(&r, 4), page = number(&r, 4);
    if (count > size - r.at) return -1;
    char(*folders)[256] = malloc(((size_t)count + 1) * 256);
    if (!folders) return -1;
    int result = -1;
    uint8_t *seen = calloc(size, 1);
    if (!seen) goto end;
    for (uint32_t i = 0; i < count && !r.failed; i++) text(&r, folders[i]);
    if (r.failed) goto end;
    while (page != 0) {
        if (page >= size) goto end;
        if (seen[page]) goto end;
        seen[page] = 1;
        r.at = page;
        uint32_t next = number(&r, 4), left = number(&r, 2);
        for (; left > 0; left--) {
            char name[256];
            uint32_t kind = number(&r, 1);
            int32_t index = (int32_t)number(&r, 4);
            text(&r, name);
            if (r.failed) goto end;
            if (kind != 1) {
                goto end;
            }
            if (index < 0 || index >= (int32_t)count) goto end;
            entry(to, folders[index], name);
        }
        if (r.failed) goto end;
        page = next;
    }
    result = 0;
end:
    free(seen);
    free(folders);
    return result;
}
