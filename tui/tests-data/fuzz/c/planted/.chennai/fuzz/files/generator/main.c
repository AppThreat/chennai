/* Writes valid files and files with one suspected defect each. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint8_t out[4096];
static size_t size;
static const char *folders[] = {"/bin", "/etc"};
static const char *records = "/bin/ls\n/etc/hosts\n/bin/cat\n";

static void put(size_t at, uint32_t value, int bytes) {
    for (int i = 0; i < bytes; i++) out[at + i] = (uint8_t)(value >> (8 * i));
}
static void number(uint32_t value, int bytes) {
    put(size, value, bytes);
    size += bytes;
}
static void text(const char *t) {
    number((uint32_t)strlen(t), 1);
    memcpy(out + size, t, strlen(t));
    size += strlen(t);
}
static void entry(int kind, int32_t folder, const char *name) {
    number(kind, 1);
    number((uint32_t)folder, 4);
    text(name);
}
/* Two pages, and a third without an entry if `more`. Returns where the last page is. */
static size_t build(int kind, int32_t folder, int more) {
    size = 0;
    memset(out, 0, sizeof out);
    memcpy(out, "PKG1", 4);
    size = 4;
    number(2, 4);
    number(0, 4);
    text(folders[0]);
    text(folders[1]);
    size_t page = size;
    put(8, page, 4);
    number(0, 4);
    number(2, 2);
    entry(1, 0, "ls");
    entry(kind, folder, "hosts");
    put(page, size, 4);
    page = size;
    number(0, 4);
    number(1, 2);
    entry(1, 0, "cat");
    if (more) {
        put(page, size, 4);
        page = size;
        number(0, 4);
        number(0, 2);
    }
    return page;
}
static void save(const char *folder, const char *name, const char *ending, const void *data, size_t n) {
    char path[4096];
    snprintf(path, sizeof path, "%s/%s%s", folder, name, ending);
    FILE *file = fopen(path, "wb");
    if (!file) exit(1);
    fwrite(data, 1, n, file);
    fclose(file);
}

int main(int argc, char **argv) {
    if (argc < 3) return 1;
    const char *seeds = argv[1], *cases = argv[2];
    build(1, 1, 0);
    save(seeds, "two-pages.bin", "", out, size);
    save(seeds, "two-pages.bin", ".records", records, strlen(records));
    save(cases, "control.bin", "", out, size);
    save(cases, "control.bin", ".records", records, strlen(records));
    save(cases, "short.bin", "", out, size - 1);
    put(4, 0x00ffffff, 4);
    save(cases, "folders-many.bin", "", out, size);
    build(1, 1, 0);
    put(8, size, 4);
    save(cases, "page-outside.bin", "", out, size);
    build(1, -1, 0);
    save(cases, "folder-negative.bin", "", out, size);
    build(7, 1, 0);
    save(cases, "type-unknown.bin", "", out, size);
    save(cases, "type-unknown.bin", ".records", records, strlen(records));
    size_t last = build(1, 1, 1);
    put(last, last, 4);
    save(cases, "page-loop.bin", "", out, size);
    return 0;
}
