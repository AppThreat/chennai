/* Gives an input to pkg_parse_files, and prints the files that it finds. */
#include "pkgdb.h"
#include <stdio.h>

static void entry(void *to, const char *folder, const char *name) {
    (void)to;
    printf("record %s/%s\n", folder, name);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (pkg_parse_files(data, size, entry, NULL) == 0) puts("ok");
    return 0;
}
