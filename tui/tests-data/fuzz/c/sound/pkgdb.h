/* Reads the list of files of a package. */
#ifndef PKGDB_H
#define PKGDB_H
#include <stddef.h>
#include <stdint.h>

typedef void (*pkg_entry)(void *to, const char *folder, const char *name);

/* Calls `entry` for each file that is listed in `data`. Returns 0, or -1 for damaged data. */
int pkg_parse_files(const uint8_t *data, size_t size, pkg_entry entry, void *to);
#endif
