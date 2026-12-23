#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define NAME_SIZE 32

struct record {
    char name[NAME_SIZE];
    int count;
};

static int read_record(FILE *in, struct record *out)
{
    unsigned char length;
    char line[256];

    if (fread(&length, 1, 1, in) != 1)
        return -1;
    if (fread(line, 1, length, in) != length)
        return -1;
    if (length >= NAME_SIZE)
        return -1;
    memcpy(out->name, line, length);
    out->name[NAME_SIZE - 1] = 0;
    out->count = length;
    return 0;
}

int main(int argc, char **argv)
{
    struct record entry;
    FILE *in = argc > 1 ? fopen(argv[1], "rb") : stdin;

    if (in == NULL || read_record(in, &entry) != 0)
        return EXIT_FAILURE;
    printf("%s %d\n", entry.name, entry.count);
    return EXIT_SUCCESS;
}
