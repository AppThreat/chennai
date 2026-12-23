#include <stdio.h>
#include <string.h>

void greet(const char *name)
{
    char line[16];
    strcpy(line, name); // scan: MS-BOUND-006
    puts(line);
}

void greet_short(const char *name)
{
    char line[16];
    snprintf(line, sizeof(line), "%s", name);
    puts(line);
}

int main(int argc, char **argv)
{
    if (argc < 2)
        return 1;
    greet(argv[1]);
    greet_short(argv[1]);
    return 0;
}
