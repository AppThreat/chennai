#include <stdlib.h>
#include <string.h>

static void run(const char *input) {
    char command[64];
    char copy[64];
    memcpy(command, input, sizeof(command));
    strcpy(copy, command);
    system(copy);
}

int main(int argc, char **argv) {
    char *value = getenv("COMMAND");
    run(value);
    return 0;
}
