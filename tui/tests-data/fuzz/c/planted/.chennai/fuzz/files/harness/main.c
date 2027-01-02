/* Gives each file named on the command line to LLVMFuzzerTestOneInput, as libFuzzer does. */
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#ifdef __cplusplus
extern "C"
#endif
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int main(int argc, char **argv) {
    for (int i = 1; i < argc; i++) {
        FILE *file = fopen(argv[i], "rb");
        if (!file) return 3;
        fseek(file, 0, SEEK_END);
        long size = ftell(file);
        rewind(file);
        /* Exactly as large as the input, so that a read behind its end is seen. */
        uint8_t *data = (uint8_t *)malloc(size > 0 ? (size_t)size : 1);
        size_t got = fread(data, 1, (size_t)size, file);
        fclose(file);
        fprintf(stderr, "Running: %s\n", argv[i]);
        LLVMFuzzerTestOneInput(data, got);
        free(data);
    }
    return 0;
}
