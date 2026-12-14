/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Runs a fuzz target once on each file given, where libFuzzer is not available. This keeps old
 * findings fixed on every platform.
 */
#include <stdio.h>
#include <stdlib.h>

int LLVMFuzzerTestOneInput(const unsigned char *data, size_t size);

static int replay(const char *name) {
    enum { CAPACITY = 1 << 20 };
    FILE *file = fopen(name, "rb");
    if (file == NULL) {
        (void)fprintf(stderr, "replay: cannot open %s\n", name);
        return 1;
    }
    unsigned char *data = malloc(CAPACITY);
    size_t size = data == NULL ? 0 : fread(data, 1, CAPACITY, file);
    int failed = data == NULL || ferror(file) || !feof(file);
    (void)fclose(file);
    if (failed) {
        (void)fprintf(stderr, "replay: cannot read %s\n", name);
    } else {
        (void)LLVMFuzzerTestOneInput(data, size);
    }
    free(data);
    return failed;
}

int main(int argc, char **argv) {
    int failed = argc < 2;
    for (int i = 1; i < argc; i++) {
        failed |= replay(argv[i]);
    }
    return failed;
}
