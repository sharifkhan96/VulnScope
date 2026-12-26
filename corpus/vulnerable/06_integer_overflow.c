/* CWE-190: all size variables are unsigned short. With
 * length = 65535, buffersize = length + 1 wraps to 0, so alloca(0) hands back a
 * zero-size buffer while the index check still permits writes up to 65534 -
 * out-of-bounds writes into the live stack frame. */
#include <stdio.h>
#include <stdlib.h>
#include <alloca.h>

int main(int argc, char **argv) {
    unsigned short length, buffersize, i, index;
    char *buffer;

    length = atoi(argv[1]);
    if (length <= 0)
        return 1;

    buffersize = length + 1;     /* 65535 + 1 -> wraps to 0 */
    buffer = alloca(buffersize); /* alloca(0) */

    for (i = 0; i < length; i++) {
        index = i;
        if (index < length)
            buffer[index] = argv[2][i];  /* writes far past buffer */
    }
    return 0;
}
