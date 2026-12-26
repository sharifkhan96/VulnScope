/* CWE-562: two helpers return the address of a local
 * array (use-after-return). main's pointers dangle into dead, reused stack
 * frames, and an unbounded concat then pours attacker bytes into a fixed
 * stack buffer, overflowing it. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void mystrconcat(char *dst, const char *src) {
    char *d = dst;
    while (*d) d++;
    while (*src) *d++ = *src++;   /* no bound */
    *d = '\0';
}

static char *to_base(long n, int base) {
    char buffer[1024];
    char *result = buffer;
    snprintf(buffer, sizeof(buffer), "%ld", n);
    return result;                /* returns address of a local */
}

static char *get_delimiter(void) {
    char buffer[256];
    char *result = buffer;
    char *env = getenv("DELIMITER");
    if (env) strncpy(buffer, env, sizeof(buffer) - 1);
    return result;                /* returns address of a local */
}

int main(int argc, char **argv) {
    char *converted_str = to_base(42, 16);
    char *delimiter = get_delimiter();

    char outbuf[384];
    outbuf[0] = '\0';
    mystrconcat(outbuf, argv[1]);
    mystrconcat(outbuf, delimiter);
    mystrconcat(outbuf, converted_str);
    printf("%s\n", outbuf);
    return 0;
}
