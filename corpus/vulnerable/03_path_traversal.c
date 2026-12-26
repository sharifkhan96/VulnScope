/* CWE-22: the program builds a path under a fixed base
 * directory from argv[1] and execv()s it, with no canonicalisation. A relative
 * path full of "../" escapes the base directory to anywhere on the filesystem. */
#include <stdio.h>
#include <unistd.h>

int main(int argc, char **argv) {
    char path[256];
    /* base is several directories deep; argv[1] is appended verbatim */
    snprintf(path, sizeof(path), "/var/app/dev/bin/%s", argv[1]);

    char *args[] = { path, (char *)0 };
    execv(path, args);   /* runs whatever path now points to, setgid preserved */
    return 0;
}
