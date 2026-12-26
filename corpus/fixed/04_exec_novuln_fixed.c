/* FIXED: argument vector, no shell, so no re-parsing of metacharacters. */
#include <unistd.h>
int main(int argc, char **argv) {
    if (argc < 2) return 1;
    char *args[] = { "/usr/bin/find", "/home", "-iname", argv[1], (char *)0 };
    execv("/usr/bin/find", args);
    return 0;
}
