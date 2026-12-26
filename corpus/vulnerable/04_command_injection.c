/* CWE-78: user input is concatenated into a command
 * string run through /bin/sh -c. A blocklist of shell metacharacters is applied
 * but command substitution $(...) sails straight through it. */
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static int blocked(const char *s) {
    const char *bad = "&><`;|";
    for (const char *p = s; *p; p++)
        if (strchr(bad, *p)) return 1;
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 2 || blocked(argv[1]))
        return 1;

    char query[256];
    snprintf(query, sizeof(query), "/usr/bin/find ~ -iname %s", argv[1]);

    /* the shell re-parses query; $(...) is not in the blocklist */
    execl("/bin/sh", "sh", "-p", "-c", query, (char *)0);
    return 0;
}
