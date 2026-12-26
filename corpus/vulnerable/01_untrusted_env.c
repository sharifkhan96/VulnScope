/* CWE-807: a security decision relies on an
 * environment value the caller controls. The shell expands ~ using HOME,
 * so the "second file" is chosen by whoever sets HOME before running this
 * setuid-style program. */
#include <stdio.h>
#include <stdlib.h>

int main(int argc, char **argv) {
    /* compares a fixed reference key with ~/.key; ~ is resolved from HOME */
    int rc = system("/usr/bin/diff -q /etc/app/reference.key ~/.key");
    if (rc == 0) {
        /* contents "match" -> drop to a privileged shell */
        system("/bin/sh");
    }
    return 0;
}
