/* CWE-120: two adjacent fixed-size globals. The program
 * validates prog_path with access(), then copies attacker input into the
 * neighbouring prog_arg with no bound, spilling over and overwriting prog_path
 * before it is executed. */
#include <stdio.h>
#include <string.h>
#include <unistd.h>

char prog_arg[128];
char prog_path[128];

int main(int argc, char **argv) {
    snprintf(prog_path, sizeof(prog_path), "/var/app/bin/%s", argv[1]);

    if (access(prog_path, X_OK) != 0)   /* time-of-check */
        return 1;

    strcpy(prog_arg, argv[2]);          /* unbounded: spills into prog_path */

    execlp(prog_path, prog_path, prog_arg, (char *)0);  /* time-of-use */
    return 0;
}
