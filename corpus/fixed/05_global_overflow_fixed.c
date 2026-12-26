/* FIXED: the unbounded strcpy/gets is replaced with a length-checked copy,
 * so attacker input can no longer spill out of prog_arg into prog_path. */
#include <stdio.h>
#include <string.h>

char prog_arg[128];

int main(int argc, char **argv) {
    if (argc < 2) return 1;
    strncpy(prog_arg, argv[1], sizeof(prog_arg) - 1);
    prog_arg[sizeof(prog_arg) - 1] = '\0';
    printf("arg = %s\n", prog_arg);
    return 0;
}
