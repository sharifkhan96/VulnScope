/* CWE-134: user input is folded into `entry`, which is
 * then used as the *format string* of fprintf. Any %x/%n the user supplies is
 * interpreted by fprintf, giving a stack leak and an arbitrary write (%n) that
 * can hijack a GOT entry. */
#include <stdio.h>
#include <string.h>

int main(int argc, char **argv) {
    if (argc < 2) return 1;
    char *command = argv[1];

    char entry[256];
    snprintf(entry, sizeof(entry), "%08u: %s\n", 1000, command);

    FILE *logfile = fopen("audit.log", "a");
    fprintf(logfile, entry);   /* entry (user-controlled) is the format string */
    fclose(logfile);           /* next call jumps through a hijackable GOT slot */
    return 0;
}
