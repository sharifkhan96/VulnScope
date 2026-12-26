/* FIXED: user data is an argument, not the format string. */
#include <stdio.h>
int main(int argc, char **argv) {
    if (argc < 2) return 1;
    char entry[256];
    snprintf(entry, sizeof(entry), "%08u: %s\n", 1000, argv[1]);
    FILE *logfile = fopen("audit.log", "a");
    fprintf(logfile, "%s", entry);
    fclose(logfile);
    return 0;
}
