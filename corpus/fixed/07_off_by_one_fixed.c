/* FIXED: >= guards and bounded copies. */
#include <stdio.h>
#include <string.h>
char user[32];
int main(int argc, char **argv) {
    if (argc < 2) return 1;
    if (strlen(argv[1]) >= sizeof(user)) return 1;
    strncpy(user, argv[1], sizeof(user) - 1);
    user[sizeof(user) - 1] = '\0';
    printf("%s\n", user);
    return 0;
}
