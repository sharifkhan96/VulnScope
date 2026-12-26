/* CWE-193: length checks use '>' instead of '>='. A
 * 32-char argument passes the check, but storing 32 chars + NUL needs 33 bytes,
 * so each strcpy writes one byte past its 32-byte global. Across three adjacent
 * globals the NUL bleeds chain into a large read-through and stack overflow. */
#include <stdio.h>
#include <string.h>

char user[32];
char pwd[32];
char host[32];

int main(int argc, char **argv) {
    if (argc < 4) return 1;
    if (strlen(argv[1]) > sizeof(user)) return 1;   /* off-by-one: should be >= */
    if (strlen(argv[2]) > sizeof(pwd))  return 1;
    if (strlen(argv[3]) > sizeof(host)) return 1;

    strcpy(user, argv[1]);
    strcpy(pwd,  argv[2]);
    strcpy(host, argv[3]);

    char url[128];
    strcpy(url, "http://");
    strcat(url, user);   /* user has no NUL -> reads across pwd, host */
    strcat(url, pwd);
    strcat(url, host);
    printf("%s\n", url);
    return 0;
}
