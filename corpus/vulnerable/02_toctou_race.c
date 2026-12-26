/* CWE-367: time-of-check to time-of-use. The program
 * creates a script in a caller-writable directory, waits, then runs it with
 * privileges preserved (-p). An attacker swaps the file during the window. */
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <fcntl.h>
#include <pwd.h>
#include <string.h>

int main(int argc, char **argv) {
    struct passwd *pw = getpwuid(getuid());
    char script_path[512];
    snprintf(script_path, sizeof(script_path), "%s/script.sh", pw->pw_dir);

    /* created without O_EXCL in a directory the caller controls */
    int fd = open(script_path, O_CREAT | O_WRONLY, 0760);
    const char *body = "#!/bin/sh\necho default\n";
    write(fd, body, strlen(body));
    close(fd);

    /* visible, exploitable window */
    sleep(5);

    /* privileged use of the same path, no re-check (-p preserves privileges) */
    execl("/bin/sh", "/bin/sh", "-p", script_path, (char *)0);
    return 0;
}
