/* CWE-121: a network server reads client data into a
 * fixed-size stack buffer with a length that is not clamped to the buffer size,
 * so a remote client overflows the stack and overwrites the saved return
 * address. */
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>

void handle(int client) {
    char buf[512];
    /* reads up to 4096 bytes into a 512-byte buffer */
    ssize_t n = recv(client, buf, 4096, 0);
    if (n > 0) {
        buf[n] = '\0';
        printf("got: %s\n", buf);
    }
}

int main(int argc, char **argv) {
    int srv = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in addr;
    addr.sin_family = AF_INET;
    addr.sin_port = 40000;
    bind(srv, (struct sockaddr *)&addr, sizeof(addr));
    listen(srv, 1);
    int client = accept(srv, (struct sockaddr *)0, (socklen_t *)0);
    handle(client);
    return 0;
}
