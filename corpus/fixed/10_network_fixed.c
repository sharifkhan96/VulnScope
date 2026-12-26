/* FIXED: read length clamped to the buffer size. */
#include <stdio.h>
#include <unistd.h>
#include <sys/socket.h>
void handle(int client) {
    char buf[512];
    ssize_t n = recv(client, buf, sizeof(buf) - 1, 0);
    if (n > 0) { buf[n] = '\0'; printf("got: %s\n", buf); }
}
int main(int argc, char **argv) { return 0; }
