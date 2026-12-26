#ifndef _FAKE_DEFINES_H
#define _FAKE_DEFINES_H

#define NULL ((void*)0)
#define EOF (-1)
#define BUFSIZ 8192
#define FOPEN_MAX 16
#define FILENAME_MAX 4096

#define EXIT_SUCCESS 0
#define EXIT_FAILURE 1
#define RAND_MAX 32767

#define stdin ((FILE*)0)
#define stdout ((FILE*)1)
#define stderr ((FILE*)2)

/* fcntl / open flags */
#define O_RDONLY 0
#define O_WRONLY 1
#define O_RDWR 2
#define O_CREAT 0100
#define O_EXCL 0200
#define O_TRUNC 01000
#define O_APPEND 02000
#define O_NOFOLLOW 0400000

/* access() modes */
#define F_OK 0
#define X_OK 1
#define W_OK 2
#define R_OK 4

/* sockets */
#define AF_INET 2
#define SOCK_STREAM 1
#define SOCK_DGRAM 2
#define INADDR_ANY 0
#define SOL_SOCKET 1
#define SO_REUSEADDR 2

/* syslog */
#define LOG_INFO 6
#define LOG_ERR 3
#define LOG_USER 8

#define SEEK_SET 0
#define SEEK_CUR 1
#define SEEK_END 2

#define __attribute__(x)
#define __extension__
#define __restrict
#define __inline

#endif
