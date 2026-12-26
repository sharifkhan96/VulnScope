#ifndef _FAKE_TYPEDEFS_H
#define _FAKE_TYPEDEFS_H

/* Minimal stand-in typedefs so pycparser can parse real-world C that
 * pulls in libc headers. These are deliberately coarse: VulnScope works
 * on the AST shape, not on exact libc layouts, so plain ints/voids suffice. */

typedef int size_t;
typedef int ssize_t;
typedef int ptrdiff_t;
typedef int wchar_t;
typedef int intptr_t;
typedef int uintptr_t;
typedef unsigned int uint;
typedef unsigned char uint8_t;
typedef unsigned short uint16_t;
typedef unsigned int uint32_t;
typedef unsigned long uint64_t;
typedef signed char int8_t;
typedef short int16_t;
typedef int int32_t;
typedef long int64_t;

typedef int uid_t;
typedef int gid_t;
typedef int pid_t;
typedef int mode_t;
typedef int off_t;
typedef int time_t;
typedef int clock_t;
typedef int socklen_t;
typedef int sa_family_t;
typedef unsigned int in_addr_t;
typedef unsigned short in_port_t;
typedef int in_port;

typedef struct _IO_FILE FILE;
typedef struct _IO_FILE DIR;
typedef void *va_list;

struct in_addr { in_addr_t s_addr; };
struct sockaddr { sa_family_t sa_family; char sa_data[14]; };
struct sockaddr_in {
    sa_family_t sin_family;
    in_port_t sin_port;
    struct in_addr sin_addr;
    char sin_zero[8];
};
struct passwd {
    char *pw_name;
    char *pw_passwd;
    uid_t pw_uid;
    gid_t pw_gid;
    char *pw_gecos;
    char *pw_dir;
    char *pw_shell;
};
struct stat {
    mode_t st_mode;
    uid_t st_uid;
    gid_t st_gid;
    off_t st_size;
    time_t st_mtime;
};
struct timeval { time_t tv_sec; time_t tv_usec; };

#endif
