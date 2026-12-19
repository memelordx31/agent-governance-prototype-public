/*
 * agent_landlock.c — Linux Landlock LSM filesystem confinement wrapper.
 *
 * Restricts an agent subprocess (and all of its descendants — bash, python3,
 * rg, tar, curl, etc.) to explicitly allowlisted read-only and read-write
 * directory hierarchies using the Linux Landlock LSM syscalls (ABI v1-v5).
 *
 * Usage:
 *   agent-landlock [--ro <path>]... [--rw <path>]... [--allow-fallback] -- <cmd> [args...]
 *
 * Exit codes:
 *   75  Landlock unsupported by host kernel (unless --allow-fallback is passed)
 *   2   Invalid arguments
 */

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#ifndef SYS_landlock_create_ruleset
#if defined(__x86_64__)
#define SYS_landlock_create_ruleset 444
#define SYS_landlock_add_rule       445
#define SYS_landlock_restrict_self  446
#elif defined(__aarch64__)
#define SYS_landlock_create_ruleset 444
#define SYS_landlock_add_rule       445
#define SYS_landlock_restrict_self  446
#endif
#endif

#ifndef LANDLOCK_CREATE_RULESET_VERSION
#define LANDLOCK_CREATE_RULESET_VERSION (1U << 0)
#endif

#ifndef LANDLOCK_RULE_PATH_BENEATH
#define LANDLOCK_RULE_PATH_BENEATH 1
#endif

#define LL_FS_EXECUTE     (1ULL << 0)
#define LL_FS_WRITE_FILE  (1ULL << 1)
#define LL_FS_READ_FILE   (1ULL << 2)
#define LL_FS_READ_DIR    (1ULL << 3)
#define LL_FS_REMOVE_DIR  (1ULL << 4)
#define LL_FS_REMOVE_FILE (1ULL << 5)
#define LL_FS_MAKE_CHAR   (1ULL << 6)
#define LL_FS_MAKE_DIR    (1ULL << 7)
#define LL_FS_MAKE_REG    (1ULL << 8)
#define LL_FS_MAKE_SOCK   (1ULL << 9)
#define LL_FS_MAKE_FIFO   (1ULL << 10)
#define LL_FS_MAKE_BLOCK  (1ULL << 11)
#define LL_FS_MAKE_SYM    (1ULL << 12)
#define LL_FS_REFER       (1ULL << 13)
#define LL_FS_TRUNCATE    (1ULL << 14)

struct ll_ruleset_attr {
    uint64_t handled_access_fs;
    uint64_t handled_access_net;
};

struct ll_path_beneath_attr {
    uint64_t allowed_access;
    int32_t parent_fd;
} __attribute__((packed));

static inline int ll_create_ruleset(const struct ll_ruleset_attr *attr,
                                    size_t size, uint32_t flags) {
    return (int)syscall(SYS_landlock_create_ruleset, attr, size, flags);
}

static inline int ll_add_rule(int ruleset_fd, uint32_t rule_type,
                              const void *rule_attr, uint32_t flags) {
    return (int)syscall(SYS_landlock_add_rule, ruleset_fd, rule_type, rule_attr, flags);
}

static inline int ll_restrict_self(int ruleset_fd, uint32_t flags) {
    return (int)syscall(SYS_landlock_restrict_self, ruleset_fd, flags);
}

static int add_path_rule(int ruleset_fd, const char *path, uint64_t access_mask) {
    int fd = open(path, O_PATH | O_CLOEXEC);
    if (fd < 0) {
        if (errno == ENOENT) {
            return 0; /* Optional system path absent in container */
        }
        fprintf(stderr, "[agent-landlock] warning: open(%s): %s\n", path, strerror(errno));
        return -1;
    }

    struct stat st;
    if (fstat(fd, &st) == 0 && !S_ISDIR(st.st_mode)) {
        /* For non-directories, Landlock only permits file-scoped access rights */
        access_mask &= (LL_FS_EXECUTE | LL_FS_WRITE_FILE | LL_FS_READ_FILE | LL_FS_TRUNCATE);
    }

    struct ll_path_beneath_attr beneath = {
        .allowed_access = access_mask,
        .parent_fd = fd,
    };

    int rc = ll_add_rule(ruleset_fd, LANDLOCK_RULE_PATH_BENEATH, &beneath, 0);
    int saved = errno;
    close(fd);
    if (rc < 0) {
        fprintf(stderr, "[agent-landlock] landlock_add_rule(%s) failed: %s\n", path, strerror(saved));
        return -1;
    }
    return 0;
}

int main(int argc, char **argv) {
    const char *ro_paths[128];
    const char *rw_paths[128];
    int ro_count = 0;
    int rw_count = 0;
    int allow_fallback = 0;
    int cmd_idx = -1;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--") == 0) {
            cmd_idx = i + 1;
            break;
        } else if (strcmp(argv[i], "--ro") == 0 && i + 1 < argc) {
            if (ro_count < 128) ro_paths[ro_count++] = argv[++i];
        } else if (strcmp(argv[i], "--rw") == 0 && i + 1 < argc) {
            if (rw_count < 128) rw_paths[rw_count++] = argv[++i];
        } else if (strcmp(argv[i], "--allow-fallback") == 0) {
            allow_fallback = 1;
        } else if (strcmp(argv[i], "--probe") == 0) {
            int abi = ll_create_ruleset(NULL, 0, LANDLOCK_CREATE_RULESET_VERSION);
            if (abi < 0) {
                printf("unsupported:%d\n", errno);
                return 75;
            }
            printf("abi:%d\n", abi);
            return 0;
        } else {
            fprintf(stderr, "Usage: %s [--ro path]... [--rw path]... [--allow-fallback] -- <cmd> [args...]\n", argv[0]);
            return 2;
        }
    }

    if (cmd_idx < 0 || cmd_idx >= argc) {
        fprintf(stderr, "Usage: %s [--ro path]... [--rw path]... [--allow-fallback] -- <cmd> [args...]\n", argv[0]);
        return 2;
    }

    int abi = ll_create_ruleset(NULL, 0, LANDLOCK_CREATE_RULESET_VERSION);
    if (abi < 0) {
        if (allow_fallback) {
            execvp(argv[cmd_idx], &argv[cmd_idx]);
            perror("[agent-landlock] execvp");
            return 127;
        }
        fprintf(stderr, "[agent-landlock] Landlock LSM unavailable on host kernel (errno=%d: %s)\n",
                errno, strerror(errno));
        return 75;
    }

    uint64_t fs_ro = LL_FS_EXECUTE | LL_FS_READ_FILE | LL_FS_READ_DIR;
    uint64_t fs_rw = fs_ro | LL_FS_WRITE_FILE | LL_FS_REMOVE_DIR | LL_FS_REMOVE_FILE |
                     LL_FS_MAKE_DIR | LL_FS_MAKE_REG | LL_FS_MAKE_SOCK | LL_FS_MAKE_FIFO |
                     LL_FS_MAKE_SYM;
    if (abi >= 2) {
        fs_rw |= LL_FS_REFER;
    }
    if (abi >= 3) {
        fs_rw |= LL_FS_TRUNCATE;
    }

    struct ll_ruleset_attr attr = {
        .handled_access_fs = fs_rw,
        .handled_access_net = 0,
    };

    /* Pass only handled_access_fs size (8 bytes) for maximum ABI v1-v5 compatibility */
    int ruleset_fd = ll_create_ruleset(&attr, sizeof(uint64_t), 0);
    if (ruleset_fd < 0) {
        perror("[agent-landlock] landlock_create_ruleset");
        return 1;
    }

    for (int i = 0; i < ro_count; i++) {
        add_path_rule(ruleset_fd, ro_paths[i], fs_ro);
    }
    for (int i = 0; i < rw_count; i++) {
        add_path_rule(ruleset_fd, rw_paths[i], fs_rw);
    }

    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0) {
        perror("[agent-landlock] prctl(PR_SET_NO_NEW_PRIVS)");
        close(ruleset_fd);
        return 1;
    }

    if (ll_restrict_self(ruleset_fd, 0) < 0) {
        perror("[agent-landlock] landlock_restrict_self");
        close(ruleset_fd);
        return 1;
    }
    close(ruleset_fd);

    execvp(argv[cmd_idx], &argv[cmd_idx]);
    perror("[agent-landlock] execvp");
    return 127;
}
