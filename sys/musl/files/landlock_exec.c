/*
 * this attempts to sandbox programs with landlock before execution (no promises)
 *
 * every way musl can start a program ends up in execve, so this is, in theory, a
 * good spot to call __landlock_exec prior to the actual syscall
 *
 * this looks for a policy for the binary that is being executed and applies it to
 * the calling process, the program will then replace that process and is stuck with
 * the restrictions, which are also inherited by any children it may have
 *  
 * due to the fact that this hacky bullshit happens prior to the program existing,
 * how it was built shouldn't matter, so in theory static/go/prebuilt bins are
 * confined the same way as binaries built on basix
 *
 * some info about these "policies,"
 *      /etc/landlock.d/<name>   for bins root owns, <name> being the last part of the path
 *                               that was executed, so symlinks like for busybox and shit
 *                               go by their own names
 *      /etc/landlock.d/.foreign for everything else, whatever it may be
 *
 * if one of these files doesn't exist, the binary being executed isn't confined
 * the point of this is more just restricting specific things that warrant sandboxing
 * as opposed to just literally everything on the system, firefox for example would
 * warrant a sandbox
 *
 * a policy is meant to have one "directive" per line, blank lines and any comments prefixed
 * with # get skipped
 *      ro <path>       binary can read files and list dirs in <path>
 *      rx <path>       read only + execute in <path>
 *      rw <path>       read, write, create, remove, rename, and device ioctls in <path>
 *      unix <path>     connect to socket files (works with ABI 9+)
 *      argv <access>   one of the above for every argument that is an existing path
 *      nonet           no tcp, no udp either with ABI 10+
 *      scoped          no signals or abstract sockets to anything outside
 *
 * what this *cannot* do, if a process isnt restricted yet and makes the execve call itself,
 * it will never hit this
 *
 * this might be running as part of a child via vfork or by posix_spawn on a small stack,
 * in which case memory is shared with its parent; no malloc, no stdio, nothing static that may
 * be written to, and buffers should be pretty fuckin small
 *
 * thank you to the friends of mine that audited this and bikeshedded with me to make sure i'm
 * not doing anything *too* stupid
 */
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <unistd.h>
#include "syscall.h"

#define POLICY_DIR "/etc/landlock.d/"
#define FOREIGN_POLICY ".foreign"
#define LIBC_PATH "/usr/lib/libc.so"

/* the largest possible policy is 1 byte less than this */
#define POLICY_MAX 2047

/* ABI 7 is the oldest one worth supporting because older cant log what got denied */
#define ABI_MIN 7

/*
 * everything from this point to the path_rule struct is from linux/landlock.h,
 * musl can't use kernel headers to build itself
 * this is kernel ABI so in theory it should never change
*/

/* things that can be done to a file or dir */
enum {
    FS_EXECUTE = 1 << 0,
    FS_WRITE_FILE = 1 << 1,
    FS_READ_FILE = 1 << 2,
    FS_READ_DIR = 1 << 3,
    FS_REMOVE_DIR = 1 << 4,
    FS_REMOVE_FILE = 1 << 5,
    FS_MAKE_CHAR = 1 << 6,
    FS_MAKE_DIR = 1 << 7,
    FS_MAKE_REG = 1 << 8,
    FS_MAKE_SOCK = 1 << 9,
    FS_MAKE_FIFO = 1 << 10,
    FS_MAKE_BLOCK = 1 << 11,
    FS_MAKE_SYM = 1 << 12,
    FS_REFER = 1 << 13, /* rename or link between dirs */
    FS_TRUNCATE = 1 << 14,
    FS_IOCTL_DEV = 1 << 15,
    FS_RESOLVE_UNIX = 1 << 16 /* connect to a socket file, ABI 9+ */
};

enum {
    NET_BIND_TCP = 1 << 0,
    NET_CONNECT_TCP = 1 << 1,
    NET_BIND_UDP = 1 << 2, /* ABI 10+ */
    NET_CONNECT_SEND_UDP = 1 << 3 /* ABI 10+ */
};

enum {
    SCOPE_ABSTRACT_UNIX_SOCKET = 1 << 0,
    SCOPE_SIGNAL = 1 << 1
};

enum {
    CREATE_RULESET_VERSION = 1 << 0, /* landlock_create_ruleset, only return the ABI */
    RULE_PATH_BENEATH = 1, /* landlock_add_rule, the rule is a struct path_rule */
    LOG_NEW_EXEC_ON = 1 << 1 /* landlock_restrict_self, continue logging post exec */
};

/* things a ruleset denies unless a rule overrides it */
struct ruleset {
    uint64_t fs;
    uint64_t net;
    uint64_t scoped;
};

/* this allows access to whatever fd is and everything under it, the kernel doesnt want padding */
struct path_rule {
    uint64_t access;
    int32_t fd;
} __attribute__((__packed__));

/* what the directive entries actually stand for */
enum {
    RO = FS_READ_FILE | FS_READ_DIR,
    RX = RO | FS_EXECUTE,
    RW = RO | FS_WRITE_FILE | FS_REMOVE_DIR | FS_REMOVE_FILE | FS_MAKE_CHAR | FS_MAKE_DIR |
        FS_MAKE_REG | FS_MAKE_SOCK | FS_MAKE_FIFO | FS_MAKE_BLOCK | FS_MAKE_SYM | FS_REFER |
        FS_TRUNCATE | FS_IOCTL_DEV,
    UNIX = FS_RESOLVE_UNIX,

    /* the ones that only matter for files */
    FILE_ONLY = FS_EXECUTE | FS_WRITE_FILE | FS_READ_FILE | FS_TRUNCATE | FS_IOCTL_DEV |
        FS_RESOLVE_UNIX
};

/* shit we need to turn a line in a policy into a rule */
struct context {
    int ruleset; /* fd of the ruleset being filled in */
    int home; /* fd of $HOME, negative if there isn't one */
    uint64_t known; /* every FS_* this kernel has, itll reject any others */
    char *const *argv; /* of the program about to run */
};

/*
 * allow access to a path, the path is relative to the dir its at if its not absolute
 *
 * this will return 0 if that worked or path cant be opened, probably because it doesnt exist
*/
static int allow(const struct context *ctx, int at, const char *path, uint64_t access) {
    struct path_rule rule;
    struct stat st;
    int ret = 0;

    /* O_PATH only gets a handle, read perms arent needed and nothing is
     * triggered by opening it*/
    rule.fd = __syscall(SYS_openat, at, path, O_PATH | O_CLOEXEC);
    if (rule.fd < 0) {
        return 0;
    }

    rule.access = access & ctx->known;
    if (fstat(rule.fd, &st) == 0 && !S_ISDIR(st.st_mode)) {
        rule.access &= FILE_ONLY;
    }

    /* there might not be anything left and an empty rule is an error */
    if (rule.access != 0) {
        ret = __syscall(SYS_landlock_add_rule, ctx->ruleset, RULE_PATH_BENEATH, &rule, 0);
    }
    __syscall(SYS_close, rule.fd);

    /* pipes and memfds and shit cant have rules but landlock doesnt restrict those anyway */
    if (ret == -EBADFD) {
        return 0;
    }
    return ret;
}

/* what the directive `name` allows, 0 if there's no such thing */
static uint64_t access_from_name(const char *name) {
    if (strcmp(name, "ro") == 0) {
        return RO;
    }
    if (strcmp(name, "rx") == 0) {
        return RX;
    }
    if (strcmp(name, "rw") == 0) {
        return RW;
    }
    if (strcmp(name, "unix") == 0) {
        return UNIX;
    }
    return 0;
}

/* "argv <access>", arguments that arent paths dont exist as files so skip */
static int allow_argv(const struct context *ctx, uint64_t access) {
    int ret = 0;
    int i;

    /* linux is fine with both of these missing */
    if (ctx->argv == NULL || ctx->argv[0] == NULL) {
        return 0;
    }

    for (i = 1; ret == 0 && ctx->argv[i] != NULL; i++) {
        ret = allow(ctx, AT_FDCWD, ctx->argv[i], access);
    }
    return ret;
}

/* "<access> <path>" */
static int allow_path(const struct context *ctx, const char *path, uint64_t access) {
    if (path[0] == '/' || path[0] == '.') {
        return allow(ctx, AT_FDCWD, path, access);
    }

    /* ~ and ~/whatever, but not ~user */
    if (path[0] == '~' && (path[1] == '\0' || path[1] == '/')) {
        if (ctx->home < 0) {
            return 0;
        }

        /* rest is opened relative to $HOME which means theres no need to build the
         * full path, if theres not shit after the ~ or ~/ then its just $HOME */
        path += path[1] == '/' ? 2 : 1;
        return allow(ctx, ctx->home, path[0] != '\0' ? path : ".", access);
    }

    /* anything else is probably a fuckup in the config */
    return -EINVAL;
}

/* a line in a policy, splits this inplace */
static int apply_line(const struct context *ctx, char *line) {
    char *arg;
    uint64_t access;

    if (line[0] == '\0' || line[0] == '#') {
        return 0;
    }

    /* create_rulset has already handled nonet and scoped */
    if (strcmp(line, "nonet") == 0 || strcmp(line, "scoped") == 0) {
        return 0;
    }

    /* a path might have more spaces but split at the first space */
    arg = line + strcspn(line, " ");
    if (*arg != '\0') {
        *arg = '\0';
        arg++;
    }

    if (strcmp(line, "argv") == 0) {
        access = access_from_name(arg);
        return access != 0 ? allow_argv(ctx, access) : -EINVAL;
    }

    access = access_from_name(line);
    return access != 0 ? allow_path(ctx, arg, access) : -EINVAL;
}

/* this applies every line in a policy, will stop at the first that fails */
static int apply_lines(const struct context *ctx, char *line) {
    char *end;
    int ret = 0;

    while (ret == 0 && *line != '\0') {
        end = line + strcspn(line, "\n");
        if (*end != '\0') {
            *end = '\0';
            end++;
        }
        ret = apply_line(ctx, line);
        line = end;
    }
    return ret;
}

/*
 * this shits out the policy at path into buf which can fit POLICY_MAX + 2 bytes, returns
 * -ENOENT if theres not one
 *
 *  buf starts with a newline thats not part of the file so every line has one infront of it
 *  including the first, create_ruleset needs this
*/
static int read_policy(const char *path, char *buf) {
    int fd = __sys_open(path, O_RDONLY | O_CLOEXEC);
    int len;

    if (fd < 0) {
        return fd;
    }

    /* reading one more than is accepted is how a policy that is too long is picked up
     * using only the start of it would drop rules silently */
    len = __syscall(SYS_read, fd, buf + 1, POLICY_MAX + 1);
    __syscall(SYS_close, fd);
    if (len < 0) {
        return len;
    }
    if (len > POLICY_MAX) {
        return -EFBIG;
    }

    buf[0] = '\n';
    buf[len + 1] = '\0';
    return 0;
}

/*
 * create a ruleset that denis everything and return its fd
 *
 * its only possible to restrict net/scope here, cant be done with a rule later
 * so this has to look for nonet and scoped before the policy is ran through
 * something like "nonetwork" would match too but apply_line will reject it
*/
static int create_ruleset(const char *policy, int abi, uint64_t known) {
    struct ruleset rules = { .fs = known };

    if (strstr(policy, "\nnonet") != NULL) {
        rules.net = NET_BIND_TCP | NET_CONNECT_TCP;
        if (abi >= 10) {
            rules.net |= NET_BIND_UDP | NET_CONNECT_SEND_UDP;
        }
    }
    if (strstr(policy, "\nscoped") != NULL) {
        rules.scoped = SCOPE_ABSTRACT_UNIX_SOCKET | SCOPE_SIGNAL;
    }

    return __syscall(SYS_landlock_create_ruleset, &rules, sizeof rules, 0);
}

/* fd of $HOME from the env the bin will have or returns negative */
static int open_home(char *const *envp) {
    if (envp == NULL) {
        return -1;
    }

    for (; *envp != NULL; envp++) {
        /* only an absolute path makes sense here */
        if (strncmp(*envp, "HOME=/", 6) == 0) {
            return __sys_open(*envp + 5, O_PATH | O_CLOEXEC | O_DIRECTORY);
        }
    }
    return -1;
}

/* restrict this process to the ruleset, should be no way out of this */
static int enforce(int ruleset, const char *name) {
    int ret;

    /* the kernel logs denials with the same name the process has rn which is still
     * that of whatever is starting the program, exec sets this anyway */
    __syscall(SYS_prctl, PR_SET_NAME, name, 0, 0, 0);

    ret = __syscall(SYS_landlock_restrict_self, ruleset, LOG_NEW_EXEC_ON);
    if (ret == -EPERM) {
        /* without privs those that suid slop would give has to be given up first, otherwise
         * this could be used to fuck them up
         * root doesnt need to so this isnt done unless the kernel insists */
        __syscall(SYS_prctl, PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
        ret = __syscall(SYS_landlock_restrict_self, ruleset, LOG_NEW_EXEC_ON);
    }
    return ret;
}

/* read the policy at path and restrict a process to it, program is whats going to be run */
static int confine(const char *path, const char *program, const char *name, char *const *argv, char *const *envp) {
    char policy[POLICY_MAX + 2];
    struct context ctx;
    int abi, ret;

    /* this happens before reading out a policy so a broken one cant get in the way when landlock isnt
     * enabled, this is a way out if someones fucked it via kernel parameters */
    abi = __syscall(SYS_landlock_create_ruleset, 0, 0, CREATE_RULESET_VERSION);
    if (abi < ABI_MIN) {
        return 0;
    }

    ret = read_policy(path, policy);
    if (ret != 0) {
        /* no policy = no restrictions */
        return ret == -ENOENT ? 0 : ret;
    }

    ctx.known = RX | RW;
    if (abi >= 9) {
        ctx.known |= UNIX;
    }
    ctx.argv = argv;
    ctx.ruleset = create_ruleset(policy, abi, ctx.known);
    if (ctx.ruleset < 0) {
        return ctx.ruleset;
    }
    ctx.home = open_home(envp);

    /* nothing would be able to start without these so no policy needs to list them,
     *      /usr        dynamic linker, libs, script interpreters
     *      POLICY_DIR  for whatever the program starts to find its own policy
     *      the bin     dont really know for sure that its in /usr */
    ret = allow(&ctx, AT_FDCWD, "/usr", RX);
    if (ret == 0) {
        ret = allow(&ctx, AT_FDCWD, POLICY_DIR, RO);
    }
    if (ret == 0) {
        ret = allow(&ctx, AT_FDCWD, program, RX);
    }
    if (ret == 0) {
        ret = apply_lines(&ctx, policy);
    }
    if (ret == 0) {
        ret = enforce(ctx.ruleset, name);
    }

    if (ctx.home >= 0) {
        __syscall(SYS_close, ctx.home);
    }
    __syscall(SYS_close, ctx.ruleset);
    return ret;
}

/* "landlock: can't apply <path>" on stderr */
static void complain(const char *path) {
    static const char message[] = "landlock: can't apply ";

    __syscall(SYS_write, STDERR_FILENO, message, sizeof message - 1);
    __syscall(SYS_write, STDERR_FILENO, path, strlen(path));
    __syscall(SYS_write, STDERR_FILENO, "\n", 1);
}

/*
 * whether or not st is libc.so which is also the dynamic linker
 *
 * "ld-musl-x86-64.so.1 ./bin" runs bin without another exec so only the linker would
 * be checked, this compares the file and not the name because anyone can make a symlink
 * to it called whatever else
*/
static int is_dynamic_linker(const struct stat *st) {
    struct stat libc;

    return stat(LIBC_PATH, &libc) == 0 && st->st_dev == libc.st_dev && st->st_ino == libc.st_ino;
}

/*
 * called by execve with its own args right before the syscall returns 0 to go ahead w that
 * or a negative errno to fail with instead
*/
hidden int __landlock_exec(const char *path, char *const *argv, char *const *envp) {
    char policy_path[sizeof POLICY_DIR + NAME_MAX] = POLICY_DIR;
    const char *slash = strrchr(path, '/');
    const char *name = slash != NULL ? slash + 1 : path;
    struct stat st;
    int foreign, ret;

    /* if the exec is going to fail just let it, the caller might want to do something else
     * and restrictions cant be undone, this is what a shell does going through $PATH
     * AT_EACCESS because exec goes by the effective user and access() does not */
    if (stat(path, &st) != 0 || !S_ISREG(st.st_mode) || faccessat(AT_FDCWD, path, X_OK, AT_EACCESS) != 0) {
        return 0;
    }

    /* anything a user other than root couldve put there or changed is considered
     * foreign, its name doesn't mean anything in that case, otherwise calling it "sh"
     * would be a way to circumvent this */
    foreign = st.st_uid != 0 || (st.st_mode & (S_IWGRP | S_IWOTH)) != 0 || is_dynamic_linker(&st);

    /* this fits, stat would have failed for a name thats longer than NAME_MAX*/
    strcat(policy_path, foreign ? FOREIGN_POLICY : name);

    ret = confine(policy_path, path, name, argv, envp);

    /* 16 policies deep already, look at the top of this file
     * only landlock_restrict_self returns this so it cant be like, mistaken for an issue
     * with the policy */
    if (ret == -E2BIG && !foreign) {
        return 0;
    }
    if (ret != 0) {
        complain(policy_path);
        return -EACCES;
    }
    return 0;
}
