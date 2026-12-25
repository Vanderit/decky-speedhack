#define _GNU_SOURCE
#include <dlfcn.h>
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/ptrace.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef NT_X86_XSTATE
#define NT_X86_XSTATE 0x202
#endif

typedef struct {
    __attribute__((aligned(64))) uint8_t xstate[4096];
    size_t xstate_len;
    struct user_fpregs_struct fpregs;
    int mode; /* 0 = none, 1 = fpregs, 2 = xstate (AVX/YMM/XMM/x87) */
} SavedFpState;

static void save_fp_state(pid_t pid, SavedFpState *st) {
    memset(st, 0, sizeof(*st));
    struct iovec iov;
    iov.iov_base = st->xstate;
    iov.iov_len = sizeof(st->xstate);
    if (ptrace(PTRACE_GETREGSET, pid, (void *)(uintptr_t)NT_X86_XSTATE, &iov) == 0 && iov.iov_len > 0) {
        st->xstate_len = iov.iov_len;
        st->mode = 2;
        return;
    }
    if (ptrace(PTRACE_GETFPREGS, pid, NULL, &st->fpregs) == 0) {
        st->mode = 1;
    }
}

static void restore_fp_state(pid_t pid, const SavedFpState *st) {
    if (st->mode == 2) {
        struct iovec iov;
        iov.iov_base = (void *)st->xstate;
        iov.iov_len = st->xstate_len;
        ptrace(PTRACE_SETREGSET, pid, (void *)(uintptr_t)NT_X86_XSTATE, &iov);
    } else if (st->mode == 1) {
        ptrace(PTRACE_SETFPREGS, pid, NULL, (void *)&st->fpregs);
    }
}

#if !defined(__x86_64__)
#error "injector.c must be built as x86_64 Linux (supports injecting both 64-bit and 32-bit targets)"
#endif

/* i386 syscall numbers */
#define I386_SYS_MMAP2  192
#define I386_SYS_MUNMAP 91

static void json_escape_print(const char *s) {
    for (; s && *s; s++) {
        unsigned char c = (unsigned char)*s;
        if (c == '"' || c == '\\') {
            putchar('\\');
            putchar((int)c);
        } else if (c == '\n') {
            fputs("\\n", stdout);
        } else if (c == '\r') {
            fputs("\\r", stdout);
        } else if (c == '\t') {
            fputs("\\t", stdout);
        } else if (c < 0x20) {
            printf("\\u%04x", c);
        } else {
            putchar((int)c);
        }
    }
}

static void json_err(const char *msg) {
    fputs("{\"ok\":false,\"error\":\"", stdout);
    json_escape_print(msg);
    fputs("\"}\n", stdout);
}

static void json_err_errno(const char *prefix, int err) {
    char buf[512];
    snprintf(buf, sizeof(buf), "%s: %s (errno=%d)", prefix, strerror(err), err);
    json_err(buf);
}

static int is_benign_async_signal(int sig) {
    switch (sig) {
        case SIGALRM:
        case SIGUSR1:
        case SIGUSR2:
        case SIGCHLD:
        case SIGWINCH:
        case SIGCONT:
        case SIGURG:
        case SIGPROF:
        case SIGVTALRM:
        case SIGPWR:
        case SIGXCPU:
            return 1;
        default:
            return 0;
    }
}

static int wait_for_stop(pid_t pid, int *status_out) {
    int status = 0;
    for (;;) {
        pid_t r = waitpid(pid, &status, 0);
        if (r < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (WIFSTOPPED(status)) {
            if (status_out) *status_out = status;
            return 0;
        }
        if (WIFEXITED(status) || WIFSIGNALED(status)) {
            return -2;
        }
    }
}

/* Wait specifically for SIGSTOP after PTRACE_ATTACH, forwarding any unrelated async signals */
static int wait_for_attach_sigstop(pid_t pid) {
    for (int tries = 0; tries < 64; tries++) {
        int status = 0;
        int rc = wait_for_stop(pid, &status);
        if (rc != 0) return rc;
        int sig = WSTOPSIG(status);
        if (sig == SIGSTOP) {
            return 0;
        }
        if (ptrace(PTRACE_CONT, pid, NULL, (void *)(long)sig) != 0) {
            return -1;
        }
    }
    return -1;
}

static const char *path_basename(const char *path) {
    const char *slash = strrchr(path, '/');
    return slash ? (slash + 1) : path;
}

static int match_lib_name(const char *mapped_path, const char *target_base, int exact) {
    const char *base = path_basename(mapped_path);
    if (exact) {
        return strcmp(base, target_base) == 0;
    }
    size_t tlen = strlen(target_base);
    return strncmp(base, target_base, tlen) == 0;
}

/* Find mapping in /proc/<pid>/maps matching basename (or prefix if exact==0). */
static int find_mapping(pid_t pid, const char *base_pat, int exact, int require_exec,
                        int require_offset_zero, uintptr_t *start_out, uintptr_t *end_out,
                        char *path_out, size_t path_cap) {
    char maps_path[64];
    snprintf(maps_path, sizeof(maps_path), "/proc/%d/maps", (int)pid);
    FILE *f = fopen(maps_path, "r");
    if (!f) return -1;

    char line[1024];
    int found = 0;
    while (fgets(line, sizeof(line), f)) {
        unsigned long long start = 0, end = 0, offset = 0;
        char perms[16] = {0};
        char mapped[512] = {0};
        int n = sscanf(line, "%llx-%llx %15s %llx %*s %*s %511[^\n]", &start, &end, perms, &offset, mapped);
        if (n < 5) continue;
        if (require_offset_zero && offset != 0) continue;
        if (require_exec && strchr(perms, 'x') == NULL) continue;

        char *p = mapped;
        while (*p == ' ') p++;
        if (!match_lib_name(p, base_pat, exact)) continue;

        if (start_out) *start_out = (uintptr_t)start;
        if (end_out) *end_out = (uintptr_t)end;
        if (path_out && path_cap > 0) {
            strncpy(path_out, p, path_cap - 1);
            path_out[path_cap - 1] = '\0';
        }
        found = 1;
        break;
    }
    fclose(f);
    return found ? 0 : -1;
}

static int find_libc_mapping(pid_t pid, uintptr_t *base_out, char *path_out, size_t path_cap) {
    if (find_mapping(pid, "libc.so", 0, 0, 1, base_out, NULL, path_out, path_cap) == 0) {
        return 0;
    }
    return find_mapping(pid, "libc-2.", 0, 0, 1, base_out, NULL, path_out, path_cap);
}

static int find_libdl_mapping(pid_t pid, uintptr_t *base_out, char *path_out, size_t path_cap) {
    if (find_mapping(pid, "libdl.so", 0, 0, 1, base_out, NULL, path_out, path_cap) == 0) {
        return 0;
    }
    return find_mapping(pid, "libdl-2.", 0, 0, 1, base_out, NULL, path_out, path_cap);
}

static int is_already_loaded(pid_t pid, const char *so_name) {
    char maps_path[64];
    snprintf(maps_path, sizeof(maps_path), "/proc/%d/maps", (int)pid);
    FILE *f = fopen(maps_path, "r");
    if (!f) return 0;

    char line[1024];
    int found = 0;
    while (fgets(line, sizeof(line), f)) {
        if (strstr(line, so_name)) {
            found = 1;
            break;
        }
    }
    fclose(f);
    return found;
}

static int detect_elf_class(const char *elf_path, int *is_32_out) {
    int fd = open(elf_path, O_RDONLY);
    if (fd < 0) return -1;
    unsigned char ident[EI_NIDENT];
    ssize_t r = read(fd, ident, sizeof(ident));
    close(fd);
    if (r < (ssize_t)sizeof(ident)) return -1;
    if (memcmp(ident, ELFMAG, SELFMAG) != 0) return -1;
    if (ident[EI_CLASS] == ELFCLASS32) {
        *is_32_out = 1;
        return 0;
    }
    if (ident[EI_CLASS] == ELFCLASS64) {
        *is_32_out = 0;
        return 0;
    }
    return -1;
}

static int range_valid(size_t file_size, uint64_t off, uint64_t sz) {
    if (off > (uint64_t)file_size) return 0;
    if (sz > (uint64_t)file_size - off) return 0;
    return 1;
}

static int find_elf64_symbol_offset(const uint8_t *buf, size_t fsz, const char *sym_name, uintptr_t *off_out) {
    if (fsz < sizeof(Elf64_Ehdr)) return -1;
    const Elf64_Ehdr *eh = (const Elf64_Ehdr *)buf;
    if (eh->e_shoff == 0 || eh->e_shnum == 0 || eh->e_shentsize < sizeof(Elf64_Shdr)) return -1;

    uint64_t sh_table_sz = (uint64_t)eh->e_shnum * (uint64_t)eh->e_shentsize;
    if (!range_valid(fsz, eh->e_shoff, sh_table_sz)) return -1;

    const Elf64_Sym *dynsym = NULL;
    size_t dynsym_count = 0;
    const char *dynstr = NULL;
    size_t dynstr_sz = 0;

    for (uint16_t i = 0; i < eh->e_shnum; i++) {
        const Elf64_Shdr *sh = (const Elf64_Shdr *)(buf + eh->e_shoff + (size_t)i * eh->e_shentsize);
        if (sh->sh_type != SHT_DYNSYM) continue;
        if (sh->sh_link >= eh->e_shnum) return -1;
        if (!range_valid(fsz, sh->sh_offset, sh->sh_size)) return -1;

        const Elf64_Shdr *str_sh = (const Elf64_Shdr *)(buf + eh->e_shoff + (size_t)sh->sh_link * eh->e_shentsize);
        if (!range_valid(fsz, str_sh->sh_offset, str_sh->sh_size)) return -1;

        dynsym = (const Elf64_Sym *)(buf + sh->sh_offset);
        dynsym_count = (size_t)(sh->sh_size / sizeof(Elf64_Sym));
        dynstr = (const char *)(buf + str_sh->sh_offset);
        dynstr_sz = (size_t)str_sh->sh_size;
        break;
    }
    if (!dynsym || !dynstr || dynstr_sz == 0) return -1;

    uint64_t min_vaddr = UINT64_MAX;
    if (eh->e_phoff && eh->e_phnum && eh->e_phentsize >= sizeof(Elf64_Phdr)) {
        uint64_t ph_table_sz = (uint64_t)eh->e_phnum * (uint64_t)eh->e_phentsize;
        if (!range_valid(fsz, eh->e_phoff, ph_table_sz)) return -1;
        for (uint16_t i = 0; i < eh->e_phnum; i++) {
            const Elf64_Phdr *ph = (const Elf64_Phdr *)(buf + eh->e_phoff + (size_t)i * eh->e_phentsize);
            if (ph->p_type == PT_LOAD && ph->p_vaddr < min_vaddr) {
                min_vaddr = ph->p_vaddr;
            }
        }
    }
    if (min_vaddr == UINT64_MAX) min_vaddr = 0;

    for (size_t i = 0; i < dynsym_count; i++) {
        if (dynsym[i].st_shndx == SHN_UNDEF || dynsym[i].st_value == 0) continue;
        if (dynsym[i].st_name >= dynstr_sz) continue;
        const char *name = dynstr + dynsym[i].st_name;
        if (strnlen(name, dynstr_sz - dynsym[i].st_name) == dynstr_sz - dynsym[i].st_name) continue;
        if (strcmp(name, sym_name) == 0) {
            if (dynsym[i].st_value < min_vaddr) continue;
            *off_out = (uintptr_t)(dynsym[i].st_value - min_vaddr);
            return 0;
        }
    }
    return -1;
}

static int find_elf32_symbol_offset(const uint8_t *buf, size_t fsz, const char *sym_name, uintptr_t *off_out) {
    if (fsz < sizeof(Elf32_Ehdr)) return -1;
    const Elf32_Ehdr *eh = (const Elf32_Ehdr *)buf;
    if (eh->e_shoff == 0 || eh->e_shnum == 0 || eh->e_shentsize < sizeof(Elf32_Shdr)) return -1;

    uint64_t sh_table_sz = (uint64_t)eh->e_shnum * (uint64_t)eh->e_shentsize;
    if (!range_valid(fsz, eh->e_shoff, sh_table_sz)) return -1;

    const Elf32_Sym *dynsym = NULL;
    size_t dynsym_count = 0;
    const char *dynstr = NULL;
    size_t dynstr_sz = 0;

    for (uint16_t i = 0; i < eh->e_shnum; i++) {
        const Elf32_Shdr *sh = (const Elf32_Shdr *)(buf + eh->e_shoff + (size_t)i * eh->e_shentsize);
        if (sh->sh_type != SHT_DYNSYM) continue;
        if (sh->sh_link >= eh->e_shnum) return -1;
        if (!range_valid(fsz, sh->sh_offset, sh->sh_size)) return -1;

        const Elf32_Shdr *str_sh = (const Elf32_Shdr *)(buf + eh->e_shoff + (size_t)sh->sh_link * eh->e_shentsize);
        if (!range_valid(fsz, str_sh->sh_offset, str_sh->sh_size)) return -1;

        dynsym = (const Elf32_Sym *)(buf + sh->sh_offset);
        dynsym_count = (size_t)(sh->sh_size / sizeof(Elf32_Sym));
        dynstr = (const char *)(buf + str_sh->sh_offset);
        dynstr_sz = (size_t)str_sh->sh_size;
        break;
    }
    if (!dynsym || !dynstr || dynstr_sz == 0) return -1;

    uint32_t min_vaddr = UINT32_MAX;
    if (eh->e_phoff && eh->e_phnum && eh->e_phentsize >= sizeof(Elf32_Phdr)) {
        uint64_t ph_table_sz = (uint64_t)eh->e_phnum * (uint64_t)eh->e_phentsize;
        if (!range_valid(fsz, eh->e_phoff, ph_table_sz)) return -1;
        for (uint16_t i = 0; i < eh->e_phnum; i++) {
            const Elf32_Phdr *ph = (const Elf32_Phdr *)(buf + eh->e_phoff + (size_t)i * eh->e_phentsize);
            if (ph->p_type == PT_LOAD && ph->p_vaddr < min_vaddr) {
                min_vaddr = ph->p_vaddr;
            }
        }
    }
    if (min_vaddr == UINT32_MAX) min_vaddr = 0;

    for (size_t i = 0; i < dynsym_count; i++) {
        if (dynsym[i].st_shndx == SHN_UNDEF || dynsym[i].st_value == 0) continue;
        if (dynsym[i].st_name >= dynstr_sz) continue;
        const char *name = dynstr + dynsym[i].st_name;
        if (strnlen(name, dynstr_sz - dynsym[i].st_name) == dynstr_sz - dynsym[i].st_name) continue;
        if (strcmp(name, sym_name) == 0) {
            if (dynsym[i].st_value < min_vaddr) continue;
            *off_out = (uintptr_t)(dynsym[i].st_value - min_vaddr);
            return 0;
        }
    }
    return -1;
}

static int find_elf_symbol_offset(const char *elf_path, const char *sym_name,
                                  int *is_32_out, uintptr_t *off_out) {
    int fd = open(elf_path, O_RDONLY);
    if (fd < 0) return -1;

    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size < (off_t)EI_NIDENT) {
        close(fd);
        return -1;
    }

    size_t fsz = (size_t)st.st_size;
    uint8_t *buf = (uint8_t *)mmap(NULL, fsz, PROT_READ, MAP_PRIVATE, fd, 0);
    close(fd);
    if (buf == MAP_FAILED) return -1;

    int rc = -1;
    if (memcmp(buf, ELFMAG, SELFMAG) == 0) {
        if (buf[EI_CLASS] == ELFCLASS64) {
            if (is_32_out) *is_32_out = 0;
            rc = find_elf64_symbol_offset(buf, fsz, sym_name, off_out);
        } else if (buf[EI_CLASS] == ELFCLASS32) {
            if (is_32_out) *is_32_out = 1;
            rc = find_elf32_symbol_offset(buf, fsz, sym_name, off_out);
        }
    }

    munmap(buf, fsz);
    return rc;
}

static int ptrace_write_mem(pid_t pid, uintptr_t addr, const void *data, size_t len) {
    char mem_path[64];
    snprintf(mem_path, sizeof(mem_path), "/proc/%d/mem", (int)pid);
    int fd = open(mem_path, O_RDWR);
    if (fd >= 0) {
        ssize_t w = pwrite(fd, data, len, (off_t)addr);
        close(fd);
        if (w == (ssize_t)len) return 0;
    }

    const uint8_t *p = (const uint8_t *)data;
    size_t i = 0;
    while (i < len) {
        unsigned long word = 0;
        size_t chunk = len - i;
        if (chunk >= sizeof(word)) {
            memcpy(&word, p + i, sizeof(word));
        } else {
            errno = 0;
            long existing = ptrace(PTRACE_PEEKTEXT, pid, (void *)(addr + i), NULL);
            if (existing == -1 && errno != 0) return -1;
            word = (unsigned long)existing;
            memcpy(&word, p + i, chunk);
        }
        if (ptrace(PTRACE_POKETEXT, pid, (void *)(addr + i), (void *)word) != 0) {
            return -1;
        }
        i += sizeof(word);
    }
    return 0;
}

static int ptrace_read_mem(pid_t pid, uintptr_t addr, void *out, size_t len) {
    char mem_path[64];
    snprintf(mem_path, sizeof(mem_path), "/proc/%d/mem", (int)pid);
    int fd = open(mem_path, O_RDONLY);
    if (fd >= 0) {
        ssize_t r = pread(fd, out, len, (off_t)addr);
        close(fd);
        if (r == (ssize_t)len) return 0;
    }

    uint8_t *p = (uint8_t *)out;
    size_t i = 0;
    while (i < len) {
        errno = 0;
        long word = ptrace(PTRACE_PEEKTEXT, pid, (void *)(addr + i), NULL);
        if (word == -1 && errno != 0) return -1;
        size_t chunk = len - i;
        if (chunk > sizeof(word)) chunk = sizeof(word);
        memcpy(p + i, &word, chunk);
        i += chunk;
    }
    return 0;
}

/* Scan an executable range of the target for `0F 05` (syscall) or `CD 80` (int 0x80). */
static int scan_range_for_gadget(pid_t pid, uintptr_t start, uintptr_t end,
                                 uint8_t b0, uint8_t b1, uintptr_t *gadget_out) {
    if (end <= start + 2) return -1;
    uint8_t buf[4096];
    uintptr_t addr = start;
    uint8_t prev = 0;
    int have_prev = 0;

    while (addr < end) {
        size_t to_read = (size_t)(end - addr);
        if (to_read > sizeof(buf)) to_read = sizeof(buf);
        if (ptrace_read_mem(pid, addr, buf, to_read) != 0) {
            break;
        }
        if (have_prev && prev == b0 && buf[0] == b1) {
            *gadget_out = addr - 1;
            return 0;
        }
        for (size_t i = 0; i + 1 < to_read; i++) {
            if (buf[i] == b0 && buf[i + 1] == b1) {
                *gadget_out = addr + i;
                return 0;
            }
        }
        prev = buf[to_read - 1];
        have_prev = 1;
        addr += to_read;
    }
    return -1;
}

static uintptr_t find_syscall_gadget(pid_t pid, int is_32) {
    uint8_t b0 = is_32 ? 0xCD : 0x0F;
    uint8_t b1 = is_32 ? 0x80 : 0x05;

    static const char *const candidates[] = { "libc.so", "libc-2.", "ld-linux", "[vdso]" };
    for (size_t i = 0; i < sizeof(candidates) / sizeof(candidates[0]); i++) {
        uintptr_t start = 0, end = 0;
        int exact = (candidates[i][0] == '[');
        if (find_mapping(pid, candidates[i], exact, 1, 0, &start, &end, NULL, 0) == 0) {
            uintptr_t g = 0;
            if (scan_range_for_gadget(pid, start, end, b0, b1, &g) == 0) {
                return g;
            }
        }
    }
    return 0;
}

static int is_syscall_error(int is_32, unsigned long ret) {
    if (is_32) {
        return (uint32_t)ret >= 0xFFFFF001u;
    }
    return ret >= (unsigned long)-4095L;
}

static int remote_syscall(pid_t pid, const struct user_regs_struct *saved_regs, int is_32,
                          uintptr_t gadget_addr, long nr,
                          unsigned long a1, unsigned long a2, unsigned long a3,
                          unsigned long a4, unsigned long a5, unsigned long a6,
                          unsigned long *ret_out) {
    struct user_regs_struct r = *saved_regs;
    r.orig_rax = (unsigned long)-1; /* Prevent kernel syscall restart modifying rip */
    if (is_32) {
        r.rax = (unsigned long)(uint32_t)nr;
        r.rbx = (unsigned long)(uint32_t)a1;
        r.rcx = (unsigned long)(uint32_t)a2;
        r.rdx = (unsigned long)(uint32_t)a3;
        r.rsi = (unsigned long)(uint32_t)a4;
        r.rdi = (unsigned long)(uint32_t)a5;
        r.rbp = (unsigned long)(uint32_t)a6;
    } else {
        r.rax = (unsigned long)nr;
        r.rdi = a1;
        r.rsi = a2;
        r.rdx = a3;
        r.r10 = a4;
        r.r8  = a5;
        r.r9  = a6;
    }

    int used_poke = 0;
    uint8_t orig[4];
    uintptr_t exec_addr = gadget_addr;

    if (exec_addr != 0) {
        r.rip = exec_addr;
        if (ptrace(PTRACE_SETREGS, pid, NULL, &r) != 0) {
            return -1;
        }

        int stepped_ok = 0;
        for (int tries = 0; tries < 64; tries++) {
            if (ptrace(PTRACE_SINGLESTEP, pid, NULL, NULL) != 0) {
                break;
            }
            int status = 0;
            if (wait_for_stop(pid, &status) != 0) {
                break;
            }
            int sig = WSTOPSIG(status);
            struct user_regs_struct cur;
            if (ptrace(PTRACE_GETREGS, pid, NULL, &cur) != 0) {
                break;
            }
            uintptr_t cur_ip = is_32 ? (uintptr_t)(uint32_t)cur.rip : (uintptr_t)cur.rip;
            if (sig == SIGTRAP && cur_ip == exec_addr + 2) {
                *ret_out = is_32 ? (unsigned long)(uint32_t)cur.rax : (unsigned long)cur.rax;
                stepped_ok = 1;
                break;
            }
            if (is_benign_async_signal(sig)) {
                /* Re-deliver signal on next step */
                if (ptrace(PTRACE_SINGLESTEP, pid, NULL, (void *)(long)sig) != 0) {
                    break;
                }
                if (wait_for_stop(pid, &status) != 0) {
                    break;
                }
                if (ptrace(PTRACE_GETREGS, pid, NULL, &cur) == 0) {
                    cur_ip = is_32 ? (uintptr_t)(uint32_t)cur.rip : (uintptr_t)cur.rip;
                    if (cur_ip == exec_addr + 2) {
                        *ret_out = is_32 ? (unsigned long)(uint32_t)cur.rax : (unsigned long)cur.rax;
                        stepped_ok = 1;
                        break;
                    }
                }
                continue;
            }
            break;
        }
        ptrace(PTRACE_SETREGS, pid, NULL, (void *)saved_regs);
        return stepped_ok ? 0 : -1;
    }

    /* Fallback: temporarily poke syscall/int80 + int3 at saved RIP */
    used_poke = 1;
    exec_addr = is_32 ? (uintptr_t)(uint32_t)saved_regs->rip : (uintptr_t)saved_regs->rip;
    uint8_t stub[4];
    if (is_32) {
        stub[0] = 0xCD; stub[1] = 0x80; stub[2] = 0xCC; stub[3] = 0x90;
    } else {
        stub[0] = 0x0F; stub[1] = 0x05; stub[2] = 0xCC; stub[3] = 0x90;
    }

    if (ptrace_read_mem(pid, exec_addr, orig, sizeof(orig)) != 0) {
        return -1;
    }
    if (ptrace_write_mem(pid, exec_addr, stub, sizeof(stub)) != 0) {
        return -1;
    }

    r.rip = exec_addr;
    if (ptrace(PTRACE_SETREGS, pid, NULL, &r) != 0) {
        ptrace_write_mem(pid, exec_addr, orig, sizeof(orig));
        return -1;
    }
    if (ptrace(PTRACE_CONT, pid, NULL, NULL) != 0) {
        ptrace_write_mem(pid, exec_addr, orig, sizeof(orig));
        ptrace(PTRACE_SETREGS, pid, NULL, (void *)saved_regs);
        return -1;
    }

    int status = 0;
    int ok = 0;
    for (int tries = 0; tries < 64; tries++) {
        if (wait_for_stop(pid, &status) != 0) break;
        int sig = WSTOPSIG(status);
        if (sig == SIGTRAP) {
            struct user_regs_struct res_regs;
            if (ptrace(PTRACE_GETREGS, pid, NULL, &res_regs) == 0) {
                *ret_out = is_32 ? (unsigned long)(uint32_t)res_regs.rax : (unsigned long)res_regs.rax;
                ok = 1;
            }
            break;
        }
        if (is_benign_async_signal(sig)) {
            if (ptrace(PTRACE_CONT, pid, NULL, (void *)(long)sig) != 0) break;
            continue;
        }
        break;
    }

    if (used_poke) {
        ptrace_write_mem(pid, exec_addr, orig, sizeof(orig));
    }
    ptrace(PTRACE_SETREGS, pid, NULL, (void *)saved_regs);
    return ok ? 0 : -1;
}

static int remote_call_dlopen(pid_t pid, const struct user_regs_struct *saved_regs, int is_32,
                              int is_libc_dlopen_mode, uintptr_t dlopen_addr,
                              uintptr_t arg_str_addr, int flags, uintptr_t *handle_out) {
    struct user_regs_struct r = *saved_regs;
    r.orig_rax = (unsigned long)-1;

    if (is_32) {
        uint32_t sp = (((uint32_t)r.rsp - 128u) & ~0xFu) - 4u;
        uint32_t frame[3] = {
            0u,                         /* fake return address -> SIGSEGV at EIP==0 */
            (uint32_t)arg_str_addr,     /* arg0: filename */
            (uint32_t)flags             /* arg1: flags */
        };
        if (ptrace_write_mem(pid, (uintptr_t)sp, frame, sizeof(frame)) != 0) {
            return -1;
        }
        r.rsp = (unsigned long)sp;
        r.rip = (unsigned long)(uint32_t)dlopen_addr;
        if (is_libc_dlopen_mode) {
            /* Satisfies both cdecl (stack) and glibc internal regparm(2) (eax, edx) */
            r.rax = (unsigned long)(uint32_t)arg_str_addr;
            r.rdx = (unsigned long)(uint32_t)flags;
        } else {
            r.rax = 0;
        }
    } else {
        uintptr_t sp = ((uintptr_t)r.rsp - 128u) & ~0xFULL;
        sp -= 8u; /* return addr slot; keeps (rsp + 8) % 16 == 0 per SysV AMD64 ABI */
        uint64_t zero = 0;
        if (ptrace_write_mem(pid, sp, &zero, sizeof(zero)) != 0) {
            return -1;
        }
        r.rsp = (unsigned long)sp;
        r.rip = (unsigned long)dlopen_addr;
        r.rdi = (unsigned long)arg_str_addr;
        r.rsi = (unsigned long)(uint32_t)flags;
        r.rax = 0;
    }

    if (ptrace(PTRACE_SETREGS, pid, NULL, &r) != 0) {
        return -1;
    }
    if (ptrace(PTRACE_CONT, pid, NULL, NULL) != 0) {
        ptrace(PTRACE_SETREGS, pid, NULL, (void *)saved_regs);
        return -1;
    }

    int rc = -1;
    for (int tries = 0; tries < 256; tries++) {
        int status = 0;
        if (wait_for_stop(pid, &status) != 0) {
            break;
        }
        int sig = WSTOPSIG(status);
        struct user_regs_struct res_regs;
        if (ptrace(PTRACE_GETREGS, pid, NULL, &res_regs) != 0) {
            break;
        }
        uintptr_t cur_ip = is_32 ? (uintptr_t)(uint32_t)res_regs.rip : (uintptr_t)res_regs.rip;
        if (sig == SIGSEGV && cur_ip == 0) {
            if (handle_out) {
                *handle_out = is_32 ? (uintptr_t)(uint32_t)res_regs.rax : (uintptr_t)res_regs.rax;
            }
            rc = 0;
            break;
        }
        if (is_benign_async_signal(sig)) {
            if (ptrace(PTRACE_CONT, pid, NULL, (void *)(long)sig) != 0) {
                break;
            }
            continue;
        }
        /* Unexpected fault (SIGSEGV at non-zero RIP, SIGILL, SIGBUS, SIGFPE, SIGABRT, etc.) */
        break;
    }

    ptrace(PTRACE_SETREGS, pid, NULL, (void *)saved_regs);
    return rc;
}

int main(int argc, char **argv) {
    if (argc >= 4 && strcmp(argv[1], "--check") == 0) {
        pid_t pid = (pid_t)atoi(argv[2]);
        const char *needle = argv[3];
        if (pid <= 0) {
            json_err("invalid pid");
            return 1;
        }
        int loaded = is_already_loaded(pid, needle);
        printf("{\"ok\":true,\"loaded\":%s}\n", loaded ? "true" : "false");
        return 0;
    }

    if (argc < 3) {
        json_err("usage: decky_injector <pid> <so_path_in_target>");
        return 1;
    }

    pid_t pid = (pid_t)atoi(argv[1]);
    const char *so_path = argv[2];
    if (pid <= 0 || !so_path[0]) {
        json_err("invalid arguments");
        return 1;
    }

    const char *so_base = path_basename(so_path);
    if (is_already_loaded(pid, so_base)) {
        printf("{\"ok\":true,\"already_loaded\":true,\"handle\":\"0x0\"}\n");
        return 0;
    }

    /* Locate target libc.so inside target's mount namespace */
    uintptr_t libc_base = 0;
    char libc_rel_path[512];
    if (find_libc_mapping(pid, &libc_base, libc_rel_path, sizeof(libc_rel_path)) != 0) {
        json_err("could not locate libc in target process");
        return 1;
    }

    char target_libc_full[640];
    snprintf(target_libc_full, sizeof(target_libc_full), "/proc/%d/root%s", (int)pid, libc_rel_path);

    int is_32 = 0;
    if (detect_elf_class(target_libc_full, &is_32) != 0) {
        json_err("could not read ELF header of target libc");
        return 1;
    }

    uintptr_t dlopen_base = libc_base;
    uintptr_t dlopen_off = 0;
    int dlopen_flags = RTLD_NOW | RTLD_GLOBAL;
    int is_libc_dlopen_mode = 0;
    int resolved = 0;

    /* ABI resolution order: 1) libc dlopen, 2) libdl dlopen, 3) __libc_dlopen_mode */
    if (find_elf_symbol_offset(target_libc_full, "dlopen", &is_32, &dlopen_off) == 0) {
        resolved = 1;
    } else {
        uintptr_t libdl_base = 0;
        char libdl_rel[512];
        if (find_libdl_mapping(pid, &libdl_base, libdl_rel, sizeof(libdl_rel)) == 0) {
            char target_libdl_full[640];
            snprintf(target_libdl_full, sizeof(target_libdl_full), "/proc/%d/root%s", (int)pid, libdl_rel);
            int libdl_is_32 = is_32;
            if (find_elf_symbol_offset(target_libdl_full, "dlopen", &libdl_is_32, &dlopen_off) == 0 &&
                libdl_is_32 == is_32) {
                dlopen_base = libdl_base;
                resolved = 1;
            }
        }
        if (!resolved && find_elf_symbol_offset(target_libc_full, "__libc_dlopen_mode", &is_32, &dlopen_off) == 0) {
            is_libc_dlopen_mode = 1;
            dlopen_flags = (int)(0x80000000u | (unsigned int)RTLD_NOW); /* __RTLD_DLOPEN | RTLD_NOW */
            resolved = 1;
        }
    }

    if (!resolved) {
        json_err("could not resolve dlopen in target libc/libdl");
        return 1;
    }

    uintptr_t dlopen_addr = dlopen_base + dlopen_off;
    uintptr_t gadget_addr = find_syscall_gadget(pid, is_32);

    if (ptrace(PTRACE_ATTACH, pid, NULL, NULL) != 0) {
        json_err_errno("ptrace attach failed (need root or CAP_SYS_PTRACE)", errno);
        return 1;
    }

    if (wait_for_attach_sigstop(pid) != 0) {
        ptrace(PTRACE_DETACH, pid, NULL, NULL);
        json_err("target process exited or did not stop while attaching");
        return 1;
    }

    struct user_regs_struct saved_regs;
    if (ptrace(PTRACE_GETREGS, pid, NULL, &saved_regs) != 0) {
        int e = errno;
        ptrace(PTRACE_DETACH, pid, NULL, NULL);
        json_err_errno("PTRACE_GETREGS failed", e);
        return 1;
    }

    SavedFpState saved_fp;
    save_fp_state(pid, &saved_fp);

    size_t path_len = strlen(so_path) + 1;
    if (path_len > 4096) {
        restore_fp_state(pid, &saved_fp);
        ptrace(PTRACE_SETREGS, pid, NULL, &saved_regs);
        ptrace(PTRACE_DETACH, pid, NULL, NULL);
        json_err("so_path too long");
        return 1;
    }

    long sys_mmap_nr = is_32 ? I386_SYS_MMAP2 : SYS_mmap;
    long sys_munmap_nr = is_32 ? I386_SYS_MUNMAP : SYS_munmap;

    unsigned long remote_buf = 0;
    if (remote_syscall(pid, &saved_regs, is_32, gadget_addr, sys_mmap_nr,
                       0, 4096, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS, (unsigned long)-1, 0,
                       &remote_buf) != 0 ||
        remote_buf == 0 || is_syscall_error(is_32, remote_buf)) {
        restore_fp_state(pid, &saved_fp);
        ptrace(PTRACE_SETREGS, pid, NULL, &saved_regs);
        ptrace(PTRACE_DETACH, pid, NULL, NULL);
        json_err("remote mmap failed");
        return 1;
    }

    if (ptrace_write_mem(pid, (uintptr_t)remote_buf, so_path, path_len) != 0) {
        unsigned long dummy = 0;
        remote_syscall(pid, &saved_regs, is_32, gadget_addr, sys_munmap_nr,
                       remote_buf, 4096, 0, 0, 0, 0, &dummy);
        restore_fp_state(pid, &saved_fp);
        ptrace(PTRACE_SETREGS, pid, NULL, &saved_regs);
        ptrace(PTRACE_DETACH, pid, NULL, NULL);
        json_err("failed to write so_path into target memory");
        return 1;
    }

    uintptr_t handle = 0;
    int call_rc = remote_call_dlopen(pid, &saved_regs, is_32, is_libc_dlopen_mode,
                                     dlopen_addr, (uintptr_t)remote_buf, dlopen_flags, &handle);

    unsigned long dummy = 0;
    remote_syscall(pid, &saved_regs, is_32, gadget_addr, sys_munmap_nr,
                   remote_buf, 4096, 0, 0, 0, 0, &dummy);

    restore_fp_state(pid, &saved_fp);
    ptrace(PTRACE_SETREGS, pid, NULL, &saved_regs);
    ptrace(PTRACE_DETACH, pid, NULL, NULL);

    if (call_rc != 0 || handle == 0) {
        json_err(call_rc != 0 ? "remote dlopen trapped unexpectedly" : "remote dlopen failed (returned NULL)");
        return 1;
    }

    printf("{\"ok\":true,\"already_loaded\":false,\"arch\":\"%s\",\"handle\":\"0x%lx\"}\n",
           is_32 ? "32" : "64", (unsigned long)handle);
    return 0;
}
