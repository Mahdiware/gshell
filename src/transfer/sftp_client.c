#include "sftp_client.h"

#include "../utils/crypto.h"
#include "../utils/json.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/stat.h>
#include <unistd.h>

void result_init(Result *r) { memset(r, 0, sizeof(*r)); }
void result_free(Result *r)
{
    for (size_t i = 0; i < r->n; i++) {
        free(r->actions[i].source);
        free(r->actions[i].dest);
    }
    free(r->actions);
    memset(r, 0, sizeof(*r));
}

static void result_add(Result *r, const char *src, const char *dst, int skipped)
{
    if (r->n + 1 >= r->cap) {
        size_t cap = r->cap ? r->cap * 2 : 8;
        r->actions = gs_realloc(r->actions, cap * sizeof(*r->actions));
        r->cap = cap;
    }
    r->actions[r->n].source = gs_strdup(src);
    r->actions[r->n].dest = gs_strdup(dst);
    r->actions[r->n].skipped = skipped;
    r->n++;
    if (skipped) r->skipped++;
}

void result_copied(Result *r, const char *src, const char *dst, long long size)
{
    result_add(r, src, dst, 0);
    r->files++;
    r->bytes += size;
}

void result_skip(Result *r, const char *src, const char *dst) { result_add(r, src, dst, 1); }

void result_merge(Result *dst, const Result *src)
{
    if (!src) return;
    dst->files += src->files;
    dst->bytes += src->bytes;
    dst->skipped += src->skipped;
    for (size_t i = 0; i < src->n; i++) result_add(dst, src->actions[i].source, src->actions[i].dest,
                                                 src->actions[i].skipped);
}

int sftp_client_new(SSHClient *ssh, SFTPClient *out)
{
    out->ssh = ssh;
    LIBSSH2_SFTP *sftp = NULL;
    do {
        sftp = libssh2_sftp_init(ssh->session);
        if (!sftp && libssh2_session_last_error(ssh->session, NULL, NULL, 0) == LIBSSH2_ERROR_EAGAIN) {
            struct pollfd pfd = { (int)ssh->sock, POLLIN | POLLOUT, 0 };
            poll(&pfd, 1, 100);
        }
    } while (!sftp && libssh2_session_last_error(ssh->session, NULL, NULL, 0) == LIBSSH2_ERROR_EAGAIN);
    if (!sftp) { gs_error_set("failed to initialize SFTP subsystem"); return -1; }
    out->sftp = sftp;
    return 0;
}

void sftp_client_close(SFTPClient *s)
{
    if (!s || !s->sftp) return;
    int rc;
    do {
        rc = libssh2_sftp_shutdown(s->sftp);
        if (rc == LIBSSH2_ERROR_EAGAIN) {
            struct pollfd pfd = { (int)s->ssh->sock, POLLIN | POLLOUT, 0 };
            poll(&pfd, 1, 100);
        }
    } while (rc == LIBSSH2_ERROR_EAGAIN);
    s->sftp = NULL;
}

char *sftp_resolve_remote_path(const char *path)
{
    if (!path) return gs_strdup("");
    const char *p = path;
    if (gs_startswith(p, "remote:")) p += 7;
    if (strcmp(p, "~") == 0 || strcmp(p, "~/") == 0) return gs_strdup(".");
    if (gs_startswith(p, "~/")) return gs_strdup(p + 2);
    return gs_strdup(p);
}

char *sftp_remote_display(const char *p)
{
    if (!p) return gs_strdup("remote:~");
    if (strcmp(p, ".") == 0) return gs_strdup("remote:~");
    if (p[0] == '/') {
        char *out = NULL;
        if (asprintf(&out, "remote:%s", p) < 0) return NULL;
        return out;
    }
    char *out = NULL;
    if (asprintf(&out, "remote:~/%s", p) < 0) return NULL;
    return out;
}

static void sftp_wait(SFTPClient *s)
{
    struct pollfd pfd = { (int)s->ssh->sock, POLLIN | POLLOUT, 0 };
    poll(&pfd, 1, 100);
}

/* Normalise strerror text to lowercase for consistent error messages. */
static char *lower_errno_message(int err)
{
    char *s = gs_strdup(strerror(err));
    for (char *p = s; *p; p++) *p = (char)tolower((unsigned char)*p);
    return s;
}

static const char *sftp_status_name(unsigned long code)
{
    switch (code) {
    case LIBSSH2_FX_EOF: return "SSH_FX_EOF";
    case LIBSSH2_FX_NO_SUCH_FILE: return "SSH_FX_NO_SUCH_FILE";
    case LIBSSH2_FX_PERMISSION_DENIED: return "SSH_FX_PERMISSION_DENIED";
    case LIBSSH2_FX_FAILURE: return "SSH_FX_FAILURE";
    case LIBSSH2_FX_BAD_MESSAGE: return "SSH_FX_BAD_MESSAGE";
    case LIBSSH2_FX_NO_CONNECTION: return "SSH_FX_NO_CONNECTION";
    case LIBSSH2_FX_CONNECTION_LOST: return "SSH_FX_CONNECTION_LOST";
    case LIBSSH2_FX_OP_UNSUPPORTED: return "SSH_FX_OP_UNSUPPORTED";
    default: return "unknown";
    }
}

static int sftp_stat(SFTPClient *s, const char *path, LIBSSH2_SFTP_ATTRIBUTES *attr)
{
    int rc;
    do {
        rc = libssh2_sftp_stat(s->sftp, path, attr);
        if (rc == LIBSSH2_ERROR_EAGAIN) sftp_wait(s);
    } while (rc == LIBSSH2_ERROR_EAGAIN);
    return rc;
}

static int remote_is_dir(SFTPClient *s, const char *path)
{
    LIBSSH2_SFTP_ATTRIBUTES attr;
    memset(&attr, 0, sizeof(attr));
    if (sftp_stat(s, path, &attr) != 0) return 0;
    return LIBSSH2_SFTP_S_ISDIR(attr.permissions) ? 1 : 0;
}

static int sftp_mkdir_one(SFTPClient *s, const char *path)
{
    int rc;
    do {
        rc = libssh2_sftp_mkdir(s->sftp, path, 0755);
        if (rc == LIBSSH2_ERROR_EAGAIN) sftp_wait(s);
    } while (rc == LIBSSH2_ERROR_EAGAIN);
    if (rc == 0) return 0;
    unsigned long err = libssh2_sftp_last_error(s->sftp);
    if (err == LIBSSH2_FX_FILE_ALREADY_EXISTS) return 0;
    return -1;
}

/* Create each component of a remote path as needed. */
static void sftp_mkdir_all(SFTPClient *s, const char *path)
{
    if (!path || !*path || strcmp(path, ".") == 0 || strcmp(path, "/") == 0) return;
    char *copy = gs_strdup(path);
    for (char *p = copy + (copy[0] == '/' ? 1 : 0); *p; p++) {
        if (*p == '/') {
            *p = '\0';
            if (*copy) sftp_mkdir_one(s, copy);
            *p = '/';
        }
    }
    sftp_mkdir_one(s, copy);
    free(copy);
}

static LIBSSH2_SFTP_HANDLE *sftp_open(SFTPClient *s, const char *path, int flags, long mode)
{
    LIBSSH2_SFTP_HANDLE *h;
    do {
        h = libssh2_sftp_open(s->sftp, path, flags, mode);
        if (!h && libssh2_session_last_error(s->ssh->session, NULL, NULL, 0) == LIBSSH2_ERROR_EAGAIN) sftp_wait(s);
    } while (!h && libssh2_session_last_error(s->ssh->session, NULL, NULL, 0) == LIBSSH2_ERROR_EAGAIN);
    return h;
}

static LIBSSH2_SFTP_HANDLE *sftp_opendir(SFTPClient *s, const char *path)
{
    LIBSSH2_SFTP_HANDLE *h;
    do {
        h = libssh2_sftp_opendir(s->sftp, path);
        if (!h && libssh2_session_last_error(s->ssh->session, NULL, NULL, 0) == LIBSSH2_ERROR_EAGAIN)
            sftp_wait(s);
    } while (!h && libssh2_session_last_error(s->ssh->session, NULL, NULL, 0) == LIBSSH2_ERROR_EAGAIN);
    return h;
}

static int sftp_copy_in(SFTPClient *s, int fd, LIBSSH2_SFTP_HANDLE *h, long long *total)
{
    unsigned char buf[65536];
    while (1) {
        ssize_t r = read(fd, buf, sizeof(buf));
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) break;
        size_t off = 0;
        while (off < (size_t)r) {
            ssize_t w;
            do {
                w = libssh2_sftp_write(h, (const char *)buf + off, (size_t)r - off);
                if (w == LIBSSH2_ERROR_EAGAIN) sftp_wait(s);
            } while (w == LIBSSH2_ERROR_EAGAIN);
            if (w <= 0) {
                gs_error_set("failed to transfer data");
                return -1;
            }
            off += (size_t)w;
            *total += w;
        }
    }
    return 0;
}

static char *remote_md5(SFTPClient *s, const char *path)
{
    LIBSSH2_SFTP_HANDLE *h = sftp_open(s, path, LIBSSH2_FXF_READ, 0);
    if (!h) return NULL;
    void *ctx = gs_md5_new();
    if (!ctx) { libssh2_sftp_close(h); return NULL; }
    char *result = NULL;
    unsigned char buf[65536];
    for (;;) {
        ssize_t r;
        do {
            r = libssh2_sftp_read(h, (char *)buf, sizeof(buf));
            if (r == LIBSSH2_ERROR_EAGAIN) sftp_wait(s);
        } while (r == LIBSSH2_ERROR_EAGAIN);
        if (r <= 0) break;
        gs_md5_update(ctx, buf, (size_t)r);
    }
    libssh2_sftp_close(h);
    result = gs_md5_finish(ctx);
    return result;
}

static char *rjoin(const char *a, const char *b)
{
    if (!a || !*a) return gs_strdup(b ? b : "");
    if (!b || !*b || strcmp(b, ".") == 0) return gs_strdup(a);
    if (b[0] == '/') return gs_strdup(b);
    return gs_join_path(a, b);
}

/* ---------- upload ---------- */
static int upload_file(SFTPClient *s, const char *local, const char *remote, int dry, Result *res)
{
    char *target = gs_strdup(remote);
    if (gs_endswith(target, "/")) {
        if (!dry) sftp_mkdir_all(s, target);
        char *base = gs_basename(local);
        char *joined = rjoin(target, base);
        free(base); free(target);
        target = joined;
    } else if (remote_is_dir(s, target)) {
        char *base = gs_basename(local);
        char *joined = rjoin(target, base);
        free(base); free(target);
        target = joined;
    }
    struct stat st;
    long long size = stat(local, &st) == 0 ? st.st_size : 0;
    if (dry) {
        char *display = sftp_remote_display(target);
        result_copied(res, local, display, size);
        free(display);
        free(target);
        return 0;
    }
    char *parent = gs_dirname(target);
    if (strcmp(parent, ".") != 0 && strcmp(parent, "/") != 0) sftp_mkdir_all(s, parent);
    free(parent);
    int fd = open(local, O_RDONLY);
    if (fd < 0) { gs_error_set("failed to open %s: %s", local, strerror(errno)); free(target); return -1; }
    LIBSSH2_SFTP_HANDLE *h = sftp_open(s, target, LIBSSH2_FXF_WRITE | LIBSSH2_FXF_CREAT | LIBSSH2_FXF_TRUNC, 0666);
    if (!h) {
        char *msg = gs_strdup(gs_error());
        gs_error_set("failed to create remote file %s: %s", target, msg ? msg : "SFTP error");
        free(msg); close(fd); free(target);
        return -1;
    }
    long long copied = 0;
    int rc = sftp_copy_in(s, fd, h, &copied);
    libssh2_sftp_close(h);
    close(fd);
    if (rc == 0) {
        char *display = sftp_remote_display(target);
        result_copied(res, local, display, copied);
        free(display);
    }
    free(target);
    return rc;
}

static int name_cmp(const void *a, const void *b)
{
    return strcmp(*(char *const *)a, *(char *const *)b);
}

static int upload_dir(SFTPClient *s, const char *local_dir, const char *remote_dir, int dry, Result *res)
{
    if (!dry) sftp_mkdir_all(s, remote_dir);
    DIR *d = opendir(local_dir);
    if (!d) { gs_error_set("failed to read directory %s: %s", local_dir, strerror(errno)); return -1; }
    StrVec names;
    sv_init(&names);
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        sv_push(&names, de->d_name);
    }
    closedir(d);
    qsort(names.items, names.n, sizeof(char *), name_cmp);
    for (size_t i = 0; i < names.n; i++) {
        char *local = gs_join_path(local_dir, names.items[i]);
        char *remote = rjoin(remote_dir, names.items[i]);
        struct stat st;
        if (lstat(local, &st) != 0) { gs_error_set("failed to stat %s: %s", local, strerror(errno)); free(local); free(remote); sv_free(&names); return -1; }
        int rc;
        if (S_ISDIR(st.st_mode)) rc = upload_dir(s, local, remote, dry, res);
        else rc = upload_file(s, local, remote, dry, res);
        free(local); free(remote);
        if (rc != 0) { sv_free(&names); return rc; }
    }
    sv_free(&names);
    return 0;
}

int sftp_upload(SFTPClient *s, const char *local, const char *remote, int recurse, int dry, Result *res)
{
    struct stat st;
    if (stat(local, &st) != 0) {
        char *msg = lower_errno_message(errno);
        gs_error_set("local file not found: stat %s: %s", local, msg);
        free(msg);
        return -1;
    }
    char *target = sftp_resolve_remote_path(remote);
    int rc;
    if (S_ISDIR(st.st_mode)) {
        if (!recurse) {
            gs_error_set("%s is a directory (use -r / --recursive to upload)", local);
            rc = -1;
        } else rc = upload_dir(s, local, target, dry, res);
    } else rc = upload_file(s, local, target, dry, res);
    free(target);
    return rc;
}

/* ---------- download ---------- */
static int download_file(SFTPClient *s, const char *remote, const char *local, int dry, Result *res)
{
    char *target = gs_strdup(local);
    if (gs_endswith(target, "/")) {
        if (!dry) gs_ensure_dir(target, 0755);
        char *base = gs_basename(remote);
        char *joined = gs_join_path(target, base);
        free(base); free(target);
        target = joined;
    } else {
        struct stat st;
        if (stat(target, &st) == 0 && S_ISDIR(st.st_mode)) {
            char *base = gs_basename(remote);
            char *joined = gs_join_path(target, base);
            free(base); free(target);
            target = joined;
        }
    }
    if (dry) {
        LIBSSH2_SFTP_ATTRIBUTES attr;
        memset(&attr, 0, sizeof(attr));
        long long size = sftp_stat(s, remote, &attr) == 0 ? (long long)attr.filesize : 0;
        char *display = sftp_remote_display(remote);
        result_copied(res, display, target, size);
        free(display); free(target);
        return 0;
    }
    LIBSSH2_SFTP_HANDLE *h = sftp_open(s, remote, LIBSSH2_FXF_READ, 0);
    if (!h) { gs_error_set("failed to open remote file: %s", remote); free(target); return -1; }
    char *parent = gs_dirname(target);
    if (gs_ensure_dir(parent, 0755) != 0) { free(parent); libssh2_sftp_close(h); free(target); return -1; }
    free(parent);
    int fd = open(target, O_WRONLY | O_CREAT | O_TRUNC, 0666);
    if (fd < 0) { gs_error_set("failed to create local file: %s", strerror(errno)); libssh2_sftp_close(h); free(target); return -1; }
    long long copied = 0;
    int rc = 0;
    unsigned char buf[65536];
    while (1) {
        ssize_t r;
        do {
            r = libssh2_sftp_read(h, (char *)buf, sizeof(buf));
            if (r == LIBSSH2_ERROR_EAGAIN) sftp_wait(s);
        } while (r == LIBSSH2_ERROR_EAGAIN);
        if (r <= 0) break;
        copied += r;
        size_t off = 0;
        while (off < (size_t)r) {
            ssize_t w = write(fd, buf + off, (size_t)r - off);
            if (w > 0) { off += (size_t)w; continue; }
            if (w < 0 && errno == EINTR) continue;
            gs_error_set("failed to write local file: %s", strerror(errno));
            rc = -1;
            break;
        }
        if (rc != 0) break;
    }
    libssh2_sftp_close(h);
    close(fd);
    if (rc == 0) {
        char *display = sftp_remote_display(remote);
        result_copied(res, display, target, copied);
        free(display);
    }
    free(target);
    return rc;
}

static int download_dir(SFTPClient *s, const char *remote_dir, const char *local_dir, int dry, Result *res)
{
    /* sftp.Walk() visits the root directory first and creates it locally. */
    if (!dry && gs_ensure_dir(local_dir, 0755) != 0) return -1;
    LIBSSH2_SFTP_HANDLE *h = sftp_opendir(s, remote_dir);
    if (!h) { gs_error_set("remote path not found: %s", remote_dir); return -1; }
    for (;;) {
        char name[1024];
        LIBSSH2_SFTP_ATTRIBUTES st;
        memset(&st, 0, sizeof(st));
        ssize_t n;
        do {
            n = libssh2_sftp_readdir(h, name, sizeof(name), &st);
            if (n == LIBSSH2_ERROR_EAGAIN) sftp_wait(s);
        } while (n == LIBSSH2_ERROR_EAGAIN);
        if (n <= 0) break;
        name[n] = '\0';
        if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0) continue;
        char *remote = rjoin(remote_dir, name);
        char *local = gs_join_path(local_dir, name);
        int rc;
        if (LIBSSH2_SFTP_S_ISDIR(st.permissions)) {
            if (dry) rc = 0;
            else rc = gs_ensure_dir(local, 0755);
            if (rc == 0) rc = download_dir(s, remote, local, dry, res);
        } else {
            rc = download_file(s, remote, local, dry, res);
        }
        free(remote); free(local);
        if (rc != 0) { libssh2_sftp_close(h); return rc; }
    }
    libssh2_sftp_close(h);
    return 0;
}

int sftp_download(SFTPClient *s, const char *remote, const char *local, int recurse, int dry, Result *res)
{
    char *resolved = sftp_resolve_remote_path(remote);
    LIBSSH2_SFTP_ATTRIBUTES attr;
    memset(&attr, 0, sizeof(attr));
    if (sftp_stat(s, resolved, &attr) != 0) {
        gs_error_set("remote path not found: %s",
                     sftp_status_name(libssh2_sftp_last_error(s->sftp)));
        free(resolved);
        return -1;
    }
    int rc;
    if (LIBSSH2_SFTP_S_ISDIR(attr.permissions)) {
        if (!recurse) {
            gs_error_set("remote path %s is a directory (use -r / --recursive)", remote);
            rc = -1;
        } else rc = download_dir(s, resolved, local, dry, res);
    } else rc = download_file(s, resolved, local, dry, res);
    free(resolved);
    return rc;
}

/* ---------- sync ---------- */
static int sync_single(SFTPClient *s, const char *local, const char *remote, int dry, Result *res)
{
    char *target = gs_strdup(remote);
    if (remote_is_dir(s, target)) {
        char *base = gs_basename(local);
        char *joined = rjoin(target, base);
        free(base); free(target);
        target = joined;
    }
    char *local_md5 = gs_md5_file(local);
    struct stat local_st;
    stat(local, &local_st);
    LIBSSH2_SFTP_ATTRIBUTES remote_st;
    memset(&remote_st, 0, sizeof(remote_st));
    if (sftp_stat(s, target, &remote_st) == 0 && (long long)remote_st.filesize == (long long)local_st.st_size) {
        char *r_md5 = remote_md5(s, target);
        if (r_md5 && local_md5 && strcmp(r_md5, local_md5) == 0) {
            char *display = sftp_remote_display(target);
            result_skip(res, local, display);
            free(display);
            free(r_md5); free(local_md5); free(target);
            return 0;
        }
        free(r_md5);
    }
    free(local_md5);
    int rc = upload_file(s, local, target, dry, res);
    free(target);
    return rc;
}

int sftp_sync(SFTPClient *s, const char *local, const char *remote, int recurse, int dry, Result *res)
{
    struct stat st;
    if (stat(local, &st) != 0) {
        char *msg = lower_errno_message(errno);
        gs_error_set("stat %s: %s", local, msg);
        free(msg);
        return -1;
    }
    char *target = sftp_resolve_remote_path(remote);
    int rc;
    if (!S_ISDIR(st.st_mode)) rc = sync_single(s, local, target, dry, res);
    else if (!recurse) {
        gs_error_set("%s is a directory (use -r / --recursive to sync)", local);
        rc = -1;
    } else {
        rc = 0;
        DIR *d = opendir(local);
        if (!d) { gs_error_set("failed to read directory %s: %s", local, strerror(errno)); rc = -1; }
        else {
            StrVec names;
            sv_init(&names);
            struct dirent *de;
            while ((de = readdir(d)) != NULL) {
                if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
                sv_push(&names, de->d_name);
            }
            closedir(d);
            qsort(names.items, names.n, sizeof(char *), name_cmp);
            if (!dry) sftp_mkdir_all(s, target);
            for (size_t i = 0; i < names.n && rc == 0; i++) {
                char *l = gs_join_path(local, names.items[i]);
                char *r = rjoin(target, names.items[i]);
                struct stat cst;
                if (lstat(l, &cst) == 0 && S_ISDIR(cst.st_mode)) {
                    rc = sftp_sync(s, l, r, 1, dry, res);
                } else rc = sync_single(s, l, r, dry, res);
                free(l); free(r);
            }
            sv_free(&names);
        }
    }
    free(target);
    return rc;
}

static int sync_down_file(SFTPClient *s, const char *remote, const char *local, int dry, Result *res)
{
    char *target = gs_strdup(local);
    struct stat st;
    if (stat(target, &st) == 0 && S_ISDIR(st.st_mode)) {
        char *base = gs_basename(remote);
        char *joined = gs_join_path(target, base);
        free(base); free(target);
        target = joined;
    }
    char *r_md5 = remote_md5(s, remote);
    if (!r_md5) { free(target); return -1; } /* Abort on a remote checksum error. */
    char *local_md5 = gs_md5_file(target);
    if (local_md5 && strcmp(r_md5, local_md5) == 0) {
        char *display = sftp_remote_display(remote);
        result_skip(res, display, target);
        free(display);
        free(r_md5); free(local_md5); free(target);
        return 0;
    }
    free(r_md5); free(local_md5);
    int rc = download_file(s, remote, target, dry, res);
    free(target);
    return rc;
}

/* Recursive counterpart of download_dir(). libssh2's readdir() needs a
 * handle from opendir(). */
static int syncdown_dir(SFTPClient *s, const char *remote_dir, const char *local_dir,
                        int dry, Result *res)
{
    if (!dry && gs_ensure_dir(local_dir, 0755) != 0) return -1;
    LIBSSH2_SFTP_HANDLE *h = sftp_opendir(s, remote_dir);
    if (!h) { gs_error_set("remote path not found: %s", remote_dir); return -1; }
    int rc = 0;
    for (;;) {
        char name[1024];
        LIBSSH2_SFTP_ATTRIBUTES st;
        memset(&st, 0, sizeof(st));
        ssize_t n;
        do {
            n = libssh2_sftp_readdir(h, name, sizeof(name), &st);
            if (n == LIBSSH2_ERROR_EAGAIN) sftp_wait(s);
        } while (n == LIBSSH2_ERROR_EAGAIN);
        if (n <= 0) break;
        name[n] = '\0';
        if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0) continue;
        char *r = rjoin(remote_dir, name);
        char *l = gs_join_path(local_dir, name);
        if (LIBSSH2_SFTP_S_ISDIR(st.permissions))
            rc = syncdown_dir(s, r, l, dry, res);
        else
            rc = sync_down_file(s, r, l, dry, res);
        free(r); free(l);
        if (rc != 0) break;
    }
    libssh2_sftp_close(h);
    return rc;
}

int sftp_syncdown(SFTPClient *s, const char *remote, const char *local, int recurse, int dry, Result *res)
{
    char *resolved = sftp_resolve_remote_path(remote);
    LIBSSH2_SFTP_ATTRIBUTES attr;
    memset(&attr, 0, sizeof(attr));
    if (sftp_stat(s, resolved, &attr) != 0) {
        gs_error_set("remote path not found: %s",
                     sftp_status_name(libssh2_sftp_last_error(s->sftp)));
        free(resolved);
        return -1;
    }
    int rc;
    if (!LIBSSH2_SFTP_S_ISDIR(attr.permissions)) rc = sync_down_file(s, resolved, local, dry, res);
    else if (!recurse) {
        gs_error_set("remote path %s is a directory (use -r / --recursive)", remote);
        rc = -1;
    } else {
        rc = syncdown_dir(s, resolved, local, dry, res);
    }
    free(resolved);
    return rc;
}

/* ---------- expansion ---------- */
int sftp_expand_remote_paths(SSHClient *ssh, const StrVec *patterns, StrVec *out)
{
    for (size_t i = 0; i < patterns->n; i++) {
        const char *p = patterns->items[i];
        if (gs_startswith(p, "remote:")) p += 7;
        /* Quote the pattern for the inner shell, then quote the whole script
         * for `bash -c`: a pattern containing quotes must not change the
         * command being executed on the remote host. */
        char *qpattern = gs_shell_quote(p);
        char *script = NULL;
        if (asprintf(&script, "for f in %s; do [ -e \"$f\" ] && echo \"$f\"; done",
                     qpattern) < 0) script = NULL;
        free(qpattern);
        char *qscript = script ? gs_shell_quote(script) : NULL;
        free(script);
        char *cmd = NULL;
        if (qscript && asprintf(&cmd, "bash -c %s", qscript) < 0) cmd = NULL;
        free(qscript);
        char *stdout_text = NULL;
        int rc = ssh_capture(ssh, cmd ? cmd : "", &stdout_text);
        free(cmd);
        if (rc != 0) {
            char *msg = gs_strdup(gs_error());
            gs_error_set("failed to expand remote path %s: %s", patterns->items[i], msg);
            free(msg);
            return -1;
        }
        char *save = NULL;
        char *line = strtok_r(stdout_text, "\n", &save);
        while (line) {
            char *t = gs_trim(line);
            if (*t) {
                char *prefixed = NULL;
                if (asprintf(&prefixed, "remote:%s", t) < 0) prefixed = NULL;
                if (prefixed) sv_push_owned(out, prefixed);
            }
            free(t);
            line = strtok_r(NULL, "\n", &save);
        }
        free(stdout_text);
    }
    if (out->n == 0) { gs_error_set("no matching remote files found"); return -1; }
    return 0;
}
