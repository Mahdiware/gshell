#ifndef GS_SFTP_CLIENT_H
#define GS_SFTP_CLIENT_H

#include "../session/ssh_client.h"
#include "../utils/util.h"

typedef struct {
    LIBSSH2_SFTP *sftp;
    SSHClient *ssh;
} SFTPClient;

typedef struct {
    char *source;
    char *dest;
    int skipped;
} Action;

typedef struct {
    int files;
    long long bytes;
    int skipped;
    Action *actions;
    size_t n, cap;
} Result;

void result_init(Result *r);
void result_free(Result *r);
void result_merge(Result *dst, const Result *src);
void result_copied(Result *r, const char *src, const char *dst, long long size);
void result_skip(Result *r, const char *src, const char *dst);

int sftp_client_new(SSHClient *ssh, SFTPClient *out);
void sftp_client_close(SFTPClient *s);

char *sftp_resolve_remote_path(const char *path);
char *sftp_remote_display(const char *path);

int sftp_upload(SFTPClient *s, const char *local, const char *remote, int recurse, int dry, Result *res);
int sftp_download(SFTPClient *s, const char *remote, const char *local, int recurse, int dry, Result *res);
int sftp_sync(SFTPClient *s, const char *local, const char *remote, int recurse, int dry, Result *res);
int sftp_syncdown(SFTPClient *s, const char *remote, const char *local, int recurse, int dry, Result *res);

/* Run bash expansion on remote patterns; each output line becomes "remote:<line>". */
int sftp_expand_remote_paths(SSHClient *ssh, const StrVec *patterns, StrVec *out);

#endif /* GS_SFTP_CLIENT_H */
