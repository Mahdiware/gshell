#include "cli.h"

int cmd_cp(char **args, size_t n, int recursive, int expand, int sync, int dry_run)
{
    const char *dest = args[n - 1];
    int dest_is_remote = gs_startswith(dest, "remote:");
    int source_is_remote = 0;
    StrVec sources;
    sv_init(&sources);
    for (size_t i = 0; i + 1 < n; i++) {
        if (gs_startswith(args[i], "remote:")) source_is_remote = 1;
        sv_push(&sources, args[i]);
    }
    if (dest_is_remote && source_is_remote) {
        gs_error_set("both source and destination cannot be remote");
        sv_free(&sources);
        return -1;
    }
    if (!dest_is_remote && !source_is_remote) {
        gs_error_set("either source or destination must use the 'remote:' prefix");
        sv_free(&sources);
        return -1;
    }

    SSHClient ssh;
    memset(&ssh, 0, sizeof(ssh));
    int rc = connect_cloud_shell(&ssh, 1);
    if (rc != 0) { sv_free(&sources); return rc; }
    SFTPClient sftp;
    memset(&sftp, 0, sizeof(sftp));
    if (sftp_client_new(&ssh, &sftp) != 0) {
        ssh_close(&ssh);
        sv_free(&sources);
        return -1;
    }

    Result total;
    result_init(&total);
    rc = 0;
    if (source_is_remote) {
        StrVec expanded;
        sv_init(&expanded);
        if (expand) {
            rc = sftp_expand_remote_paths(&ssh, &sources, &expanded);
            if (rc == 0) { sv_free(&sources); sources = expanded; sv_init(&expanded); }
        }
        sv_free(&expanded);
        for (size_t i = 0; rc == 0 && i < sources.n; i++) {
            Result res;
            result_init(&res);
            if (sync) rc = sftp_syncdown(&sftp, sources.items[i], dest, recursive, dry_run, &res);
            else rc = sftp_download(&sftp, sources.items[i], dest, recursive, dry_run, &res);
            if (rc == 0) result_merge(&total, &res);
            result_free(&res);
        }
    } else {
        for (size_t i = 0; rc == 0 && i < sources.n; i++) {
            Result res;
            result_init(&res);
            if (sync) rc = sftp_sync(&sftp, sources.items[i], dest, recursive, dry_run, &res);
            else rc = sftp_upload(&sftp, sources.items[i], dest, recursive, dry_run, &res);
            if (rc == 0) result_merge(&total, &res);
            result_free(&res);
        }
    }
    if (rc == 0) report_transfer(&total, dry_run);
    result_free(&total);
    sftp_client_close(&sftp);
    ssh_close(&ssh);
    sv_free(&sources);
    return rc;
}
