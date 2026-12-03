#ifndef GS_KEYS_H
#define GS_KEYS_H

#include "gshell.h"

typedef struct {
    char *dir;
} KeyManager;

int keymanager_init(KeyManager *km);
void keymanager_free(KeyManager *km);

/*
 * Loads ~/.config/gshell/id_rsa (and id_rsa.pub) or generates a fresh RSA-2048
 * pair.  priv_path is the private key path, pub_str is the authorized_keys
 * representation.  Both returned strings are malloc'd.
 */
int keymanager_get_or_create(KeyManager *km, char **priv_path, char **pub_str);
char *keymanager_private_path(const KeyManager *km);

#endif /* GS_KEYS_H */
