#ifndef GS_JSON_H
#define GS_JSON_H

#include "gshell.h"
#include "util.h"

typedef enum { J_NULL, J_BOOL, J_NUM, J_STR, J_ARR, J_OBJ } JType;

typedef struct Json Json;
struct Json {
    JType type;
    char *str;      /* J_STR */
    int boolean;    /* J_BOOL */
    double num;     /* J_NUM */
    char *num_raw;  /* J_NUM, original text */
    Json **items;   /* J_ARR elements / J_OBJ values */
    char **keys;    /* J_OBJ keys */
    size_t n, cap;
};

/* Parse a complete JSON document. NULL on error (gs_error() is set). */
Json *json_parse(const char *text, size_t len);
Json *json_parse_string(const char *text);

Json *json_get(const Json *obj, const char *key);
const char *json_get_str(const Json *obj, const char *key, const char *def);
int json_get_int(const Json *obj, const char *key, int def);
long long json_get_ll(const Json *obj, const char *key, long long def);
int json_get_bool(const Json *obj, const char *key, int def);
size_t json_size(const Json *arr);
Json *json_at(const Json *arr, size_t i);

void json_free(Json *j);

/* Serialize a JSON tree (pretty printed, malloc'd). Numeric literals keep
 * their original spelling so config saves never change unrelated values. */
char *json_write(const Json *j);
/* Return a malloc'd, quoted JSON string (with surrounding quotes). */
char *json_quote(const char *s);
/* Append a JSON string field to a Str; indent is written before the key. */
void json_append_field(Str *out, int *first, const char *indent, const char *key, const char *value);

#endif /* GS_JSON_H */
