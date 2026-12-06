#include "json.h"

#include <ctype.h>
#include <errno.h>
#include <stdint.h>

typedef struct {
    const char *p;
    const char *end;
} Parser;

static void skip_ws(Parser *p)
{
    while (p->p < p->end && (*p->p == ' ' || *p->p == '\t' || *p->p == '\r' || *p->p == '\n')) p->p++;
}

static Json *new_json(JType t)
{
    Json *j = gs_malloc(sizeof(*j));
    memset(j, 0, sizeof(*j));
    j->type = t;
    return j;
}

static void append_item(Json *j, char *key, Json *value)
{
    if (j->n + 1 >= j->cap) {
        size_t cap = j->cap ? j->cap * 2 : 8;
        j->items = gs_realloc(j->items, cap * sizeof(*j->items));
        if (j->type == J_OBJ) j->keys = gs_realloc(j->keys, cap * sizeof(*j->keys));
        j->cap = cap;
    }
    j->items[j->n] = value;
    if (j->type == J_OBJ) j->keys[j->n] = key;
    j->n++;
    j->items[j->n] = NULL;
    if (j->type == J_OBJ) j->keys[j->n] = NULL;
}

static int parse_hex4(Parser *p, unsigned *cp)
{
    if (p->end - p->p < 4) return -1;
    unsigned v = 0;
    for (int i = 0; i < 4; i++) {
        unsigned char c = (unsigned char)*p->p++;
        if (c >= '0' && c <= '9') v = v * 16 + (c - '0');
        else if (c >= 'a' && c <= 'f') v = v * 16 + (c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') v = v * 16 + (c - 'A' + 10);
        else return -1;
    }
    *cp = v;
    return 0;
}

static void emit_utf8(Str *s, unsigned cp)
{
    if (cp < 0x80) str_appendn(s, (const char[]){ (char)cp }, 1);
    else if (cp < 0x800) {
        char b[2] = { (char)(0xC0 | (cp >> 6)), (char)(0x80 | (cp & 0x3F)) };
        str_appendn(s, b, 2);
    } else if (cp < 0x10000) {
        char b[3] = { (char)(0xE0 | (cp >> 12)), (char)(0x80 | ((cp >> 6) & 0x3F)),
                      (char)(0x80 | (cp & 0x3F)) };
        str_appendn(s, b, 3);
    } else {
        char b[4] = { (char)(0xF0 | (cp >> 18)), (char)(0x80 | ((cp >> 12) & 0x3F)),
                      (char)(0x80 | ((cp >> 6) & 0x3F)), (char)(0x80 | (cp & 0x3F)) };
        str_appendn(s, b, 4);
    }
}

static char *parse_string(Parser *p)
{
    if (p->p >= p->end || *p->p != '"') {
        gs_error_set("invalid JSON: expected string");
        return NULL;
    }
    p->p++;
    Str s;
    str_init(&s);
    while (p->p < p->end && *p->p != '"') {
        unsigned char c = (unsigned char)*p->p++;
        if (c == '\\') {
            if (p->p >= p->end) break;
            unsigned char e = (unsigned char)*p->p++;
            switch (e) {
            case '"': str_appendn(&s, "\"", 1); break;
            case '\\': str_appendn(&s, "\\", 1); break;
            case '/': str_appendn(&s, "/", 1); break;
            case 'b': str_appendn(&s, "\b", 1); break;
            case 'f': str_appendn(&s, "\f", 1); break;
            case 'n': str_appendn(&s, "\n", 1); break;
            case 'r': str_appendn(&s, "\r", 1); break;
            case 't': str_appendn(&s, "\t", 1); break;
            case 'u': {
                unsigned cp;
                if (parse_hex4(p, &cp) != 0) { str_free(&s); gs_error_set("invalid JSON: bad unicode escape"); return NULL; }
                if (cp >= 0xD800 && cp <= 0xDBFF && p->end - p->p >= 6 && p->p[0] == '\\' && p->p[1] == 'u') {
                    p->p += 2;
                    unsigned low;
                    if (parse_hex4(p, &low) != 0 || low < 0xDC00 || low > 0xDFFF) {
                        str_free(&s); gs_error_set("invalid JSON: bad surrogate pair"); return NULL;
                    }
                    cp = 0x10000 + ((cp - 0xD800) << 10) + (low - 0xDC00);
                }
                emit_utf8(&s, cp);
                break;
            }
            default: str_free(&s); gs_error_set("invalid JSON: bad escape"); return NULL;
            }
        } else {
            str_appendn(&s, (const char *)&c, 1);
        }
    }
    if (p->p >= p->end || *p->p != '"') {
        str_free(&s);
        gs_error_set("invalid JSON: unterminated string");
        return NULL;
    }
    p->p++;
    return str_take(&s);
}

static Json *parse_value(Parser *p);

static Json *parse_array(Parser *p)
{
    Json *a = new_json(J_ARR);
    p->p++;
    skip_ws(p);
    if (p->p < p->end && *p->p == ']') { p->p++; return a; }
    for (;;) {
        skip_ws(p);
        Json *v = parse_value(p);
        if (!v) { json_free(a); return NULL; }
        append_item(a, NULL, v);
        skip_ws(p);
        if (p->p >= p->end) break;
        if (*p->p == ',') { p->p++; continue; }
        if (*p->p == ']') { p->p++; return a; }
        json_free(a);
        gs_error_set("invalid JSON: expected ',' or ']'");
        return NULL;
    }
    json_free(a);
    gs_error_set("invalid JSON: unterminated array");
    return NULL;
}

static Json *parse_object(Parser *p)
{
    Json *o = new_json(J_OBJ);
    p->p++;
    skip_ws(p);
    if (p->p < p->end && *p->p == '}') { p->p++; return o; }
    for (;;) {
        skip_ws(p);
        char *key = parse_string(p);
        if (!key) { json_free(o); return NULL; }
        skip_ws(p);
        if (p->p >= p->end || *p->p != ':') {
            free(key); json_free(o); gs_error_set("invalid JSON: expected ':'"); return NULL;
        }
        p->p++;
        skip_ws(p);
        Json *v = parse_value(p);
        if (!v) { free(key); json_free(o); return NULL; }
        append_item(o, key, v);
        skip_ws(p);
        if (p->p >= p->end) break;
        if (*p->p == ',') { p->p++; continue; }
        if (*p->p == '}') { p->p++; return o; }
        json_free(o);
        gs_error_set("invalid JSON: expected ',' or '}'");
        return NULL;
    }
    json_free(o);
    gs_error_set("invalid JSON: unterminated object");
    return NULL;
}

static Json *parse_value(Parser *p)
{
    skip_ws(p);
    if (p->p >= p->end) { gs_error_set("invalid JSON: unexpected end"); return NULL; }
    char c = *p->p;
    if (c == '"') {
        char *s = parse_string(p);
        if (!s) return NULL;
        Json *j = new_json(J_STR);
        j->str = s;
        return j;
    }
    if (c == '{') return parse_object(p);
    if (c == '[') return parse_array(p);
    if (c == 't' && p->end - p->p >= 4 && strncmp(p->p, "true", 4) == 0) {
        p->p += 4; Json *j = new_json(J_BOOL); j->boolean = 1; return j;
    }
    if (c == 'f' && p->end - p->p >= 5 && strncmp(p->p, "false", 5) == 0) {
        p->p += 5; Json *j = new_json(J_BOOL); return j;
    }
    if (c == 'n' && p->end - p->p >= 4 && strncmp(p->p, "null", 4) == 0) {
        p->p += 4; return new_json(J_NULL);
    }
    if (c == '-' || (c >= '0' && c <= '9')) {
        const char *start = p->p;
        if (c == '-') p->p++;
        while (p->p < p->end && isdigit((unsigned char)*p->p)) p->p++;
        if (p->p < p->end && *p->p == '.') {
            p->p++;
            while (p->p < p->end && isdigit((unsigned char)*p->p)) p->p++;
        }
        if (p->p < p->end && (*p->p == 'e' || *p->p == 'E')) {
            p->p++;
            if (p->p < p->end && (*p->p == '+' || *p->p == '-')) p->p++;
            while (p->p < p->end && isdigit((unsigned char)*p->p)) p->p++;
        }
        Json *j = new_json(J_NUM);
        j->num_raw = gs_strndup(start, (size_t)(p->p - start));
        j->num = strtod(j->num_raw, NULL);
        return j;
    }
    gs_error_set("invalid JSON: unexpected character '%c'", c);
    return NULL;
}

Json *json_parse(const char *text, size_t len)
{
    Parser p = { text, text + len };
    gs_error_clear();
    Json *j = parse_value(&p);
    if (!j) return NULL;
    skip_ws(&p);
    if (p.p != p.end) {
        json_free(j);
        gs_error_set("invalid JSON: trailing data");
        return NULL;
    }
    return j;
}

Json *json_parse_string(const char *text) { return json_parse(text, strlen(text)); }

Json *json_get(const Json *obj, const char *key)
{
    if (!obj || obj->type != J_OBJ || !key) return NULL;
    for (size_t i = 0; i < obj->n; i++)
        if (strcmp(obj->keys[i], key) == 0) return obj->items[i];
    return NULL;
}

const char *json_get_str(const Json *obj, const char *key, const char *def)
{
    Json *j = json_get(obj, key);
    return (j && j->type == J_STR) ? j->str : def;
}

int json_get_int(const Json *obj, const char *key, int def) { return (int)json_get_ll(obj, key, def); }

long long json_get_ll(const Json *obj, const char *key, long long def)
{
    Json *j = json_get(obj, key);
    if (!j) return def;
    if (j->type == J_NUM) return (long long)j->num;
    if (j->type == J_STR) return strtoll(j->str, NULL, 10);
    return def;
}

int json_get_bool(const Json *obj, const char *key, int def)
{
    Json *j = json_get(obj, key);
    return (j && j->type == J_BOOL) ? j->boolean : def;
}

size_t json_size(const Json *arr) { return (arr && (arr->type == J_ARR || arr->type == J_OBJ)) ? arr->n : 0; }
Json *json_at(const Json *arr, size_t i) { return (arr && i < arr->n) ? arr->items[i] : NULL; }

void json_free(Json *j)
{
    if (!j) return;
    free(j->str);
    free(j->num_raw);
    if (j->items) {
        for (size_t i = 0; i < j->n; i++) json_free(j->items[i]);
        free(j->items);
    }
    if (j->keys) {
        for (size_t i = 0; i < j->n; i++) free(j->keys[i]);
        free(j->keys);
    }
    free(j);
}

static void json_indent(Str *out, int depth)
{
    for (int i = 0; i < depth; i++) str_append(out, "  ");
}

static void json_write_value(Str *out, const Json *j, int depth)
{
    if (!j) { str_append(out, "null"); return; }
    switch (j->type) {
    case J_NULL:
        str_append(out, "null");
        break;
    case J_BOOL:
        str_append(out, j->boolean ? "true" : "false");
        break;
    case J_NUM:
        if (j->num_raw && *j->num_raw) str_append(out, j->num_raw);
        else {
            char buf[64];
            snprintf(buf, sizeof(buf), "%.17g", j->num);
            str_append(out, buf);
        }
        break;
    case J_STR: {
        char *q = json_quote(j->str ? j->str : "");
        str_append(out, q);
        free(q);
        break;
    }
    case J_ARR:
        if (j->n == 0) { str_append(out, "[]"); break; }
        str_append(out, "[\n");
        for (size_t i = 0; i < j->n; i++) {
            json_indent(out, depth + 1);
            json_write_value(out, j->items[i], depth + 1);
            if (i + 1 < j->n) str_append(out, ",");
            str_append(out, "\n");
        }
        json_indent(out, depth);
        str_append(out, "]");
        break;
    case J_OBJ:
        if (j->n == 0) { str_append(out, "{}"); break; }
        str_append(out, "{\n");
        for (size_t i = 0; i < j->n; i++) {
            json_indent(out, depth + 1);
            char *q = json_quote(j->keys[i] ? j->keys[i] : "");
            str_append(out, q);
            free(q);
            str_append(out, ": ");
            json_write_value(out, j->items[i], depth + 1);
            if (i + 1 < j->n) str_append(out, ",");
            str_append(out, "\n");
        }
        json_indent(out, depth);
        str_append(out, "}");
        break;
    }
}

char *json_write(const Json *j)
{
    Str out;
    str_init(&out);
    json_write_value(&out, j, 0);
    return str_take(&out);
}

char *json_quote(const char *s)
{
    Str out;
    str_init(&out);
    str_append(&out, "\"");
    for (const unsigned char *p = (const unsigned char *)(s ? s : ""); *p; p++) {
        switch (*p) {
        case '"': str_append(&out, "\\\""); break;
        case '\\': str_append(&out, "\\\\"); break;
        case '\b': str_append(&out, "\\b"); break;
        case '\f': str_append(&out, "\\f"); break;
        case '\n': str_append(&out, "\\n"); break;
        case '\r': str_append(&out, "\\r"); break;
        case '\t': str_append(&out, "\\t"); break;
        default:
            if (*p < 0x20) {
                char esc[8];
                snprintf(esc, sizeof(esc), "\\u%04x", *p);
                str_append(&out, esc);
            } else str_appendn(&out, (const char *)p, 1);
        }
    }
    str_append(&out, "\"");
    return str_take(&out);
}

void json_append_field(Str *out, int *first, const char *indent, const char *key, const char *value)
{
    if (!*first) str_append(out, ",\n");
    *first = 0;
    str_appendf(out, "%s  \"%s\": ", indent, key);
    char *q = json_quote(value);
    str_append(out, q);
    free(q);
}
