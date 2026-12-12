#include "kdbx_model_loader.h"
#include "kdbx/kdbx_protected.h"
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static size_t base64_encode(const uint8_t* in, size_t in_size, char* out) {
    static const char table[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t o = 0;
    size_t i = 0;
    while(i + 3 <= in_size) {
        uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1] << 8) | in[i + 2];
        out[o++] = table[(v >> 18) & 63];
        out[o++] = table[(v >> 12) & 63];
        out[o++] = table[(v >> 6) & 63];
        out[o++] = table[v & 63];
        i += 3;
    }
    if(in_size - i == 1) {
        uint32_t v = (uint32_t)in[i] << 16;
        out[o++] = table[(v >> 18) & 63];
        out[o++] = table[(v >> 12) & 63];
        out[o++] = '=';
        out[o++] = '=';
    } else if(in_size - i == 2) {
        uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1] << 8);
        out[o++] = table[(v >> 18) & 63];
        out[o++] = table[(v >> 12) & 63];
        out[o++] = table[(v >> 6) & 63];
        out[o++] = '=';
    }
    out[o] = '\0';
    return o;
}

static void protected_b64(KDBXProtectedStream* stream, const char* plain, char* out) {
    uint8_t buffer[64];
    const size_t size = strlen(plain);
    assert(size <= sizeof(buffer));
    memcpy(buffer, plain, size);
    assert(kdbx_protected_stream_apply(stream, buffer, size));
    base64_encode(buffer, size, out);
}

static KDBXArena* new_arena(void) {
    return kdbx_arena_alloc(4096U, NULL, 0U);
}

static bool build_with_xml(const char* xml, KDBXGroup** root, char* error, size_t error_size) {
    KDBXProtectedStream stream;
    uint8_t key[32];
    memset(key, 0x11, sizeof(key));
    assert(kdbx_protected_stream_init(&stream, KDBXProtectedStreamChaCha20, key, sizeof(key)));

    KDBXArena* arena = new_arena();
    assert(arena != NULL);

    bool ok = kdbx_model_loader_build(
        xml, strlen(xml), &stream, arena, root, error, error_size);
    if(ok) {
        kdbx_group_free(*root);
    }
    kdbx_arena_free(arena);
    return ok;
}

static void test_model_build(void) {
    uint8_t key[32];
    memset(key, 0x11, sizeof(key));

    KDBXProtectedStream encoder;
    assert(kdbx_protected_stream_init(&encoder, KDBXProtectedStreamChaCha20, key, sizeof(key)));

    char password_a[64];
    char custom_a[64];
    char history_b[64];
    char password_c[64];
    protected_b64(&encoder, "PASSWORD_A", password_a);
    protected_b64(&encoder, "CUSTOM_A", custom_a);
    protected_b64(&encoder, "HISTORY_B", history_b);
    protected_b64(&encoder, "PASSWORD_C", password_c);

    const char* fmt =
        "<KeePassFile>"
        "<Meta><DatabaseName>ignored</DatabaseName></Meta>"
        "<Root>"
        "<Group>"
        "<UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID>"
        "<Name>Root</Name>"
        "<IconID>48</IconID>"
        "<Group>"
        "<UUID>AQEBAQEBAQEBAQEBAQEBAQ==</UUID>"
        "<Name>Internet</Name>"
        "<IconID>48</IconID>"
        "<Entry>"
        "<UUID>AgICAgICAgICAgICAgICAg==</UUID>"
        "<IconID>0</IconID>"
        "<String><Key>Title</Key><Value>Example</Value></String>"
        "<String><Key>UserName</Key><Value>alice</Value></String>"
        "<String><Key>Password</Key><Value Protected=\"True\">%s</Value></String>"
        "<String><Key>URL</Key><Value>https://example.com</Value></String>"
        "<String><Key>Notes</Key><Value>hello notes</Value></String>"
        "<String><Key>Custom</Key><Value Protected=\"True\">%s</Value></String>"
        "<AutoType><DefaultSequence>{USERNAME}{TAB}{PASSWORD}</DefaultSequence></AutoType>"
        "<History><Entry>"
        "<String><Key>Password</Key><Value Protected=\"True\">%s</Value></String>"
        "</Entry></History>"
        "</Entry>"
        "<Entry>"
        "<UUID>AwMDAwMDAwMDAwMDAwMDAw==</UUID>"
        "<String><Key>Title</Key><Value>Second</Value></String>"
        "<String><Key>Password</Key><Value Protected=\"True\">%s</Value></String>"
        "</Entry>"
        "</Group>"
        "</Group>"
        "</Root>"
        "</KeePassFile>";

    char xml[4096];
    const int written = snprintf(
        xml,
        sizeof(xml),
        fmt,
        password_a,
        custom_a,
        history_b,
        password_c);
    assert(written > 0 && (size_t)written < sizeof(xml));

    KDBXProtectedStream stream;
    assert(kdbx_protected_stream_init(&stream, KDBXProtectedStreamChaCha20, key, sizeof(key)));

    KDBXArena* arena = new_arena();
    assert(arena != NULL);

    KDBXGroup* root = NULL;
    char error[256];
    assert(kdbx_model_loader_build(
        xml, strlen(xml), &stream, arena, &root, error, sizeof(error)));
    assert(root != NULL);
    assert(strcmp(root->name, "Root") == 0);
    assert(strcmp(root->uuid, "AAAAAAAAAAAAAAAAAAAAAA==") == 0);
    assert(root->icon_id == 48);
    assert(root->children != NULL);
    assert(root->children->next == NULL);

    KDBXGroup* internet = root->children;
    assert(strcmp(internet->name, "Internet") == 0);
    assert(strcmp(internet->uuid, "AQEBAQEBAQEBAQEBAQEBAQ==") == 0);
    assert(internet->icon_id == 48);
    assert(internet->parent == root);

    assert(internet->entries != NULL);
    KDBXEntry* example = internet->entries;
    assert(strcmp(example->title, "Example") == 0);
    assert(strcmp(example->username, "alice") == 0);
    assert(strcmp(example->password, "PASSWORD_A") == 0);
    assert(strcmp(example->url, "https://example.com") == 0);
    assert(strcmp(example->notes, "hello notes") == 0);
    assert(strcmp(example->uuid, "AgICAgICAgICAgICAgICAg==") == 0);
    assert(example->icon_id == 0);
    assert(strcmp(example->autotype_sequence, "{USERNAME}{TAB}{PASSWORD}") == 0);
    assert(kdbx_entry_is_loaded(example, KDBXEntryFieldPassword));

    const KDBXCustomField* custom = kdbx_entry_get_custom_fields(example);
    assert(custom != NULL);
    assert(strcmp(custom->key, "Custom") == 0);
    assert(strcmp(custom->value, "CUSTOM_A") == 0);
    assert(custom->protected_value);
    assert(kdbx_custom_field_is_loaded(custom));
    assert(custom->next == NULL);

    KDBXEntry* second = example->next;
    assert(second != NULL);
    assert(strcmp(second->title, "Second") == 0);
    assert(strcmp(second->password, "PASSWORD_C") == 0);
    assert(second->next == NULL);

    assert(kdbx_group_next_in_subtree(internet, root) == NULL);

    kdbx_group_free(root);
    kdbx_arena_free(arena);
}

static void test_malformed_base64_fails(void) {
    const char* xml =
        "<KeePassFile><Root><Group><Entry>"
        "<String><Key>Password</Key><Value Protected=\"True\">!!!!</Value></String>"
        "</Entry></Group></Root></KeePassFile>";

    KDBXGroup* root = NULL;
    char error[256];
    assert(!build_with_xml(xml, &root, error, sizeof(error)));
    assert(root == NULL);
    assert(error[0] != '\0');
}

static void test_excessive_depth_fails(void) {
    const char* prefix = "<KeePassFile><Root>";
    const char* group = "<Group><Name>g</Name>";
    const char* suffix = "</Root></KeePassFile>";
    const size_t groups = 70U;

    const size_t size =
        strlen(prefix) + groups * strlen(group) + groups * strlen("</Group>") + strlen(suffix) + 1U;
    char* xml = malloc(size);
    assert(xml != NULL);

    size_t pos = 0;
    memcpy(xml + pos, prefix, strlen(prefix));
    pos += strlen(prefix);
    for(size_t i = 0; i < groups; ++i) {
        memcpy(xml + pos, group, strlen(group));
        pos += strlen(group);
    }
    for(size_t i = 0; i < groups; ++i) {
        memcpy(xml + pos, "</Group>", strlen("</Group>"));
        pos += strlen("</Group>");
    }
    memcpy(xml + pos, suffix, strlen(suffix));
    pos += strlen(suffix);
    xml[pos] = '\0';

    KDBXGroup* root = NULL;
    char error[256];
    assert(!build_with_xml(xml, &root, error, sizeof(error)));
    assert(root == NULL);
    assert(error[0] != '\0');

    free(xml);
}

static void test_oversized_value_fails(void) {
    const char* prefix =
        "<KeePassFile><Root><Group><Entry>"
        "<String><Key>Title</Key><Value>";
    const char* suffix = "</Value></String></Entry></Group></Root></KeePassFile>";
    const size_t value_size = 1024U * 1024U + 1U;

    const size_t size = strlen(prefix) + value_size + strlen(suffix) + 1U;
    char* xml = malloc(size);
    assert(xml != NULL);

    size_t pos = 0;
    memcpy(xml + pos, prefix, strlen(prefix));
    pos += strlen(prefix);
    memset(xml + pos, 'A', value_size);
    pos += value_size;
    memcpy(xml + pos, suffix, strlen(suffix));
    pos += strlen(suffix);
    xml[pos] = '\0';

    KDBXGroup* root = NULL;
    char error[256];
    assert(!build_with_xml(xml, &root, error, sizeof(error)));
    assert(root == NULL);
    assert(error[0] != '\0');

    free(xml);
}

static void test_invalid_arguments(void) {
    KDBXProtectedStream stream;
    uint8_t key[32];
    memset(key, 0x11, sizeof(key));
    assert(kdbx_protected_stream_init(&stream, KDBXProtectedStreamChaCha20, key, sizeof(key)));
    KDBXArena* arena = new_arena();
    assert(arena != NULL);

    KDBXGroup* root = (KDBXGroup*)1;
    char error[128];
    assert(!kdbx_model_loader_build(NULL, 0U, &stream, arena, &root, error, sizeof(error)));
    assert(root == NULL);
    assert(error[0] != '\0');

    kdbx_arena_free(arena);
}

int main(void) {
    test_model_build();
    test_malformed_base64_fails();
    test_excessive_depth_fails();
    test_oversized_value_fails();
    test_invalid_arguments();
    puts("model loader ok");
    return 0;
}
