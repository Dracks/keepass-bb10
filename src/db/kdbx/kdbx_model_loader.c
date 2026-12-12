#include "kdbx_model_loader.h"

#include "kdbx/xml_parser.h"
#include "memzero.h"

#include <stdlib.h>
#include <string.h>

/* Per-field cap. Bigger values are rejected instead of silently truncated. */
#define KDBX_MODEL_LOADER_MAX_TEXT (1024U * 1024U)

typedef struct {
    KDBXGroup* root;
    KDBXGroup* current_group;
    KDBXEntry* current_entry;
    KDBXArena* arena;
    KDBXProtectedStream* stream;

    size_t depth;
    size_t skip_depth;
    size_t history_depth;

    bool in_string;
    bool in_autotype;
    bool in_key;
    bool in_value;
    bool value_protected;

    char* text;
    size_t text_len;
    size_t text_cap;

    char* key;
    size_t key_len;
    size_t key_cap;

    char* value;
    size_t value_len;
    size_t value_cap;

    bool failed;
    char* error;
    size_t error_size;
} KDBXModelLoader;

static void kdbx_model_loader_set_error(KDBXModelLoader* loader, const char* message) {
    if(loader->failed) {
        return;
    }

    loader->failed = true;
    if(loader->error != NULL && loader->error_size > 0U) {
        strncpy(loader->error, message, loader->error_size - 1U);
        loader->error[loader->error_size - 1U] = '\0';
    }
}

static void kdbx_model_loader_buffer_reset(char* buffer, size_t* length) {
    *length = 0U;
    if(buffer != NULL) {
        buffer[0] = '\0';
    }
}

static bool kdbx_model_loader_buffer_append(
    KDBXModelLoader* loader,
    char** buffer,
    size_t* length,
    size_t* capacity,
    const char* data,
    size_t data_size) {
    if(data_size == 0U) {
        return true;
    }
    if(data == NULL || data_size > (KDBX_MODEL_LOADER_MAX_TEXT - *length)) {
        kdbx_model_loader_set_error(loader, "The database contains an oversized value.");
        return false;
    }

    const size_t required = *length + data_size + 1U;
    if(required > *capacity) {
        size_t next_capacity = *capacity > 0U ? *capacity : 64U;
        while(next_capacity < required) {
            if(next_capacity > (KDBX_MODEL_LOADER_MAX_TEXT + 1U) / 2U) {
                next_capacity = required;
                break;
            }
            next_capacity *= 2U;
        }

        char* next = realloc(*buffer, next_capacity);
        if(next == NULL) {
            kdbx_model_loader_set_error(
                loader, "Not enough memory is available to load the database.");
            return false;
        }
        *buffer = next;
        *capacity = next_capacity;
    }

    memcpy(*buffer + *length, data, data_size);
    *length += data_size;
    (*buffer)[*length] = '\0';
    return true;
}

static bool kdbx_model_loader_is_skip_tag(const char* name) {
    static const char* const skip_tags[] = {
        "Meta",
        "Times",
        "Binary",
        "CustomData",
        "Tags",
        "DeletedObjects",
    };

    for(size_t i = 0; i < sizeof(skip_tags) / sizeof(skip_tags[0]); ++i) {
        if(strcmp(name, skip_tags[i]) == 0) {
            return true;
        }
    }
    return false;
}

static bool kdbx_model_loader_attribute_is_true(const char** attributes, const char* name) {
    if(attributes == NULL) {
        return false;
    }

    for(size_t i = 0; attributes[i] != NULL && attributes[i + 1U] != NULL; i += 2U) {
        if(strcmp(attributes[i], name) == 0) {
            return strcmp(attributes[i + 1U], "True") == 0 ||
                   strcmp(attributes[i + 1U], "true") == 0 ||
                   strcmp(attributes[i + 1U], "1") == 0;
        }
    }
    return false;
}

static void kdbx_model_loader_begin_group(KDBXModelLoader* loader) {
    KDBXGroup* group = kdbx_group_alloc(loader->arena);
    if(group == NULL) {
        kdbx_model_loader_set_error(
            loader, "Not enough memory is available to load the database.");
        return;
    }

    KDBXGroup* parent = loader->current_group;
    if(parent == NULL && loader->root != NULL) {
        /* KeePass files have one root group; tolerate extras as children. */
        parent = loader->root;
    }

    if(parent != NULL) {
        group->parent = parent;
        if(parent->children == NULL) {
            parent->children = group;
        } else {
            KDBXGroup* tail = parent->children;
            while(tail->next != NULL) {
                tail = tail->next;
            }
            tail->next = group;
        }
    } else {
        loader->root = group;
    }

    loader->current_group = group;
}

static void kdbx_model_loader_begin_entry(KDBXModelLoader* loader) {
    if(loader->current_group == NULL) {
        kdbx_model_loader_set_error(loader, "The database contains an entry outside a group.");
        return;
    }

    KDBXEntry* entry = kdbx_entry_alloc(loader->arena);
    if(entry == NULL) {
        kdbx_model_loader_set_error(
            loader, "Not enough memory is available to load the database.");
        return;
    }

    /* Prepend while parsing; kdbx_group_restore_source_entry_order() flips the
     * list back once the document is complete. */
    entry->next = loader->current_group->entries;
    loader->current_group->entries = entry;
    loader->current_entry = entry;
}

static void kdbx_model_loader_apply_icon(KDBXModelLoader* loader, const char* text) {
    char* end = NULL;
    unsigned long icon = strtoul(text, &end, 10);
    const bool parsed = end != NULL && end != text;
    const uint8_t default_icon = loader->current_entry != NULL ? KDBX_ICON_ID_ENTRY_DEFAULT :
                                                                 KDBX_ICON_ID_GROUP_DEFAULT;

    uint8_t value = default_icon;
    if(parsed && icon < KDBX_ICON_ID_COUNT) {
        value = (uint8_t)icon;
    }

    if(loader->current_entry != NULL) {
        loader->current_entry->icon_id = value;
    } else if(loader->current_group != NULL) {
        loader->current_group->icon_id = value;
    }
}

static void kdbx_model_loader_apply_loaded(
    KDBXModelLoader* loader,
    uint32_t field_mask,
    const char* value,
    size_t value_len) {
    if(!kdbx_entry_set_loaded_text(loader->current_entry, field_mask, value, value_len)) {
        kdbx_model_loader_set_error(
            loader, "Not enough memory is available to load the database.");
    }
}

static void kdbx_model_loader_finish_string(KDBXModelLoader* loader) {
    if(loader->failed) {
        return;
    }

    const bool skip_model = loader->history_depth > 0U || loader->current_entry == NULL;

    char* decoded = NULL;
    size_t decoded_len = 0U;
    const char* value = loader->value;
    size_t value_len = loader->value_len;

    if(loader->value_protected) {
        if(skip_model) {
            if(!kdbx_protected_value_discard(loader->stream, loader->value)) {
                kdbx_model_loader_set_error(
                    loader, "A protected value could not be decoded.");
                return;
            }
        } else {
            if(!kdbx_protected_value_decode(
                   loader->stream, loader->value, &decoded, &decoded_len)) {
                kdbx_model_loader_set_error(
                    loader, "A protected value could not be decoded.");
                return;
            }
            value = decoded;
            value_len = decoded_len;
        }
    }

    if(skip_model) {
        if(decoded != NULL) {
            memzero(decoded, decoded_len);
            free(decoded);
        }
        return;
    }

    KDBXEntry* entry = loader->current_entry;

    if(loader->key_len == 0U) {
        /* No key means there is nothing to attach. */
    } else if(strcmp(loader->key, "Title") == 0) {
        if(!kdbx_entry_set_title(entry, loader->arena, value)) {
            kdbx_model_loader_set_error(
                loader, "Not enough memory is available to load the database.");
        }
    } else if(strcmp(loader->key, "UserName") == 0) {
        kdbx_model_loader_apply_loaded(loader, KDBXEntryFieldUsername, value, value_len);
    } else if(strcmp(loader->key, "Password") == 0) {
        kdbx_model_loader_apply_loaded(loader, KDBXEntryFieldPassword, value, value_len);
    } else if(strcmp(loader->key, "URL") == 0) {
        kdbx_model_loader_apply_loaded(loader, KDBXEntryFieldUrl, value, value_len);
    } else if(strcmp(loader->key, "Notes") == 0) {
        kdbx_model_loader_apply_loaded(loader, KDBXEntryFieldNotes, value, value_len);
    } else if(value_len > 0U) {
        KDBXFieldRef ref;
        ref.first_record = 0U;
        ref.plain_len = value_len > UINT16_MAX ? UINT16_MAX : (uint16_t)value_len;

        KDBXCustomField* field =
            kdbx_entry_add_custom_field_ex(entry, loader->arena, loader->key, &ref, loader->value_protected);
        if(field == NULL ||
           !kdbx_custom_field_set_loaded_text(field, value, value_len)) {
            kdbx_model_loader_set_error(
                loader, "Not enough memory is available to load the database.");
        }
    }

    if(decoded != NULL) {
        memzero(decoded, decoded_len);
        free(decoded);
    }
}

static void kdbx_model_loader_start_element(void* context, const char* name, const char** attributes) {
    KDBXModelLoader* loader = context;

    loader->depth++;
    if(loader->depth > 64U) {
        kdbx_model_loader_set_error(loader, "The database XML is nested too deeply.");
        return;
    }
    if(loader->failed) {
        return;
    }

    /* Sections whose contents never contribute to the model. They are still
     * walked so protected values can be consumed from the stream. */
    if(loader->skip_depth > 0U) {
        loader->skip_depth++;
        if(strcmp(name, "Value") == 0) {
            loader->in_value = true;
            loader->value_protected = kdbx_model_loader_attribute_is_true(attributes, "Protected");
            kdbx_model_loader_buffer_reset(loader->value, &loader->value_len);
        }
        return;
    }
    if(kdbx_model_loader_is_skip_tag(name)) {
        loader->skip_depth = 1U;
        return;
    }

    const bool in_history = loader->history_depth > 0U;

    if(strcmp(name, "History") == 0) {
        if(in_history || loader->current_entry != NULL) {
            loader->history_depth++;
        }
        return;
    }

    if(strcmp(name, "String") == 0) {
        if(in_history || loader->current_entry != NULL) {
            loader->in_string = true;
            loader->value_protected = false;
            kdbx_model_loader_buffer_reset(loader->key, &loader->key_len);
            kdbx_model_loader_buffer_reset(loader->value, &loader->value_len);
        }
        kdbx_model_loader_buffer_reset(loader->text, &loader->text_len);
        return;
    }

    if(strcmp(name, "Key") == 0) {
        loader->in_key = true;
        kdbx_model_loader_buffer_reset(loader->key, &loader->key_len);
        return;
    }

    if(strcmp(name, "Value") == 0) {
        loader->in_value = true;
        loader->value_protected = kdbx_model_loader_attribute_is_true(attributes, "Protected");
        kdbx_model_loader_buffer_reset(loader->value, &loader->value_len);
        return;
    }

    if(in_history) {
        /* The history entry is intentionally not attached to the model. */
        return;
    }

    kdbx_model_loader_buffer_reset(loader->text, &loader->text_len);

    if(strcmp(name, "Group") == 0) {
        kdbx_model_loader_begin_group(loader);
    } else if(strcmp(name, "Entry") == 0) {
        kdbx_model_loader_begin_entry(loader);
    } else if(strcmp(name, "AutoType") == 0) {
        loader->in_autotype = true;
    }
}

static void kdbx_model_loader_end_element(void* context, const char* name) {
    KDBXModelLoader* loader = context;

    if(loader->failed) {
        return;
    }

    if(loader->skip_depth > 0U) {
        if(strcmp(name, "Value") == 0 && loader->in_value) {
            if(loader->value_protected &&
               !kdbx_protected_value_discard(loader->stream, loader->value)) {
                kdbx_model_loader_set_error(
                    loader, "A protected value could not be decoded.");
                return;
            }
            loader->in_value = false;
            loader->value_protected = false;
        }
        loader->skip_depth--;
        loader->depth--;
        return;
    }

    const bool in_history = loader->history_depth > 0U;

    if(strcmp(name, "String") == 0) {
        if(loader->in_string) {
            kdbx_model_loader_finish_string(loader);
            loader->in_string = false;
            loader->in_key = false;
            loader->in_value = false;
            loader->value_protected = false;
        }
    } else if(strcmp(name, "Key") == 0) {
        loader->in_key = false;
    } else if(strcmp(name, "Value") == 0) {
        if(!loader->in_string) {
            if(loader->value_protected &&
               !kdbx_protected_value_discard(loader->stream, loader->value)) {
                kdbx_model_loader_set_error(
                    loader, "A protected value could not be decoded.");
                return;
            }
            loader->value_protected = false;
        }
        loader->in_value = false;
    } else if(strcmp(name, "History") == 0) {
        if(loader->history_depth > 0U) {
            loader->history_depth--;
        }
    } else if(!in_history) {
        if(strcmp(name, "Group") == 0) {
            if(loader->current_group != NULL) {
                loader->current_group = loader->current_group->parent;
            }
        } else if(strcmp(name, "Entry") == 0) {
            loader->current_entry = NULL;
        } else if(strcmp(name, "UUID") == 0) {
            if(loader->current_entry != NULL) {
                if(!kdbx_entry_set_uuid(loader->current_entry, loader->arena, loader->text)) {
                    kdbx_model_loader_set_error(
                        loader, "Not enough memory is available to load the database.");
                }
            } else if(loader->current_group != NULL) {
                if(!kdbx_group_set_uuid(loader->current_group, loader->arena, loader->text)) {
                    kdbx_model_loader_set_error(
                        loader, "Not enough memory is available to load the database.");
                }
            }
        } else if(strcmp(name, "Name") == 0) {
            if(loader->current_group != NULL &&
               !kdbx_group_set_name(loader->current_group, loader->arena, loader->text)) {
                kdbx_model_loader_set_error(
                    loader, "Not enough memory is available to load the database.");
            }
        } else if(strcmp(name, "IconID") == 0) {
            kdbx_model_loader_apply_icon(loader, loader->text);
        } else if(strcmp(name, "DefaultSequence") == 0) {
            if(loader->current_entry != NULL) {
                kdbx_model_loader_apply_loaded(
                    loader, KDBXEntryFieldAutotype, loader->text, loader->text_len);
            }
        } else if(strcmp(name, "AutoType") == 0) {
            loader->in_autotype = false;
        } else if(strcmp(name, "Title") == 0) {
            if(loader->current_entry != NULL &&
               !kdbx_entry_set_title(loader->current_entry, loader->arena, loader->text)) {
                kdbx_model_loader_set_error(
                    loader, "Not enough memory is available to load the database.");
            }
        } else if(strcmp(name, "UserName") == 0) {
            if(loader->current_entry != NULL) {
                kdbx_model_loader_apply_loaded(
                    loader, KDBXEntryFieldUsername, loader->text, loader->text_len);
            }
        } else if(strcmp(name, "Password") == 0) {
            if(loader->current_entry != NULL) {
                kdbx_model_loader_apply_loaded(
                    loader, KDBXEntryFieldPassword, loader->text, loader->text_len);
            }
        } else if(strcmp(name, "URL") == 0) {
            if(loader->current_entry != NULL) {
                kdbx_model_loader_apply_loaded(
                    loader, KDBXEntryFieldUrl, loader->text, loader->text_len);
            }
        } else if(strcmp(name, "Notes") == 0) {
            if(loader->current_entry != NULL) {
                kdbx_model_loader_apply_loaded(
                    loader, KDBXEntryFieldNotes, loader->text, loader->text_len);
            }
        }
    }

    loader->depth--;
}

static void kdbx_model_loader_character_data(void* context, const char* data, int len) {
    KDBXModelLoader* loader = context;

    if(loader->failed || len <= 0) {
        return;
    }

    if(loader->in_key) {
        kdbx_model_loader_buffer_append(
            loader, &loader->key, &loader->key_len, &loader->key_cap, data, (size_t)len);
    } else if(loader->in_value) {
        kdbx_model_loader_buffer_append(
            loader, &loader->value, &loader->value_len, &loader->value_cap, data, (size_t)len);
    } else if(loader->skip_depth == 0U) {
        kdbx_model_loader_buffer_append(
            loader, &loader->text, &loader->text_len, &loader->text_cap, data, (size_t)len);
    }
}

static void kdbx_model_loader_clear_buffers(KDBXModelLoader* loader) {
    if(loader->text != NULL) {
        memzero(loader->text, loader->text_cap);
        free(loader->text);
    }
    if(loader->key != NULL) {
        memzero(loader->key, loader->key_cap);
        free(loader->key);
    }
    if(loader->value != NULL) {
        memzero(loader->value, loader->value_cap);
        free(loader->value);
    }
    loader->text = NULL;
    loader->key = NULL;
    loader->value = NULL;
    loader->text_len = loader->key_len = loader->value_len = 0U;
    loader->text_cap = loader->key_cap = loader->value_cap = 0U;
}

bool kdbx_model_loader_build(
    const char* xml,
    size_t xml_size,
    KDBXProtectedStream* protected_stream,
    KDBXArena* arena,
    KDBXGroup** out_root,
    char* error,
    size_t error_size) {
    KDBXModelLoader loader;
    memset(&loader, 0, sizeof(loader));

    if(out_root != NULL) {
        *out_root = NULL;
    }
    if(error != NULL && error_size > 0U) {
        error[0] = '\0';
    }

    if(xml == NULL || protected_stream == NULL || arena == NULL || out_root == NULL) {
        if(error != NULL && error_size > 0U) {
            strncpy(error, "The database XML is invalid.", error_size - 1U);
            error[error_size - 1U] = '\0';
        }
        return false;
    }

    loader.stream = protected_stream;
    loader.arena = arena;
    loader.error = error;
    loader.error_size = error_size;

    XmlParser* parser = xml_parser_alloc();
    if(parser == NULL) {
        if(error != NULL && error_size > 0U) {
            strncpy(error, "Not enough memory is available to load the database.", error_size - 1U);
            error[error_size - 1U] = '\0';
        }
        return false;
    }

    xml_parser_set_callback_context(parser, &loader);
    xml_parser_set_element_handlers(
        parser, kdbx_model_loader_start_element, kdbx_model_loader_end_element);
    xml_parser_set_character_data_handler(parser, kdbx_model_loader_character_data);

    bool parsed = xml_parser_parse(parser, xml, xml_size);
    if(!parsed && !loader.failed) {
        kdbx_model_loader_set_error(
            &loader,
            xml_parser_get_last_error(parser) != NULL ? xml_parser_get_last_error(parser) :
                                                        "The database XML could not be parsed.");
    }

    xml_parser_free(parser);
    kdbx_model_loader_clear_buffers(&loader);

    if(loader.failed) {
        if(error != NULL && error_size > 0U && error[0] == '\0') {
            strncpy(error, "The database XML could not be parsed.", error_size - 1U);
            error[error_size - 1U] = '\0';
        }
        if(loader.root != NULL) {
            kdbx_group_free(loader.root);
        }
        return false;
    }

    if(loader.root == NULL) {
        if(error != NULL && error_size > 0U) {
            strncpy(error, "The database XML does not contain a root group.", error_size - 1U);
            error[error_size - 1U] = '\0';
        }
        return false;
    }

    kdbx_group_restore_source_entry_order(loader.root);
    *out_root = loader.root;
    return true;
}
