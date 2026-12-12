#include "kdbx_parser.h"
#include <stdio.h>

int main(void) {
    KDBXParser* parser = kdbx_parser_alloc();
    if(parser == NULL) {
        fprintf(stderr, "kdbx_parser_alloc returned NULL\n");
        return 1;
    }
    kdbx_parser_free(parser);
    puts("smoke ok");
    return 0;
}
