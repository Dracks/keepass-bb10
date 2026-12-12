#pragma once
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
void furi_hal_random_fill_buf(uint8_t* buf, size_t len);
#ifdef __cplusplus
}
#endif
