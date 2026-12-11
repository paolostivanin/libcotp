#pragma once

#include "../cotp.h"

bool cotp_ascii_equal(const char *text, const char *literal, size_t len);
char *cotp_pct_decode_n(const char *in, size_t len, cotp_error_t *err);
char *cotp_pct_encode(const char *in);
void cotp_free_secret(char *secret);
