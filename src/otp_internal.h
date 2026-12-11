#pragma once

#include "cotp.h"

cotp_error_t cotp_check_totp(int64_t timestamp, int digits, int period, int algo);
char *cotp_hotp_with_key(const uint8_t *key, size_t key_len, uint64_t counter,
                        int digits, int algo, bool steam, cotp_error_t *err);
