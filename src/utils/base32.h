#pragma once

#include "../cotp.h"

cotp_error_t cotp_inspect_base32_secret(const char *text, size_t *encoded_len, size_t *decoded_len);
cotp_error_t cotp_check_otp_secret(const char *text, size_t *encoded_len, size_t *decoded_len);
uint8_t *cotp_decode_otp_secret(const char *text, size_t *bytes, cotp_error_t *err);
