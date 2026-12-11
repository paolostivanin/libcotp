#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <limits.h>
#include "../cotp.h"
#include "base32.h"
#include "secure_zero.h"
#include "pct.h"

#define YAOTP_URI_PREFIX     "otpauth://yaotp/"
#define YAOTP_URI_PREFIX_LEN 16

// Cap opaque pass-through fields (track_id, uid) at 128 decoded bytes each. The Yandex format
// keeps these short (UUID-like); refusing oversized values prevents URI-bomb-style allocations.
#define YAOTP_OPAQUE_MAX     128

static int
parse_int (const char *s, size_t len, long *out)
{
    if (len == 0 || len > 30) return 0;
    char buf[32];
    memcpy (buf, s, len);
    buf[len] = '\0';
    char *end = NULL;
    errno = 0;
    long v = strtol (buf, &end, 10);
    if (errno != 0 || end == buf || *end != '\0') return 0;
    *out = v;
    return 1;
}

void
cotp_yaotp_uri_free (cotp_yaotp_uri *u)
{
    if (!u) return;
    cotp_free_secret(u->secret);
    free (u->account);
    free (u->issuer);
    free (u->track_id);
    free (u->uid);
    free (u);
}

static cotp_yaotp_uri *
parse(const char *uri, bool strict, char **pin_out, cotp_error_t *err)
{
    cotp_error_t local_err = NO_ERROR;
    cotp_error_t *errp = err ? err : &local_err;

    if (uri == NULL || !cotp_ascii_equal(uri, YAOTP_URI_PREFIX, YAOTP_URI_PREFIX_LEN) ||
        (strict && strchr(uri, '#'))) {
        *errp = INVALID_USER_INPUT;
        return NULL;
    }

    const char *p = uri + YAOTP_URI_PREFIX_LEN;

    // Label up to '?'. Account from label takes precedence over "&name=" query param.
    const char *qmark = strchr (p, '?');
    size_t label_len = qmark ? (size_t)(qmark - p) : strlen (p);

    char *label_account_raw = NULL;
    if (label_len > 0) {
        label_account_raw = cotp_pct_decode_n (p, label_len, errp);
        if (!label_account_raw) return NULL;
    }

    cotp_yaotp_uri *u = calloc (1, sizeof (*u));
    if (!u) {
        free (label_account_raw);
        *errp = MEMORY_ALLOCATION_ERROR;
        return NULL;
    }
    u->account    = label_account_raw;
    u->pin_length = -1;

    int saw_pin_length = 0;
    const char *encoded_pin = NULL;
    size_t encoded_pin_len = 0;
    bool saw_secret = false;

    if (qmark) {
        const char *qp = qmark + 1;
        while (*qp) {
            const char *amp = strchr (qp, '&');
            size_t seg_len = amp ? (size_t)(amp - qp) : strlen (qp);
            const char *eq = memchr (qp, '=', seg_len);
            if (!eq) {
                // Segment without '=': skip it, but keep parsing the rest.
                if (!amp) break;
                qp = amp + 1;
                continue;
            }
            size_t key_len = (size_t)(eq - qp);
            const char *val = eq + 1;
            size_t val_len = seg_len - key_len - 1;

            if (key_len == 6 && cotp_ascii_equal (qp, "secret", 6)) {
                if (strict && saw_secret) {
                    cotp_yaotp_uri_free(u);
                    *errp = INVALID_USER_INPUT;
                    return NULL;
                }
                saw_secret = true;
                cotp_free_secret(u->secret);
                u->secret = cotp_pct_decode_n (val, val_len, errp);
                if (!u->secret) { cotp_yaotp_uri_free (u); return NULL; }
            } else if (key_len == 6 && cotp_ascii_equal (qp, "issuer", 6)) {
                free (u->issuer);
                u->issuer = cotp_pct_decode_n (val, val_len, errp);
                if (!u->issuer) { cotp_yaotp_uri_free (u); return NULL; }
            } else if (key_len == 4 && cotp_ascii_equal (qp, "name", 4)) {
                // Only set from query if the label didn't already provide an account.
                if (!u->account) {
                    u->account = cotp_pct_decode_n (val, val_len, errp);
                    if (!u->account) { cotp_yaotp_uri_free (u); return NULL; }
                }
            } else if (pin_out && key_len == 3 && cotp_ascii_equal(qp, "pin", 3)) {
                if (encoded_pin || val_len > 96) {
                    cotp_yaotp_uri_free(u);
                    *errp = INVALID_YAOTP_PIN;
                    return NULL;
                }
                encoded_pin = val;
                encoded_pin_len = val_len;
            } else if (key_len == 10 && cotp_ascii_equal (qp, "pin_length", 10)) {
                long v;
                if ((strict && saw_pin_length) || !parse_int (val, val_len, &v) ||
                    v < INT_MIN || v > INT_MAX) {
                    cotp_yaotp_uri_free (u); *errp = INVALID_YAOTP_PIN; return NULL;
                }
                u->pin_length = (int)v;
                saw_pin_length = 1;
            } else if (key_len == 8 && cotp_ascii_equal (qp, "track_id", 8)) {
                if (val_len > YAOTP_OPAQUE_MAX * 3) {
                    cotp_yaotp_uri_free (u); *errp = INVALID_USER_INPUT; return NULL;
                }
                free (u->track_id);
                u->track_id = cotp_pct_decode_n (val, val_len, errp);
                if (!u->track_id) { cotp_yaotp_uri_free (u); return NULL; }
                if (strlen (u->track_id) > YAOTP_OPAQUE_MAX) {
                    cotp_yaotp_uri_free (u); *errp = INVALID_USER_INPUT; return NULL;
                }
            } else if (key_len == 3 && cotp_ascii_equal (qp, "uid", 3)) {
                if (val_len > YAOTP_OPAQUE_MAX * 3) {
                    cotp_yaotp_uri_free (u); *errp = INVALID_USER_INPUT; return NULL;
                }
                free (u->uid);
                u->uid = cotp_pct_decode_n (val, val_len, errp);
                if (!u->uid) { cotp_yaotp_uri_free (u); return NULL; }
                if (strlen (u->uid) > YAOTP_OPAQUE_MAX) {
                    cotp_yaotp_uri_free (u); *errp = INVALID_USER_INPUT; return NULL;
                }
            }
            // Unknown keys silently ignored, matching cotp_otpauth_uri_parse's behavior.

            if (!amp) break;
            qp = amp + 1;
        }
    }

    size_t encoded_len, decoded_len;
    *errp = cotp_check_otp_secret(u->secret, &encoded_len, &decoded_len);
    if (*errp != NO_ERROR) {
        if (*errp == EMPTY_STRING) *errp = INVALID_USER_INPUT;
        cotp_yaotp_uri_free(u);
        return NULL;
    }
    if (strict) {
        int expected = -1;
        if (decoded_len == 16 && pin_out) {
            uint8_t *key = cotp_base32_decode_bytes(u->secret, encoded_len, &decoded_len, errp);
            if (!key) {
                cotp_yaotp_uri_free(u);
                return NULL;
            }
            cotp_secure_memzero(key, decoded_len);
            free(key);
        } else {
            expected = cotp_yaotp_secret_pin_length(u->secret, errp);
            if (expected < 0) {
                cotp_yaotp_uri_free(u);
                return NULL;
            }
        }

        if (encoded_pin) {
            char *text = cotp_pct_decode_n(encoded_pin, encoded_pin_len, errp);
            if (!text) {
                cotp_yaotp_uri_free(u);
                return NULL;
            }
            size_t len;
            uint8_t *pin = cotp_base32_decode_bytes(text, strlen(text), &len, errp);
            cotp_free_secret(text);
            if (!pin) {
                cotp_yaotp_uri_free(u);
                if (*errp != MEMORY_ALLOCATION_ERROR) *errp = INVALID_YAOTP_PIN;
                return NULL;
            }
            if (len < COTP_YAOTP_MIN_PIN_LENGTH || len > COTP_YAOTP_MAX_PIN_LENGTH ||
                strspn((const char *)pin, "0123456789") != len ||
                (expected >= 0 && len != (size_t)expected) ||
                (saw_pin_length && len != (size_t)u->pin_length)) {
                cotp_secure_memzero(pin, len);
                free(pin);
                cotp_yaotp_uri_free(u);
                *errp = INVALID_YAOTP_PIN;
                return NULL;
            }
            expected = (int)len;
            *pin_out = (char *)pin;
        }
        if ((saw_pin_length && expected >= 0 && u->pin_length != expected) ||
            (!saw_pin_length && !pin_out)) {
            cotp_yaotp_uri_free(u);
            *errp = INVALID_YAOTP_PIN;
            return NULL;
        }
        if (expected >= 0) {
            u->pin_length = expected;
            saw_pin_length = 1;
        }
    }
    if (!saw_pin_length ||
        u->pin_length < COTP_YAOTP_MIN_PIN_LENGTH ||
        u->pin_length > COTP_YAOTP_MAX_PIN_LENGTH) {
        cotp_yaotp_uri_free (u);
        *errp = INVALID_YAOTP_PIN;
        return NULL;
    }

    *errp = NO_ERROR;
    return u;
}

cotp_yaotp_uri *cotp_yaotp_uri_parse(const char *uri, cotp_error_t *err)
{
    return parse(uri, false, NULL, err);
}

cotp_yaotp_uri *cotp_yaotp_uri_parse_strict(const char *uri, cotp_error_t *err)
{
    return parse(uri, true, NULL, err);
}

cotp_yaotp_uri *cotp_yaotp_uri_import(const char *uri, char **pin, cotp_error_t *err)
{
    if (!pin) {
        if (err) *err = INVALID_USER_INPUT;
        return NULL;
    }
    *pin = NULL;
    return parse(uri, true, pin, err);
}

char *
cotp_yaotp_uri_build (const cotp_yaotp_uri *u, cotp_error_t *err)
{
    cotp_error_t local_err = NO_ERROR;
    cotp_error_t *errp = err ? err : &local_err;

    if (!u) {
        *errp = INVALID_USER_INPUT;
        return NULL;
    }
    size_t encoded_len, decoded_len;
    *errp = cotp_check_otp_secret(u->secret, &encoded_len, &decoded_len);
    if (*errp != NO_ERROR) {
        if (*errp == EMPTY_STRING) *errp = INVALID_USER_INPUT;
        return NULL;
    }
    if (u->pin_length < COTP_YAOTP_MIN_PIN_LENGTH ||
        u->pin_length > COTP_YAOTP_MAX_PIN_LENGTH) {
        *errp = INVALID_YAOTP_PIN;
        return NULL;
    }
    // Match the parser's cap so build() cannot emit a URI that parse() rejects.
    if ((u->track_id && strlen (u->track_id) > YAOTP_OPAQUE_MAX) ||
        (u->uid      && strlen (u->uid)      > YAOTP_OPAQUE_MAX)) {
        *errp = INVALID_USER_INPUT;
        return NULL;
    }

    char *enc_account  = u->account  ? cotp_pct_encode (u->account)  : NULL;
    char *enc_secret   = cotp_pct_encode (u->secret);
    char *enc_issuer   = u->issuer   ? cotp_pct_encode (u->issuer)   : NULL;
    char *enc_track_id = u->track_id ? cotp_pct_encode (u->track_id) : NULL;
    char *enc_uid      = u->uid      ? cotp_pct_encode (u->uid)      : NULL;

    if (!enc_secret ||
        (u->account  && !enc_account)  ||
        (u->issuer   && !enc_issuer)   ||
        (u->track_id && !enc_track_id) ||
        (u->uid      && !enc_uid)) {
        free (enc_account); cotp_free_secret (enc_secret); free (enc_issuer);
        free (enc_track_id); free (enc_uid);
        *errp = MEMORY_ALLOCATION_ERROR;
        return NULL;
    }

    // Format: otpauth://yaotp/[ACCOUNT]?secret=...&pin_length=N[&issuer=...][&track_id=...][&uid=...]
    // Literal format strings inline to satisfy -Wformat-nonliteral while keeping optional fields conditional.
    int n = snprintf (NULL, 0, "otpauth://yaotp/%s?secret=%s&pin_length=%d%s%s%s%s%s%s",
                      enc_account ? enc_account : "",
                      enc_secret, u->pin_length,
                      enc_issuer   ? "&issuer="   : "", enc_issuer   ? enc_issuer   : "",
                      enc_track_id ? "&track_id=" : "", enc_track_id ? enc_track_id : "",
                      enc_uid      ? "&uid="      : "", enc_uid      ? enc_uid      : "");
    if (n < 0) {
        free (enc_account); cotp_free_secret (enc_secret); free (enc_issuer);
        free (enc_track_id); free (enc_uid);
        *errp = MEMORY_ALLOCATION_ERROR;
        return NULL;
    }

    char *out = malloc ((size_t)n + 1);
    if (!out) {
        free (enc_account); cotp_free_secret (enc_secret); free (enc_issuer);
        free (enc_track_id); free (enc_uid);
        *errp = MEMORY_ALLOCATION_ERROR;
        return NULL;
    }

    snprintf (out, (size_t)n + 1, "otpauth://yaotp/%s?secret=%s&pin_length=%d%s%s%s%s%s%s",
              enc_account ? enc_account : "",
              enc_secret, u->pin_length,
              enc_issuer   ? "&issuer="   : "", enc_issuer   ? enc_issuer   : "",
              enc_track_id ? "&track_id=" : "", enc_track_id ? enc_track_id : "",
              enc_uid      ? "&uid="      : "", enc_uid      ? enc_uid      : "");

    free (enc_account); cotp_free_secret (enc_secret); free (enc_issuer);
    free (enc_track_id); free (enc_uid);

    *errp = NO_ERROR;
    return out;
}


char *cotp_yaotp_uri_build_strict(const cotp_yaotp_uri *u, cotp_error_t *err)
{
    cotp_error_t local;
    if (!err) err = &local;
    if (!u) {
        *err = INVALID_USER_INPUT;
        return NULL;
    }
    int expected = cotp_yaotp_secret_pin_length(u->secret, err);
    if (expected < 0) return NULL;
    if (expected != u->pin_length) {
        *err = INVALID_YAOTP_PIN;
        return NULL;
    }
    return cotp_yaotp_uri_build(u, err);
}
