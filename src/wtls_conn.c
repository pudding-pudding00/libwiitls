/* TLS connection lifecycle: connect + handshake with deadlines, blocking
 * read/write over the non-blocking platform sockets. */
#include <ctype.h>
#include <limits.h>
#include <string.h>

#include <mbedtls/error.h>
#include <mbedtls/platform.h>
#include <mbedtls/x509.h>
#include <mbedtls/x509_crt.h>
#include <psa/crypto.h>

#include "plat/plat.h"
#include "wtls_castore.h"
#include "wtls_cred.h"
#include "wtls_dns.h"
#include "wtls_scache.h"
#include "wtls_internal.h"
#include "wtls_log.h"
#include "wtls_prof.h"
#include "wtls_time.h"

#define DEF_CONNECT_MS 5000u
#define DEF_HANDSHAKE_MS 10000u
#define DEF_IO_MS 15000u

static uint32_t s_last_verify_flags;

wtls_prof wtls_prof_last;

/* Serialized session scratch (single-threaded API; keeps 4 KiB off LWP stacks). */
static uint8_t s_blob[WTLS_SESSION_BLOB_MAX];

uint32_t wtls_last_verify_flags(void) { return s_last_verify_flags; }

/* ---- BIO ---------------------------------------------------------------- */

/* Send/recv time of the running handshake step (wtls_prof). */
static uint64_t s_step_io_us;

static void prof_io(uint64_t t0, uint64_t *us, uint32_t *calls) {
    uint64_t dt = wtls_plat_now_us() - t0;
    s_step_io_us += dt;
    *us += dt;
    ++*calls;
    wtls_prof_last.io_calls++;
}

static int bio_send(void *ctx, const unsigned char *buf, size_t len) {
    wtls_conn *c = ctx;
    uint64_t t0 = wtls_plat_now_us();
    int r = wtls_plat_send(c->fd, buf, len);
    prof_io(t0, &wtls_prof_last.send_us, &wtls_prof_last.send_calls);
    if (r > 0) return r;
    if (r == WTLS_WANT_WRITE) return MBEDTLS_ERR_SSL_WANT_WRITE;
    c->bio_err = WTLS_ERR_IO;
    return MBEDTLS_ERR_SSL_INTERNAL_ERROR;
}

static int bio_recv(void *ctx, unsigned char *buf, size_t len) {
    wtls_conn *c = ctx;
    uint64_t t0 = wtls_plat_now_us();
    int r = wtls_plat_recv(c->fd, buf, len);
    if (r > 0) prof_io(t0, &wtls_prof_last.recv_us, &wtls_prof_last.recv_calls);
    else prof_io(t0, &wtls_prof_last.recv_empty_us, &wtls_prof_last.recv_empty_calls);
    if (r > 0) return r;
    if (r == 0) return MBEDTLS_ERR_SSL_CONN_EOF;
    if (r == WTLS_WANT_READ) return MBEDTLS_ERR_SSL_WANT_READ;
    c->bio_err = WTLS_ERR_IO;
    return MBEDTLS_ERR_SSL_INTERNAL_ERROR;
}

/* ---- helpers ------------------------------------------------------------ */

/* Lower case, one trailing dot (the DNS root) removed. false if empty, too
 * long, or still ending in a dot ("host.." has an empty label). */
static bool normalize_host(const char *in, char out[256]) {
    size_t n = strlen(in);
    if (n > 0 && in[n - 1] == '.') n--;
    if (n == 0 || n > 253 || in[n - 1] == '.') return false;
    for (size_t i = 0; i < n; i++) out[i] = (char)tolower((unsigned char)in[i]);
    out[n] = 0;
    return true;
}

/* Certificate verification callback: enforces iPAddress SAN for IP literals
 * (no SNI per RFC 6066 §3) and optional SHA-256 SPKI pinning across the chain. */
static int verify_cert_cb(void *ctx, mbedtls_x509_crt *crt, int depth, uint32_t *flags) {
    wtls_conn *c = ctx;
    if (c->ip_literal && depth == 0) {
        bool ok = false;
        for (const mbedtls_x509_sequence *s = &crt->subject_alt_names; s && s->buf.p; s = s->next) {
            if ((s->buf.tag & MBEDTLS_ASN1_TAG_VALUE_MASK) == MBEDTLS_X509_SAN_IP_ADDRESS &&
                s->buf.len == 4 && memcmp(s->buf.p, &c->ipv4_be, 4) == 0) {
                ok = true;
                break;
            }
        }
        if (!ok) *flags |= MBEDTLS_X509_BADCERT_CN_MISMATCH;
    }
    if (c->n_spki_pins > 0) {
        uint8_t digest[WTLS_SPKI_SHA256_LEN];
        size_t hlen = 0;
        if (crt->pk_raw.p && crt->pk_raw.len > 0 &&
            psa_hash_compute(PSA_ALG_SHA_256, crt->pk_raw.p, crt->pk_raw.len,
                             digest, sizeof digest, &hlen) == PSA_SUCCESS &&
            hlen == sizeof digest) {
            for (uint8_t i = 0; i < c->n_spki_pins; i++) {
                if (memcmp(digest, c->spki_pins[i], sizeof digest) == 0) {
                    c->pin_matched = true;
                    break;
                }
            }
        }
        if (depth == 0 && !c->pin_matched) *flags |= MBEDTLS_X509_BADCERT_OTHER;
    }
    return 0;
}

/* true if verification ran and set flags (0xFFFFFFFF: it did not run). */
static bool cert_rejected(const wtls_conn *c) {
    uint32_t f = mbedtls_ssl_get_verify_result(&c->ssl);
    return f != 0 && f != UINT32_MAX;
}

static int map_mbedtls(const wtls_conn *c, int r) {
    if (c->bio_err) return c->bio_err;
    switch (r) {
    case PSA_ERROR_INSUFFICIENT_MEMORY:
        return WTLS_ERR_NOMEM;
    case MBEDTLS_ERR_SSL_CONN_EOF:
        return WTLS_ERR_IO;
    default:
        return WTLS_ERR_HANDSHAKE;
    }
}

/* Waits for the direction mbedtls asked for until deadline. OK | TIMEOUT | IO | CANCELLED. */
static int wait_io(wtls_conn *c, int want, uint64_t deadline) {
    for (;;) {
        if (c->abort_cb && c->abort_cb(c->abort_ctx)) {
            c->aborted = true;
            return WTLS_ERR_CANCELLED;
        }
        uint64_t now = wtls_plat_now_ms();
        if (now >= deadline) return WTLS_ERR_TIMEOUT;
        uint64_t left = deadline - now;
        uint32_t slice = (c->abort_cb && left > WTLS_POLL_SLICE_MS)
                             ? WTLS_POLL_SLICE_MS
                             : (left > UINT32_MAX ? UINT32_MAX : (uint32_t)left);
        int r = wtls_plat_poll(c->fd, want == MBEDTLS_ERR_SSL_WANT_READ,
                               want == MBEDTLS_ERR_SSL_WANT_WRITE, slice);
        if (r > 0) return WTLS_OK;
        if (r < 0) return WTLS_ERR_IO;
        if (!c->abort_cb) return WTLS_ERR_TIMEOUT;
    }
}

static void conn_free(wtls_conn *c) {
    if (!c) return;
    if (c->dns_job >= 0) wtls_dns_job_cancel(c->dns_job);
    if (c->cred) wtls_client_cred_release(c->cred);
    mbedtls_ssl_free(&c->ssl);
    mbedtls_ssl_config_free(&c->conf);
    if (c->fd >= 0) wtls_plat_close(c->fd);
    mbedtls_free(c->preread);
    mbedtls_free(c);
}

/* Offers a cached ticket for host:port with this connection's client
 * identity. Any failure just means a full handshake. */
static void offer_ticket(wtls_conn *c) {
    size_t len;
    if (wtls_scache_take(c->host, c->port, c->has_id, c->has_id ? c->id_fp : NULL,
                         s_blob, sizeof s_blob, &len, wtls_plat_now_ms()) != WTLS_OK)
        return;
    mbedtls_ssl_session sess;
    mbedtls_ssl_session_init(&sess);
    if (mbedtls_ssl_session_load(&sess, s_blob, len) == 0 && mbedtls_ssl_set_session(&c->ssl, &sess) == 0)
        c->offered_ticket = true;
    mbedtls_ssl_session_free(&sess);
    mbedtls_platform_zeroize(s_blob, len);
}

/* Called after MBEDTLS_ERR_SSL_RECEIVED_NEW_SESSION_TICKET. */
static void store_ticket(wtls_conn *c) {
    if (c->no_resumption) return;
    mbedtls_ssl_session sess;
    mbedtls_ssl_session_init(&sess);
    size_t len = 0;
    if (mbedtls_ssl_get_session(&c->ssl, &sess) == 0 &&
        mbedtls_ssl_session_save(&sess, s_blob, sizeof s_blob, &len) == 0)
        wtls_scache_put(c->host, c->port, c->has_id, c->has_id ? c->id_fp : NULL,
                        s_blob, len, wtls_plat_now_ms());
    mbedtls_ssl_session_free(&sess);
    mbedtls_platform_zeroize(s_blob, sizeof s_blob);
}

/* ---- public API --------------------------------------------------------- */

static void prof_handshake_step(wtls_conn *c, int *r_out) {
    int state = c->ssl.MBEDTLS_PRIVATE(state); /* no public getter */
    int slot = state >= 0 && state < WTLS_PROF_STATES ? state : WTLS_PROF_STATES - 1;
    s_step_io_us = 0;
    uint64_t s0 = wtls_plat_now_us();
    *r_out = mbedtls_ssl_handshake_step(&c->ssl);
    wtls_prof_last.step_us[slot] += wtls_plat_now_us() - s0;
    wtls_prof_last.step_io_us[slot] += s_step_io_us;
    wtls_prof_last.io_us += s_step_io_us;
    wtls_prof_last.step_n[slot]++;
}

static int start_tls_handshake(wtls_conn *c) {
    if (!c->ip_literal && !c->tunneled) wtls_dns_commit(c->host, c->ipv4_be, wtls_plat_now_ms());
    uint64_t p1 = wtls_plat_now_us();
    wtls_prof_last.connect_us = p1 - c->connect_t0_us;
    wtls_prof_last.connect_wait_us = wtls_plat_poll_wait_us - c->connect_w0_us;
    if (!c->no_resumption) offer_ticket(c);
    c->lookups_before = wtls_castore_lookups;
    c->handshake_t0_ms = wtls_plat_now_ms();
    c->stage_deadline_ms = c->handshake_t0_ms + c->handshake_timeout_ms;
    c->stage = WTLS_CONN_TLS_HANDSHAKE;
    wtls_prof_last.setup_us += wtls_plat_now_us() - p1;
    return WTLS_OK;
}

/* The helper thread's lookup: WTLS_OK once the addresses are in (the TCP connect stage starts), WTLS_WANT_READ while
 * it runs (wtls_get_fd() is -1), or the error. */
static int step_dns(wtls_conn *c) {
    if (c->abort_cb && c->abort_cb(c->abort_ctx)) {
        wtls_dns_job_cancel(c->dns_job);
        c->dns_job = -1;
        c->aborted = true;
        c->stage = WTLS_CONN_FAILED;
        return WTLS_ERR_CANCELLED;
    }
    int r = wtls_dns_job_poll(c->dns_job, c->addrs, &c->n_addrs);
    if (r == WTLS_WANT_READ) {
        if (c->dns_deadline_ms && wtls_plat_now_ms() >= c->dns_deadline_ms) {
            wtls_dns_job_cancel(c->dns_job);
            c->dns_job = -1;
            c->stage = WTLS_CONN_FAILED;
            return WTLS_ERR_TIMEOUT;
        }
        return WTLS_WANT_READ;
    }
    c->dns_job = -1;
    if (r != WTLS_OK) {
        c->stage = WTLS_CONN_FAILED;
        return WTLS_ERR_DNS;
    }
    c->dns_from_cache = false;
    c->stage = WTLS_CONN_TCP_CONNECT;
    c->stage_deadline_ms = wtls_plat_now_ms() + c->connect_timeout_ms; /* the connect budget starts when the address is known */
    return WTLS_OK;
}

static int step_tcp_connect(wtls_conn *c) {
    for (;;) {
        if (c->abort_cb && c->abort_cb(c->abort_ctx)) {
            c->aborted = true;
            c->stage = WTLS_CONN_FAILED;
            return WTLS_ERR_CANCELLED;
        }
        if (c->fd < 0) {
            if (c->addr_idx >= c->n_addrs) {
                if (!c->ip_literal && c->dns_from_cache && !c->dns_retried) {
                    wtls_dns_invalidate(c->host);
                    c->dns_retried = true;
                    if (wtls_dns_lookup_list(c->host, c->addrs, &c->n_addrs,
                                             &c->dns_from_cache, wtls_plat_now_ms()) == WTLS_OK) {
                        c->addr_idx = 0;
                        continue;
                    }
                    c->stage = WTLS_CONN_FAILED;
                    return WTLS_ERR_DNS;
                }
                c->stage = WTLS_CONN_FAILED;
                return WTLS_ERR_CONNECT;
            }
            uint64_t now = wtls_plat_now_ms();
            if (now >= c->stage_deadline_ms) {
                c->stage = WTLS_CONN_FAILED;
                return WTLS_ERR_TIMEOUT;
            }
            uint64_t left = c->stage_deadline_ms - now;
            size_t rem = c->n_addrs - c->addr_idx;
            uint32_t slice = (uint32_t)(left / rem);
            if (slice == 0) slice = 1;
            c->addr_deadline_ms = now + slice;
            int st = wtls_plat_connect_begin(c->addrs[c->addr_idx], c->port, &c->fd);
            if (st == WTLS_OK) {
                c->ipv4_be = c->addrs[c->addr_idx];
                return start_tls_handshake(c);
            }
            if (st == WTLS_WANT_WRITE) return WTLS_WANT_WRITE;
            c->fd = -1;
            c->addr_idx++;
            continue;
        }
        int st = wtls_plat_connect_check(c->fd, c->addrs[c->addr_idx], c->port);
        if (st == WTLS_OK) {
            c->ipv4_be = c->addrs[c->addr_idx];
            return start_tls_handshake(c);
        }
        if (st == WTLS_WANT_WRITE) {
            uint64_t now = wtls_plat_now_ms();
            if (now >= c->stage_deadline_ms) {
                wtls_plat_close(c->fd);
                c->fd = -1;
                c->stage = WTLS_CONN_FAILED;
                return WTLS_ERR_TIMEOUT;
            }
            if (now >= c->addr_deadline_ms) {
                wtls_plat_close(c->fd);
                c->fd = -1;
                c->addr_idx++;
                if (c->addr_idx >= c->n_addrs && (c->ip_literal || !c->dns_from_cache || c->dns_retried)) {
                    c->stage = WTLS_CONN_FAILED;
                    return WTLS_ERR_TIMEOUT;
                }
                continue;
            }
            return WTLS_WANT_WRITE;
        }
        wtls_plat_close(c->fd);
        c->fd = -1;
        c->addr_idx++;
    }
}

static int step_tls_handshake(wtls_conn *c) {
    int r = 0;
    while (r == 0 && !mbedtls_ssl_is_handshake_over(&c->ssl)) {
        if (c->abort_cb && c->abort_cb(c->abort_ctx)) {
            c->aborted = true;
            c->stage = WTLS_CONN_FAILED;
            return WTLS_ERR_CANCELLED;
        }
        if (wtls_plat_now_ms() >= c->stage_deadline_ms) {
            c->stage = WTLS_CONN_FAILED;
            return WTLS_ERR_TIMEOUT;
        }
        prof_handshake_step(c, &r);
    }
    if (r == 0) {
        c->handshake_ms = (uint32_t)(wtls_plat_now_ms() - c->handshake_t0_ms);
        c->stage = WTLS_CONN_READY;
        WTLS_LOG(WTLS_LOG_INFO, WTLS_LOG_CAT_HANDSHAKE, "%s: %s %s, %u ms", c->host,
                 mbedtls_ssl_get_version(&c->ssl), mbedtls_ssl_get_ciphersuite(&c->ssl),
                 (unsigned)c->handshake_ms);
        return WTLS_OK;
    }
    if (r == MBEDTLS_ERR_SSL_WANT_READ) return WTLS_WANT_READ;
    if (r == MBEDTLS_ERR_SSL_WANT_WRITE) return WTLS_WANT_WRITE;
    c->stage = WTLS_CONN_FAILED;
    if (r == MBEDTLS_ERR_X509_CERT_VERIFY_FAILED || cert_rejected(c)) {
        s_last_verify_flags = mbedtls_ssl_get_verify_result(&c->ssl);
        if (wtls_log_enabled(WTLS_LOG_ERROR, WTLS_LOG_CAT_CERT)) {
            char info[192];
            int n = mbedtls_x509_crt_verify_info(info, sizeof info, "", s_last_verify_flags);
            if (n > 0 && info[n - 1] == '\n') info[n - 1] = '\0';
            for (char *q = info; *q; q++)
                if (*q == '\n') *q = ';';
            wtls_log(WTLS_LOG_ERROR, WTLS_LOG_CAT_CERT, "%s: certificate rejected (flags 0x%x): %s",
                     c->host, (unsigned)s_last_verify_flags, n > 0 ? info : "no details");
        }
        return WTLS_ERR_CERT;
    }
    WTLS_LOG(WTLS_LOG_ERROR, WTLS_LOG_CAT_HANDSHAKE, "%s: handshake failed (mbedtls -0x%04x)", c->host,
             (unsigned)-r);
    return map_mbedtls(c, r);
}

static wtls_status conn_init_tls(wtls_conn **out, const char *host, uint16_t port,
                                 const wtls_options *opt, bool resolve_dns, bool async_dns) {
    *out = NULL;
    if (!host || port == 0) return WTLS_ERR_ARG;
    if (!wtls_core_initialized()) return WTLS_ERR_STATE;
    static const wtls_options k_defaults;
    if (!opt) opt = &k_defaults;
    uint8_t pins[WTLS_PINS_TOTAL][WTLS_SPKI_SHA256_LEN];
    uint8_t n_pins = 0;
    if (wtls_pins_collect(opt, pins, &n_pins) != WTLS_OK) return WTLS_ERR_ARG;

    char name[256];
    if (!normalize_host(host, name)) return WTLS_ERR_ARG;
    s_last_verify_flags = 0;
    if (opt->abort_cb && opt->abort_cb(opt->abort_ctx)) return WTLS_ERR_CANCELLED;
    if (!opt->insecure_skip_verify && wtls_time_check(wtls_plat_unix_time()) != WTLS_OK)
        return WTLS_ERR_CLOCK;
    if (wtls_plat_net_changed()) wtls_net_reset();

    wtls_conn *c = mbedtls_calloc(1, sizeof *c);
    if (!c) return WTLS_ERR_NOMEM;
    c->fd = -1;
    c->dns_job = -1;
    c->stage = WTLS_CONN_TCP_CONNECT;
    mbedtls_ssl_init(&c->ssl);
    mbedtls_ssl_config_init(&c->conf);
    memcpy(c->host, name, strlen(name) + 1);
    c->port = port;
    /* An unverified session must never be resumed by, or seed, a verified one:
     * resumption skips certificate verification. */
    c->no_resumption = opt->no_resumption || opt->insecure_skip_verify;
    c->connect_timeout_ms = opt->connect_timeout_ms ? opt->connect_timeout_ms : DEF_CONNECT_MS;
    c->handshake_timeout_ms = opt->handshake_timeout_ms ? opt->handshake_timeout_ms : DEF_HANDSHAKE_MS;
    c->io_timeout_ms = opt->io_timeout_ms ? opt->io_timeout_ms : DEF_IO_MS;
    c->abort_cb = opt->abort_cb;
    c->abort_ctx = opt->abort_ctx;
    if (!opt->insecure_skip_verify && n_pins > 0) {
        c->n_spki_pins = n_pins;
        memcpy(c->spki_pins, pins, (size_t)n_pins * WTLS_SPKI_SHA256_LEN);
    }
    int id_rc = wtls_conn_identity_fp(opt, &c->has_id, c->id_fp);
    if (id_rc != WTLS_OK) {
        conn_free(c);
        return (wtls_status)id_rc;
    }

    memset(&wtls_prof_last, 0, sizeof wtls_prof_last);
    uint64_t setup0 = wtls_plat_now_us();
    int r = wtls_conf_setup(&c->conf, opt);
    if (r == 0 && opt->client_cred) {
        /* mTLS: present the client chain. The credential is refcounted for
         * the connection's lifetime (released in conn_free). */
        r = mbedtls_ssl_conf_own_cert(&c->conf,
                                      (mbedtls_x509_crt *)&opt->client_cred->chain,
                                      (mbedtls_pk_context *)&opt->client_cred->key);
        if (r == 0) {
            wtls_client_cred_retain(opt->client_cred);
            c->cred = opt->client_cred;
        }
    }
    c->ip_literal = wtls_plat_parse_ipv4(name, &c->addrs[0]);
    if (c->ip_literal) c->ipv4_be = c->addrs[0]; /* the iPAddress SAN check needs it also without a TCP stage */
    if (resolve_dns) {
        if (c->ip_literal) {
            c->n_addrs = 1;
        } else if (async_dns) {
            c->async_dns = true;
            c->dns_job = -1;
            int dr = wtls_dns_lookup_begin(name, &c->dns_job, c->addrs, &c->n_addrs, &c->dns_from_cache,
                                           wtls_plat_now_ms());
            if (dr == WTLS_WANT_READ) {
                c->stage = WTLS_CONN_DNS;
                if (opt->dns_timeout_ms) c->dns_deadline_ms = wtls_plat_now_ms() + opt->dns_timeout_ms;
            } else if (dr != WTLS_OK) {
                conn_free(c);
                return dr == WTLS_ERR_NOMEM ? WTLS_ERR_NOMEM : WTLS_ERR_DNS;
            }
        } else if (wtls_dns_lookup_list(name, c->addrs, &c->n_addrs,
                                        &c->dns_from_cache, wtls_plat_now_ms()) != WTLS_OK) {
            conn_free(c);
            return WTLS_ERR_DNS;
        }
    }
    if (r == 0) r = mbedtls_ssl_setup(&c->ssl, &c->conf);
    if (r == 0) r = mbedtls_ssl_set_hostname(&c->ssl, c->ip_literal ? NULL : c->host);
    if (r != 0) {
        conn_free(c);
        return r == MBEDTLS_ERR_SSL_ALLOC_FAILED || r == PSA_ERROR_INSUFFICIENT_MEMORY ? WTLS_ERR_NOMEM
                                                                                       : WTLS_ERR_INTERNAL;
    }
    if ((c->ip_literal || c->n_spki_pins > 0) && !opt->insecure_skip_verify)
        mbedtls_ssl_set_verify(&c->ssl, verify_cert_cb, c);
    mbedtls_ssl_set_bio(&c->ssl, c, bio_send, bio_recv, NULL);
    wtls_keylog_attach(&c->ssl);
    WTLS_LOG(WTLS_LOG_DEBUG, WTLS_LOG_CAT_PLATFORM, "connect %s:%u%s", c->host, (unsigned)c->port,
             c->dns_from_cache ? " (DNS cached)" : "");
    wtls_prof_last.setup_us = wtls_plat_now_us() - setup0;
    *out = c;
    return WTLS_OK;
}

static wtls_status conn_drive(wtls_conn **out, wtls_conn *c, wtls_status st) {
    uint64_t hs_w0 = wtls_plat_poll_wait_us;
    bool in_hs = c && c->stage == WTLS_CONN_TLS_HANDSHAKE;
    while (st == WTLS_WANT_READ || st == WTLS_WANT_WRITE) {
        if (!in_hs && c->stage == WTLS_CONN_TLS_HANDSHAKE) {
            hs_w0 = wtls_plat_poll_wait_us;
            in_hs = true;
        }
        if (c->stage == WTLS_CONN_DNS) {
            wtls_plat_sleep_ms(2); /* the lookup runs on its own thread; step_dns() checks abort_cb and the DNS timeout */
        } else if (c->stage == WTLS_CONN_TCP_CONNECT) {
            if (c->abort_cb && c->abort_cb(c->abort_ctx)) {
                c->aborted = true;
                st = WTLS_ERR_CANCELLED;
                break;
            }
            uint64_t now = wtls_plat_now_ms();
            if (now >= c->stage_deadline_ms) {
                st = WTLS_ERR_TIMEOUT;
                break;
            }
            uint64_t left = c->addr_deadline_ms > now ? c->addr_deadline_ms - now : 1;
#if defined(WTLS_PLATFORM_OGC)
            uint32_t slice = left < 5u ? (uint32_t)left : 5u;
#else
            uint32_t slice = (c->abort_cb && left > WTLS_POLL_SLICE_MS)
                                 ? WTLS_POLL_SLICE_MS
                                 : (left > UINT32_MAX ? UINT32_MAX : (uint32_t)left);
#endif
            int pr = wtls_plat_poll(c->fd, false, true, slice);
            if (pr < 0) {
                st = WTLS_ERR_IO;
                break;
            }
        } else {
            int want = st == WTLS_WANT_READ ? MBEDTLS_ERR_SSL_WANT_READ : MBEDTLS_ERR_SSL_WANT_WRITE;
            int w = wait_io(c, want, c->stage_deadline_ms);
            wtls_prof_last.wait_us = wtls_plat_poll_wait_us - hs_w0;
            if (w != WTLS_OK) {
                st = (wtls_status)w;
                break;
            }
        }
        st = wtls_connect_step(c);
        if (in_hs) wtls_prof_last.wait_us = wtls_plat_poll_wait_us - hs_w0;
    }
    if (st != WTLS_OK) {
        conn_free(c);
        return st;
    }
    *out = c;
    return WTLS_OK;
}

static wtls_status connect_start_ex(wtls_conn **out, const char *host, uint16_t port, const wtls_options *opt,
                                    bool force_async) {
    if (!out) return WTLS_ERR_ARG;
    *out = NULL;
    if (!WTLS_THREAD_GUARD("wtls_connect_start")) return WTLS_ERR_STATE;
    wtls_conn *c = NULL;
    wtls_status st = conn_init_tls(&c, host, port, opt, true, force_async || (opt && opt->async_dns));
    if (st != WTLS_OK) return st;

    c->connect_t0_us = wtls_plat_now_us();
    c->connect_w0_us = wtls_plat_poll_wait_us;
    c->stage_deadline_ms = wtls_plat_now_ms() + c->connect_timeout_ms;

    st = wtls_connect_step(c);
    if (st != WTLS_OK && st != WTLS_WANT_READ && st != WTLS_WANT_WRITE) {
        conn_free(c);
        return st;
    }
    *out = c;
    return st;
}

wtls_status wtls_connect_start(wtls_conn **out, const char *host, uint16_t port, const wtls_options *opt) {
    return connect_start_ex(out, host, port, opt, false);
}

wtls_status wtls_connect_step(wtls_conn *c) {
    if (!c) return WTLS_ERR_ARG;
    if (!WTLS_THREAD_GUARD("wtls_connect_step")) return WTLS_ERR_STATE;
    if (c->stage == WTLS_CONN_READY) return WTLS_OK;
    if (c->stage == WTLS_CONN_FAILED) return WTLS_ERR_STATE;
    if (c->stage == WTLS_CONN_DNS) {
        int st = step_dns(c);
        if (st != WTLS_OK) return (wtls_status)st;
    }
    if (c->stage == WTLS_CONN_TCP_CONNECT) {
        int st = step_tcp_connect(c);
        if (st != WTLS_OK || c->stage != WTLS_CONN_TLS_HANDSHAKE) return (wtls_status)st;
    }
    return (wtls_status)step_tls_handshake(c);
}

wtls_status wtls_connect(wtls_conn **out, const char *host, uint16_t port, const wtls_options *opt) {
    if (!out) return WTLS_ERR_ARG;
    *out = NULL;
    if (!host || port == 0) return WTLS_ERR_ARG;
    if (!wtls_core_initialized()) return WTLS_ERR_STATE;
    if (!WTLS_THREAD_GUARD("wtls_connect")) return WTLS_ERR_STATE;

    wtls_conn *c = NULL;
    wtls_status st = connect_start_ex(&c, host, port, opt, true);
    return conn_drive(out, c, st);
}

wtls_status wtls_connect_on_fd(wtls_conn **out, int fd, const char *host, uint16_t port,
                               const wtls_options *opt) {
    if (!out || fd < 0) {
        if (fd >= 0) wtls_plat_close(fd);
        return WTLS_ERR_ARG;
    }
    *out = NULL;
    wtls_conn *c = NULL;
    wtls_status st = conn_init_tls(&c, host, port, opt, false, false);
    if (st != WTLS_OK) {
        wtls_plat_close(fd);
        return st;
    }
    c->fd = fd;
    c->tunneled = true; /* the socket's address is the proxy's: nothing for the DNS cache */
    c->connect_t0_us = wtls_plat_now_us();
    c->connect_w0_us = wtls_plat_poll_wait_us;
    start_tls_handshake(c);
    return conn_drive(out, c, wtls_connect_step(c));
}

int wtls_read(wtls_conn *c, void *buf, size_t len) {
    if (!c || !buf || len == 0) return WTLS_ERR_ARG;
    if (!WTLS_THREAD_GUARD("wtls_read") || c->stage != WTLS_CONN_READY) return WTLS_ERR_STATE;
    if (len > INT_MAX) len = INT_MAX;
    if (c->preread_off < c->preread_len) {
        size_t avail = c->preread_len - c->preread_off;
        size_t n = avail < len ? avail : len;
        memcpy(buf, c->preread + c->preread_off, n);
        c->preread_off += n;
        if (c->preread_off == c->preread_len) {
            mbedtls_free(c->preread);
            c->preread = NULL;
            c->preread_off = 0;
            c->preread_len = 0;
        }
        return (int)n;
    }
    uint64_t deadline = wtls_plat_now_ms() + c->io_timeout_ms;
    for (;;) {
        if (c->abort_cb && c->abort_cb(c->abort_ctx)) {
            c->aborted = true;
            return WTLS_ERR_CANCELLED;
        }
        int r = mbedtls_ssl_read(&c->ssl, buf, len);
        if (r > 0) return r;
        switch (r) {
        case MBEDTLS_ERR_SSL_WANT_READ:
        case MBEDTLS_ERR_SSL_WANT_WRITE:
            if (c->nonblocking) return r == MBEDTLS_ERR_SSL_WANT_READ ? WTLS_WANT_READ : WTLS_WANT_WRITE;
            r = wait_io(c, r, deadline);
            if (r != WTLS_OK) return r;
            continue;
        case MBEDTLS_ERR_SSL_RECEIVED_NEW_SESSION_TICKET:
            store_ticket(c);
            continue;
        case MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY:
            return WTLS_ERR_CLOSED;
        case 0: /* transport EOF without close_notify */
        case MBEDTLS_ERR_SSL_CONN_EOF:
            return WTLS_ERR_IO;
        default:
            return c->bio_err ? c->bio_err : WTLS_ERR_IO;
        }
    }
}

/* mbedtls_ssl_write() with the retry after WANT_WRITE made safe for a full-duplex caller. Mbed TLS keeps only
 * the unsent ciphertext and expects the same call again; but a read in between may send it (processing a TLS 1.3
 * NewSessionTicket runs a handshake step, which flushes the output). The retry would then find nothing pending and
 * encrypt the same data a second time. So remember what is pending, and count it once it is gone. */
static int write_record(wtls_conn *c, const unsigned char *p, size_t len) {
    if (!mbedtls_ssl_is_handshake_over(&c->ssl)) { /* a ticket in progress: finish it first, as ssl_write would */
        int r = mbedtls_ssl_handshake(&c->ssl);
        if (r != 0) return r;
    }
    if (c->write_pending && c->ssl.MBEDTLS_PRIVATE(out_left) == 0) { /* no public getter */
        size_t n = c->write_pending < len ? c->write_pending : len;
        c->write_pending = 0;
        return (int)n;
    }
    /* The retry of a pending record: Mbed TLS reports the length it is given (up to a record), not what that record
     * carried, so pass no more than the record held. */
    if (c->write_pending && len > c->write_pending) len = c->write_pending;
    int r = mbedtls_ssl_write(&c->ssl, p, len);
    if (r > 0) {
        c->write_pending = 0;
    } else if ((r == MBEDTLS_ERR_SSL_WANT_READ || r == MBEDTLS_ERR_SSL_WANT_WRITE) && !c->write_pending &&
               c->ssl.MBEDTLS_PRIVATE(out_left) != 0) {
        int max = mbedtls_ssl_get_max_out_record_payload(&c->ssl);
        c->write_pending = max > 0 && (size_t)max < len ? (size_t)max : len;
    }
    return r;
}

int wtls_write(wtls_conn *c, const void *buf, size_t len) {
    if (!c || (!buf && len)) return WTLS_ERR_ARG;
    if (!WTLS_THREAD_GUARD("wtls_write") || c->stage != WTLS_CONN_READY) return WTLS_ERR_STATE;
    if (c->bio_err) return c->bio_err;
    if (len > INT_MAX) len = INT_MAX;
    const unsigned char *p = buf;
    size_t off = 0;
    uint64_t deadline = wtls_plat_now_ms() + c->io_timeout_ms;
    while (off < len) {
        if (c->abort_cb && c->abort_cb(c->abort_ctx)) {
            c->aborted = true;
            return off ? (int)off : WTLS_ERR_CANCELLED;
        }
        int r = write_record(c, p + off, len - off);
        if (r > 0) {
            off += (size_t)r;
            continue;
        }
        if (r == MBEDTLS_ERR_SSL_WANT_READ || r == MBEDTLS_ERR_SSL_WANT_WRITE) {
            if (c->nonblocking)
                return off ? (int)off : (r == MBEDTLS_ERR_SSL_WANT_READ ? WTLS_WANT_READ : WTLS_WANT_WRITE);
            int st = wait_io(c, r, deadline);
            if (st != WTLS_OK) return off ? (int)off : st;
            continue;
        }
        if (r == MBEDTLS_ERR_SSL_RECEIVED_NEW_SESSION_TICKET) {
            store_ticket(c);
            continue;
        }
        if (off) return (int)off;
        return r == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY ? WTLS_ERR_CLOSED : (c->bio_err ? c->bio_err : WTLS_ERR_IO);
    }
    if (len == 0 && c->abort_cb && c->abort_cb(c->abort_ctx)) {
        c->aborted = true;
        return WTLS_ERR_CANCELLED;
    }
    return (int)off;
}

int wtls_get_fd(const wtls_conn *c) {
    if (!c) return -1;
    if (!WTLS_THREAD_GUARD("wtls_get_fd")) return -1;
    return c->fd;
}

wtls_status wtls_get_info(const wtls_conn *c, wtls_conn_info *out) {
    if (!c || !out) return WTLS_ERR_ARG;
    if (!WTLS_THREAD_GUARD("wtls_get_info") || c->stage != WTLS_CONN_READY) return WTLS_ERR_STATE;
    out->tls_version = mbedtls_ssl_get_version(&c->ssl);
    out->ciphersuite = mbedtls_ssl_get_ciphersuite(&c->ssl);
    out->alpn = mbedtls_ssl_get_alpn_protocol(&c->ssl);
    out->resumed = c->offered_ticket && wtls_castore_lookups == c->lookups_before;
    out->handshake_ms = c->handshake_ms;
    return WTLS_OK;
}

void wtls_close(wtls_conn *c) {
    if (!c) return;
    if (!WTLS_THREAD_GUARD("wtls_close")) return;
    if (c->stage == WTLS_CONN_READY && !c->bio_err && !c->aborted)
        mbedtls_ssl_close_notify(&c->ssl); /* best effort, one attempt */
    conn_free(c);
}

wtls_status wtls_set_nonblocking(wtls_conn *c, bool on) {
    if (!c) return WTLS_ERR_ARG;
    if (!WTLS_THREAD_GUARD("wtls_set_nonblocking")) return WTLS_ERR_STATE;
    c->nonblocking = on;
    return WTLS_OK;
}

size_t wtls_pending(const wtls_conn *c) {
    if (!c) return 0;
    if (!WTLS_THREAD_GUARD("wtls_pending")) return 0;
    return (c->preread_len - c->preread_off) + mbedtls_ssl_get_bytes_avail(&c->ssl);
}
