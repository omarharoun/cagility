/* cagility: TLS under one shared crypto policy (rustls + aws-lc-rs).
 *
 * The policy comes from $CAGILITY_POLICY (default /etc/cagility/policy.toml) and
 * $CAGILITY_PROFILE. Callers create sockets; the library only does TLS. All calls block.
 * On failure, functions return NULL or -1 and cagility_last_error() says why (per thread).
 */
#ifndef CAGILITY_H
#define CAGILITY_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct cagility_server cagility_server;
typedef struct cagility_conn cagility_conn;

/* Active policy as JSON into buf (NUL-terminated). Returns its length, or -1. */
int cagility_policy_json(char *buf, size_t len);
const char *cagility_last_error(void);

/* PEM certificate chain and private key paths. */
cagility_server *cagility_server_new(const char *cert_pem, const char *key_pem);
void cagility_server_free(cagility_server *server);

/* Both take ownership of fd (closed by cagility_conn_free, or on failure) and run the handshake. */
cagility_conn *cagility_server_accept(cagility_server *server, int fd);
cagility_conn *cagility_client_connect(const char *server_name, int fd);

long cagility_read(cagility_conn *conn, void *buf, size_t len);         /* 0 = clean EOF */
long cagility_write(cagility_conn *conn, const void *buf, size_t len);  /* writes all of buf */
/* "TLSv1_3 X25519MLKEM768 TLS13_AES_256_GCM_SHA384". Returns its length, or -1. */
int cagility_conn_info(cagility_conn *conn, char *buf, size_t len);
/* Sends close_notify, closes the fd, frees conn. */
void cagility_conn_free(cagility_conn *conn);

#ifdef __cplusplus
}
#endif
#endif
