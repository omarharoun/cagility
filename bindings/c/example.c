/* Echo round-trip over a socketpair under the active policy. Exits non-zero on failure. */
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include "cagility.h"

static int srv_fd;
static cagility_server *srv;

static void *serve(void *arg) {
    (void)arg;
    cagility_conn *c = cagility_server_accept(srv, srv_fd);
    if (!c) { fprintf(stderr, "accept: %s\n", cagility_last_error()); return NULL; }
    char buf[64];
    long n = cagility_read(c, buf, sizeof buf);
    if (n > 0) cagility_write(c, buf, (size_t)n);
    cagility_conn_free(c);
    return NULL;
}

int main(int argc, char **argv) {
    if (argc != 3) { fprintf(stderr, "usage: %s cert.pem key.pem\n", argv[0]); return 2; }
    char info[256];
    if (cagility_policy_json(info, sizeof info) < 0) { fprintf(stderr, "policy: %s\n", cagility_last_error()); return 1; }
    printf("policy %s\n", info);

    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) { perror("socketpair"); return 1; }
    if (!(srv = cagility_server_new(argv[1], argv[2]))) { fprintf(stderr, "server: %s\n", cagility_last_error()); return 1; }
    srv_fd = sv[0];
    pthread_t t;
    pthread_create(&t, NULL, serve, NULL);

    cagility_conn *c = cagility_client_connect("localhost", sv[1]);
    if (!c) { fprintf(stderr, "connect: %s\n", cagility_last_error()); return 1; }
    char buf[64] = {0};
    if (cagility_write(c, "ping", 4) != 4 || cagility_read(c, buf, sizeof buf - 1) != 4 || strcmp(buf, "ping") != 0) {
        fprintf(stderr, "echo failed: %s\n", cagility_last_error()); return 1;
    }
    cagility_conn_info(c, info, sizeof info);
    printf("conn %s\n", info);
    cagility_conn_free(c);
    pthread_join(t, NULL);
    cagility_server_free(srv);
    return 0;
}
