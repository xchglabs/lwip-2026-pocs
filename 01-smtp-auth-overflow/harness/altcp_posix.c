/*
 * altcp_posix.c -- a thin POSIX-socket implementation of lwIP's altcp_*
 * API surface. Replaces src/core/altcp.c + altcp_tcp.c + altcp_alloc.c for
 * the SMTP overflow PoC harness.
 *
 * The real src/apps/smtp/smtp.c is built unmodified on top of this shim:
 * smtp.c calls altcp_tcp_new_ip_type(), altcp_connect(), altcp_write(),
 * etc. — those calls land here and talk to a real TCP socket via the
 * kernel. Reads from the socket are drained by altcp_posix_pump(), which
 * wraps the bytes in a real lwIP pbuf (allocated through the real pbuf.c)
 * and invokes the smtp recv callback.
 *
 * The vulnerability fires inside smtp.c's smtp_prepare_auth_or_mail() ->
 * pbuf_copy_partial() chain, against the real struct smtp_session
 * allocated by the real mem_malloc(). No part of the bug path is mocked.
 */

#include "lwip/opt.h"
#include "lwip/altcp.h"
#include "lwip/altcp_tcp.h"
#include "lwip/pbuf.h"
#include "lwip/ip_addr.h"
#include "lwip/mem.h"
#include "lwip/err.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <poll.h>

/* Stubs for lwip_init() bits we don't compile (no netif, no timers,
 * no TCP/IP — smtp.c's `#if LWIP_TCP` guard wants the symbols visible
 * but our shim never calls them). */
void netif_init(void)        {}
void sys_timeouts_init(void) {}
void tcp_init(void)          {}
void tcp_free_ooseq(void)    {}
void *tcp_active_pcbs = (void *)0;

/* Configurable target the harness wants the SMTP client to dial.
 * main.c sets these before invoking smtp_send_mail(). */
static struct sockaddr_in g_target_addr;
static int                g_target_set = 0;

void altcp_posix_set_target(const char *ipv4, uint16_t port)
{
    memset(&g_target_addr, 0, sizeof(g_target_addr));
    g_target_addr.sin_family = AF_INET;
    g_target_addr.sin_port   = htons(port);
    inet_pton(AF_INET, ipv4, &g_target_addr.sin_addr);
    g_target_set = 1;
}

/* Track a single live pcb. The SMTP client only opens one connection at a
 * time, and the harness drives one shot. */
static struct altcp_pcb *g_pcb = NULL;
static int               g_fd  = -1;
static int               g_closed = 0;
static ip_addr_t         g_local_ip;

struct altcp_pcb *altcp_posix_active_pcb(void) { return g_pcb; }
int               altcp_posix_active_fd(void)  { return g_fd;  }

struct altcp_pcb *altcp_tcp_new_ip_type(u8_t ip_type)
{
    (void)ip_type;
    struct altcp_pcb *p = (struct altcp_pcb *)calloc(1, sizeof(*p));
    if (!p) return NULL;
    g_pcb = p;
    g_closed = 0;
    return p;
}

struct altcp_pcb *altcp_new(altcp_allocator_t *allocator)
{
    (void)allocator;
    return altcp_tcp_new_ip_type(IPADDR_TYPE_V4);
}

struct altcp_pcb *altcp_new_ip_type(altcp_allocator_t *allocator, u8_t ip_type)
{
    (void)allocator;
    return altcp_tcp_new_ip_type(ip_type);
}

void altcp_arg (struct altcp_pcb *c, void *arg)                          { if (c) c->arg = arg; }
void altcp_recv(struct altcp_pcb *c, altcp_recv_fn r)                    { if (c) c->recv = r; }
void altcp_sent(struct altcp_pcb *c, altcp_sent_fn s)                    { if (c) c->sent = s; }
void altcp_err (struct altcp_pcb *c, altcp_err_fn e)                     { if (c) c->err  = e; }
void altcp_poll(struct altcp_pcb *c, altcp_poll_fn p, u8_t i)            { if (c) { c->poll = p; c->pollinterval = i; } }
void altcp_recved(struct altcp_pcb *c, u16_t l)                          { (void)c; (void)l; }
void altcp_setprio(struct altcp_pcb *c, u8_t p)                          { (void)c; (void)p; }
void altcp_nagle_disable(struct altcp_pcb *c)                            { (void)c; }
void altcp_nagle_enable (struct altcp_pcb *c)                            { (void)c; }
int  altcp_nagle_disabled(struct altcp_pcb *c)                           { (void)c; return 1; }
u16_t altcp_mss(struct altcp_pcb *c)                                     { (void)c; return 1460; }
u16_t altcp_sndbuf(struct altcp_pcb *c)                                  { (void)c; return 65535; }
u16_t altcp_sndqueuelen(struct altcp_pcb *c)                             { (void)c; return 0; }

err_t altcp_bind(struct altcp_pcb *c, const ip_addr_t *a, u16_t p)
{
    (void)c; (void)a; (void)p;
    return ERR_OK;
}

ip_addr_t *altcp_get_ip(struct altcp_pcb *c, int local)
{
    (void)c; (void)local;
    IP_ADDR4(&g_local_ip, 127, 0, 0, 1);
    return &g_local_ip;
}

u16_t altcp_get_port(struct altcp_pcb *c, int local)
{
    (void)c; (void)local;
    return 0;
}

err_t altcp_connect(struct altcp_pcb *c, const ip_addr_t *a, u16_t p, altcp_connected_fn cb)
{
    (void)a; (void)p;
    if (!c) return ERR_VAL;
    if (!g_target_set) {
        fprintf(stderr, "[altcp_posix] target not set; call altcp_posix_set_target() first\n");
        return ERR_VAL;
    }
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) { perror("socket"); return ERR_MEM; }
    if (connect(fd, (struct sockaddr *)&g_target_addr, sizeof(g_target_addr)) < 0) {
        perror("connect"); close(fd); return ERR_CONN;
    }
    g_fd = fd;
    c->connected = cb;
    if (cb) cb(c->arg, c, ERR_OK);
    return ERR_OK;
}

/* In real lwIP, altcp_write enqueues bytes and the sent() callback fires
 * later, on the next TCP-ack timer tick. We must NOT call sent()
 * synchronously inside altcp_write -- smtp_process() calls altcp_write
 * before it advances s->state and frees s->p, so a synchronous sent()
 * re-enters smtp_process() with stale state and infinite-loops
 * (resending EHLO over and over). Defer the callback to the next
 * altcp_posix_pump() iteration. */
static u16_t g_pending_sent_len = 0;

err_t altcp_write(struct altcp_pcb *c, const void *data, u16_t len, u8_t flags)
{
    (void)flags;
    if (!c || g_fd < 0) return ERR_CONN;
    fprintf(stderr, "[victim ->] ");
    const unsigned char *q = (const unsigned char *)data;
    for (unsigned i = 0; i < len && i < 80; i++) {
        if (q[i] == '\r')      fprintf(stderr, "\\r");
        else if (q[i] == '\n') fprintf(stderr, "\\n");
        else if (q[i] >= 32 && q[i] < 127) fputc(q[i], stderr);
        else fprintf(stderr, "\\x%02x", q[i]);
    }
    if (len > 80) fprintf(stderr, "...");
    fprintf(stderr, " (%u bytes)\n", (unsigned)len);
    const char *p = (const char *)data;
    u16_t left = len;
    while (left) {
        ssize_t n = send(g_fd, p, left, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR) continue;
            perror("send"); return ERR_CONN;
        }
        p    += n;
        left -= (u16_t)n;
    }
    g_pending_sent_len = (u16_t)(g_pending_sent_len + len);
    return ERR_OK;
}

err_t altcp_output(struct altcp_pcb *c)
{
    (void)c;
    return ERR_OK;
}

err_t altcp_close(struct altcp_pcb *c)
{
    if (!c) return ERR_OK;
    if (g_fd >= 0) { close(g_fd); g_fd = -1; }
    g_closed = 1;
    /* smtp.c expects altcp_close to release the pcb on success. */
    if (c == g_pcb) g_pcb = NULL;
    free(c);
    return ERR_OK;
}

void altcp_abort(struct altcp_pcb *c) { (void)altcp_close(c); }

err_t altcp_shutdown(struct altcp_pcb *c, int rx, int tx)
{
    (void)c; (void)rx; (void)tx;
    return ERR_OK;
}

/* Drive the connection: poll the socket, when bytes arrive wrap them in a
 * real lwIP pbuf and feed them to smtp's recv callback. On peer close,
 * deliver an EOF (p=NULL) just like the real lwIP TCP path does. */
int altcp_posix_pump(int timeout_ms)
{
    if (g_closed || !g_pcb || g_fd < 0) return -1;

    /* Deliver any deferred sent() callbacks. */
    if (g_pending_sent_len && g_pcb && g_pcb->sent) {
        u16_t l = g_pending_sent_len; g_pending_sent_len = 0;
        g_pcb->sent(g_pcb->arg, g_pcb, l);
        if (g_closed || !g_pcb || g_fd < 0) return -1;
    }

    struct pollfd pfd = { .fd = g_fd, .events = POLLIN };
    int r = poll(&pfd, 1, timeout_ms);
    if (r < 0) {
        if (errno == EINTR) return 0;
        perror("poll");
        return -1;
    }
    if (r == 0) return 0;

    if (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) {
        if (g_pcb && g_pcb->recv) g_pcb->recv(g_pcb->arg, g_pcb, NULL, ERR_OK);
        return -1;
    }
    if (!(pfd.revents & POLLIN)) return 0;

    /* Drain everything available into one big buffer. */
    char buf[8192];
    ssize_t n = recv(g_fd, buf, sizeof(buf), 0);
    if (n < 0) {
        if (errno == EINTR) return 0;
        perror("recv");
        return -1;
    }
    if (n == 0) {
        /* Peer closed — deliver EOF. */
        if (g_pcb && g_pcb->recv) g_pcb->recv(g_pcb->arg, g_pcb, NULL, ERR_OK);
        return -1;
    }

    /* Wrap into a real lwIP pbuf so smtp.c sees authentic
     * pbuf_strstr / pbuf_memfind / pbuf_copy_partial behaviour. */
    struct pbuf *p = pbuf_alloc(PBUF_RAW, (u16_t)n, PBUF_RAM);
    if (!p) {
        fprintf(stderr, "[altcp_posix] pbuf_alloc(%zd) failed\n", n);
        return -1;
    }
    memcpy(p->payload, buf, (size_t)n);

    if (g_pcb && g_pcb->recv) {
        g_pcb->recv(g_pcb->arg, g_pcb, p, ERR_OK);
    } else {
        pbuf_free(p);
    }
    return (int)n;
}
