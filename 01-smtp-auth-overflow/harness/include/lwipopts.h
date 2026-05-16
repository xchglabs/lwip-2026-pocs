/*
 * Minimal lwipopts.h for the SMTP overflow PoC harness.
 *
 * Goal: build the unmodified real lwIP source files we need
 * (src/apps/smtp/smtp.c, src/core/pbuf.c, src/core/mem.c, src/core/memp.c,
 *  src/core/def.c, src/core/init.c, src/core/stats.c)
 * while replacing the full netstack with a thin POSIX-socket shim
 * (altcp_posix.c) that satisfies all altcp_* symbols smtp.c calls.
 *
 * No NIC, no TCP/IP stack, no DNS — just enough lwIP infrastructure
 * for smtp.c to operate on real pbufs and reach the vulnerable
 * smtp_prepare_auth_or_mail() with attacker-controlled bytes.
 */
#ifndef LWIP_HDR_LWIPOPTS_H
#define LWIP_HDR_LWIPOPTS_H

/* No OS — single-threaded event loop. */
#define NO_SYS                          1
#define SYS_LIGHTWEIGHT_PROT            0

/* Allocate everything from libc malloc/free — no pool tables. */
#define MEM_LIBC_MALLOC                 1
#define MEMP_MEM_MALLOC                 1
#define MEM_USE_POOLS                   0

#define MEM_ALIGNMENT                   8
#define MEM_SIZE                        (64 * 1024)

/* Netstack we don't want compiled (or which our shim replaces). */
#define LWIP_ARP                        0
#define LWIP_ETHERNET                   0
#define LWIP_IPV4                       1
#define LWIP_IPV6                       0
#define LWIP_ICMP                       0
#define LWIP_RAW                        0
#define LWIP_UDP                        0
/* smtp.c is gated by `#if LWIP_TCP && LWIP_CALLBACK_API` even though it
 * only uses altcp_* APIs. We turn LWIP_TCP on to unlock the file but
 * never compile tcp.c — our altcp_posix.c provides all altcp symbols. */
#define LWIP_TCP                        1
#define LWIP_CALLBACK_API               1
#define MEMP_NUM_TCP_PCB                0
#define MEMP_NUM_TCP_PCB_LISTEN         0
#define MEMP_NUM_TCP_SEG                0
#define LWIP_DNS                        0
#define LWIP_NETIF_API                  0
#define LWIP_SOCKET                     0
#define LWIP_NETCONN                    0
#define LWIP_STATS                      0

/* altcp is what smtp.c speaks. We provide our own implementation. */
#define LWIP_ALTCP                      1
#define LWIP_ALTCP_TLS                  0

/* SMTP options. */
#define SMTP_SUPPORT_AUTH_PLAIN         1
#define SMTP_SUPPORT_AUTH_LOGIN         1
#define SMTP_COPY_AUTHDATA              1
#define SMTP_BODYDH                     0
#define SMTP_CHECK_DATA                 0
#define SMTP_MAX_SERVERNAME_LEN         256

/* Silence the ASSERT_CORE_LOCKED macro under NO_SYS. */
#define LWIP_ASSERT_CORE_LOCKED()       do{}while(0)
#define LWIP_MARK_TCPIP_THREAD()        do{}while(0)

/* Pbuf pool size. memp_malloc(MEMP_PBUF) for PBUF_RAW pbufs. */
#define MEMP_NUM_PBUF                   32
#define PBUF_POOL_SIZE                  16
#define PBUF_POOL_BUFSIZE               1536

/* Required because pbuf.h conditionally references these. */
#define LWIP_SUPPORT_CUSTOM_PBUF        0
#define LWIP_NETIF_TX_SINGLE_PBUF       1

/* No debug spam in normal runs. */
#define LWIP_DEBUG                      0

#endif /* LWIP_HDR_LWIPOPTS_H */
