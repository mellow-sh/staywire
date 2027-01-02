/*
 * staywire.c - Pure C11 UDP loss-recovery tunnel using deterministic Cauchy / Tetrys-2009
 * sliding-window FEC (SW-FEC), staggered repair pacing, OWD standing-queue congestion gating,
 * and keyed SipHash-2-4 full-packet authentication.
 *
 * Client: <local_ip>:<port> <-> <peer_ip>:<port> (outer authenticated SW-FEC)
 * Server: <listen_ip>:<port> (up to 16 authenticated peers) <-> <upstream_ip>:<port>
 * Stats:  Optional read-only loopback UDP endpoint (--stats-bind, disabled by default)
 */
#ifdef _WIN32
#define _CRT_SECURE_NO_WARNINGS
#define WIN32_LEAN_AND_MEAN
#define PSAPI_VERSION 2
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <bcrypt.h>
#include <psapi.h>
typedef SOCKET sock_t;
typedef int socklen_compat_t;
#define INVALID_SOCK_VAL INVALID_SOCKET
#ifndef SIO_UDP_CONNRESET
#define SIO_UDP_CONNRESET _WSAIOW(IOC_VENDOR, 12)
#endif
#ifndef SIO_UDP_NETRESET
#define SIO_UDP_NETRESET _WSAIOW(IOC_VENDOR, 15)
#endif
static inline void sock_close(sock_t s) { closesocket(s); }
#else
#ifdef __linux__
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#else
#define _POSIX_C_SOURCE 200809L
#endif
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/random.h>
#include <sys/resource.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>
#ifdef __linux__
#include <linux/net_tstamp.h>
#include <linux/pkt_sched.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#ifndef SO_TXTIME
#define SO_TXTIME 61
#endif
#ifndef SCM_TXTIME
#define SCM_TXTIME SO_TXTIME
#endif
#endif
typedef int sock_t;
typedef socklen_t socklen_compat_t;
#define INVALID_SOCK_VAL (-1)
static inline void sock_close(sock_t s) { close(s); }
#endif

#include "swfec.h"
#include "gf256.h"

#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_AUTH_PEERS           16
#define SERVER_RETIRED_SIDS_CAP  256u
#define PEER_BEACON_IDLE_MS      15000ULL
#define REPAIR_Q_CAP             256
#define RX_BATCH_MAX             32
#define RX_BUF_CAP               2048u
#define TX_BATCH_MAX             32
#define STAYWIRE_VERSION_STR     "0.3.0"
#define TXTIME_MIN_LEAD_NS       300000ULL
#define BEACON_GAP_COOLDOWN_US   25000ULL

static volatile sig_atomic_t g_stop = 0;
static void on_signal(int sig) { (void)sig; g_stop = 1; }

static void print_usage(FILE *out, const char *prog) {
    fprintf(out,
            "Usage: %s [options]\n"
            "\n"
            "Options:\n"
            "  --role client|server          Tunnel role (default: client)\n"
            "  --mode <mode>                 adaptive|swfec_2_1|swfec_1_1|passthrough (default: adaptive)\n"
            "  --listen <ip:port>            Local bind address (required; client accepts listen IP or loopback)\n"
            "  --peer <ip:port>              Remote staywire server address (client required)\n"
            "  --upstream <ip:port>          Upstream UDP target (server)\n"
            "  --psk-hex <64-hex-chars>      32-byte pre-shared key in hex\n"
            "  --psk-file <path>             Path to 32-byte raw or 64-hex-char PSK file\n"
            "  --repair-delay-ms <0..50>     Repair stagger in ms (default: 7; Tier 0 <=320B uses ~5ms when >=7)\n"
            "  --window <1..64>              Sliding coding window size (default: 8)\n"
            "  --expiry-ms <ms>              Decoder row expiry in ms (default: 80)\n"
            "  --beacon-hz <0..1000>         OWD feedback beacon rate in Hz (default: 10)\n"
            "  --txtime-fq                   Linux SO_TXTIME pacing via sch_fq (CLOCK_MONOTONIC; falls back if non-fq)\n"
            "  --stats-bind <ip:port>        Optional read-only loopback 127.0.0.0/8 JSON stats socket\n"
            "  --ready-stdout                Emit one JSON readiness line to stdout\n"
            "  -h, --help                    Show this help message\n",
            prog ? prog : "staywire");
}

static uint64_t now_us(void) {
#ifdef _WIN32
    static LARGE_INTEGER freq;
    static int init = 0;
    LARGE_INTEGER cnt;
    if (!init) { QueryPerformanceFrequency(&freq); init = 1; }
    QueryPerformanceCounter(&cnt);
    return (uint64_t)(((double)cnt.QuadPart * 1000000.0) / (double)freq.QuadPart);
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000ULL + (uint64_t)(ts.tv_nsec / 1000L);
#endif
}

static int crypto_random_bytes(uint8_t *dst, size_t len) {
#ifdef _WIN32
    NTSTATUS st = BCryptGenRandom(NULL, dst, (ULONG)len, BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    return (st == 0) ? 0 : -1;
#else
    size_t got = 0;
    while (got < len) {
        ssize_t r = getrandom(dst + got, len - got, 0);
        if (r < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        got += (size_t)r;
    }
    return 0;
#endif
}

static uint32_t crypto_nonzero_u32(void) {
    uint32_t v = 0u;
    for (int tries = 0; tries < 16 && v == 0u; ++tries) {
        if (crypto_random_bytes((uint8_t *)&v, sizeof(v)) != 0) {
            return 0u;
        }
    }
    return v;
}

static uint64_t get_rss_kb(void) {
#ifdef _WIN32
    PROCESS_MEMORY_COUNTERS pmc;
    if (GetProcessMemoryInfo(GetCurrentProcess(), &pmc, sizeof(pmc))) {
        return (uint64_t)(pmc.WorkingSetSize / 1024ULL);
    }
    return 0ULL;
#else
    FILE *f = fopen("/proc/self/status", "r");
    if (f) {
        char line[128];
        while (fgets(line, sizeof(line), f)) {
            unsigned long kb = 0;
            if (sscanf(line, "VmRSS: %lu kB", &kb) == 1) {
                fclose(f);
                return (uint64_t)kb;
            }
        }
        fclose(f);
    }
    struct rusage ru;
    if (getrusage(RUSAGE_SELF, &ru) == 0) return (uint64_t)ru.ru_maxrss;
    return 0ULL;
#endif
}

static int parse_addr(const char *spec, struct sockaddr_in *out, int allow_zero) {
    if (!spec || !out) return -1;
    const char *colon = strrchr(spec, ':');
    if (!colon) return -1;
    size_t hlen = (size_t)(colon - spec);
    if (hlen == 0 || hlen >= 64) return -1;
    char host[64];
    memcpy(host, spec, hlen);
    host[hlen] = '\0';
    const char *pstr = colon + 1;
    if (*pstr == '\0') return -1;
    for (const char *c = pstr; *c; ++c) {
        if (*c < '0' || *c > '9') return -1;
    }
    long port = strtol(pstr, NULL, 10);
    if ((allow_zero ? (port < 0) : (port <= 0)) || port > 65535) return -1;
    memset(out, 0, sizeof(*out));
    out->sin_family = AF_INET;
    out->sin_port = htons((uint16_t)port);
    return (inet_pton(AF_INET, host, &out->sin_addr) == 1) ? 0 : -1;
}

static int parse_u64_strict(const char *s, uint64_t *out) {
    if (!s || *s == '\0' || !out) return -1;
    for (const char *c = s; *c; ++c) {
        if (*c < '0' || *c > '9') return -1;
    }
    errno = 0;
    char *end = NULL;
    unsigned long long v = strtoull(s, &end, 10);
    if (errno != 0 || !end || *end != '\0') return -1;
    *out = (uint64_t)v;
    return 0;
}

static int load_psk_file(const char *path, uint8_t out[SWFEC_PSK_LEN]) {
    FILE *f = fopen(path, "rb");
    if (!f) return -1;
    uint8_t raw[128];
    size_t n = fread(raw, 1, sizeof(raw) - 1, f);
    int read_err = ferror(f);
    int extra = fgetc(f);
    fclose(f);
    if (read_err || extra != EOF) {
        swfec_secure_zero(raw, sizeof(raw));
        return -1;
    }
    if (n == SWFEC_PSK_LEN) {
        memcpy(out, raw, SWFEC_PSK_LEN);
        swfec_secure_zero(raw, sizeof(raw));
        return 0;
    }
    raw[n] = '\0';
    while (n > 0 && (raw[n - 1] == '\n' || raw[n - 1] == '\r' || raw[n - 1] == ' ' || raw[n - 1] == '\t')) {
        raw[--n] = '\0';
    }
    size_t start = 0;
    while (start < n && (raw[start] == ' ' || raw[start] == '\t')) {
        start++;
    }
    int rc = -1;
    if (n - start == SWFEC_PSK_LEN * 2u) {
        rc = swfec_parse_psk_hex((const char *)(raw + start), out);
    }
    swfec_secure_zero(raw, sizeof(raw));
    return rc;
}

static sock_t make_udp_socket(void) {
    sock_t s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (s == INVALID_SOCK_VAL) return INVALID_SOCK_VAL;
#ifdef _WIN32
    BOOL off = FALSE;
    DWORD br = 0;
    if (WSAIoctl(s, SIO_UDP_CONNRESET, &off, sizeof(off), NULL, 0, &br, NULL, NULL) == SOCKET_ERROR) {
        int err = WSAGetLastError();
        if (err != WSAEINVAL && err != WSAEOPNOTSUPP) {
            sock_close(s);
            return INVALID_SOCK_VAL;
        }
    }
    br = 0;
    if (WSAIoctl(s, SIO_UDP_NETRESET, &off, sizeof(off), NULL, 0, &br, NULL, NULL) == SOCKET_ERROR) {
        int err = WSAGetLastError();
        if (err != WSAEINVAL && err != WSAEOPNOTSUPP) {
            sock_close(s);
            return INVALID_SOCK_VAL;
        }
    }
    u_long nb = 1u;
    if (ioctlsocket(s, FIONBIO, &nb) != 0) {
        sock_close(s);
        return INVALID_SOCK_VAL;
    }
#else
    if (s >= FD_SETSIZE) {
        sock_close(s);
        return INVALID_SOCK_VAL;
    }
    int fl = fcntl(s, F_GETFL, 0);
    if (fl < 0 || fcntl(s, F_SETFL, fl | O_NONBLOCK) != 0) {
        sock_close(s);
        return INVALID_SOCK_VAL;
    }
#endif
    return s;
}

static sock_t bind_udp(const struct sockaddr_in *addr, int buf_bytes, int set_ef_tos) {
    sock_t s = make_udp_socket();
    if (s == INVALID_SOCK_VAL) return INVALID_SOCK_VAL;
#ifdef _WIN32
    (void)set_ef_tos;
#else
    if (set_ef_tos) {
        int tos = 0xb8; /* DSCP EF (46) */
        (void)setsockopt(s, IPPROTO_IP, IP_TOS, &tos, (socklen_t)sizeof(tos));
    }
    {
        int pmtu = IP_PMTUDISC_DONT;
        (void)setsockopt(s, IPPROTO_IP, IP_MTU_DISCOVER, &pmtu, (socklen_t)sizeof(pmtu));
    }
#endif
    (void)setsockopt(s, SOL_SOCKET, SO_RCVBUF, (const char *)&buf_bytes, (socklen_compat_t)sizeof(buf_bytes));
    (void)setsockopt(s, SOL_SOCKET, SO_SNDBUF, (const char *)&buf_bytes, (socklen_compat_t)sizeof(buf_bytes));
    if (bind(s, (const struct sockaddr *)addr, (socklen_compat_t)sizeof(*addr)) != 0) {
        sock_close(s);
        return INVALID_SOCK_VAL;
    }
    return s;
}

static void send_udp(sock_t s, const uint8_t *buf, size_t len, const struct sockaddr_in *dst, uint64_t *err_cnt) {
    if (s == INVALID_SOCK_VAL || !dst || len == 0) return;
#ifdef _WIN32
    if (sendto(s, (const char *)buf, (int)len, 0, (const struct sockaddr *)dst, (int)sizeof(*dst)) == SOCKET_ERROR && err_cnt) {
        (*err_cnt)++;
    }
#else
    if (sendto(s, buf, len, 0, (const struct sockaddr *)dst, (socklen_t)sizeof(*dst)) < 0 && err_cnt) {
        (*err_cnt)++;
    }
#endif
}

typedef struct rx_batch_s {
    uint8_t            buf[RX_BATCH_MAX][RX_BUF_CAP];
    size_t             len[RX_BATCH_MAX];
    struct sockaddr_in src[RX_BATCH_MAX];
#ifdef __linux__
    struct mmsghdr     msgs[RX_BATCH_MAX];
    struct iovec       iov[RX_BATCH_MAX];
#endif
} rx_batch_t;

#ifdef __linux__
static int g_recvmmsg_enosys = 0;
static int g_sendmmsg_enosys = 0;
#endif

static int recv_udp_batch(sock_t s, rx_batch_t *b, int max_pkts) {
    if (s == INVALID_SOCK_VAL || !b || max_pkts <= 0) return 0;
    if (max_pkts > RX_BATCH_MAX) max_pkts = RX_BATCH_MAX;
#ifdef __linux__
    if (!g_recvmmsg_enosys) {
        for (int i = 0; i < max_pkts; ++i) {
            b->iov[i].iov_base = b->buf[i];
            b->iov[i].iov_len = RX_BUF_CAP - 1u;
            b->msgs[i].msg_hdr.msg_name = &b->src[i];
            b->msgs[i].msg_hdr.msg_namelen = (socklen_t)sizeof(b->src[i]);
            b->msgs[i].msg_hdr.msg_iov = &b->iov[i];
            b->msgs[i].msg_hdr.msg_iovlen = 1;
            b->msgs[i].msg_hdr.msg_control = NULL;
            b->msgs[i].msg_hdr.msg_controllen = 0;
            b->msgs[i].msg_hdr.msg_flags = 0;
            b->msgs[i].msg_len = 0;
        }
        int r;
        do {
            r = recvmmsg(s, b->msgs, (unsigned int)max_pkts, MSG_DONTWAIT, NULL);
        } while (r < 0 && errno == EINTR);
        if (r > 0) {
            for (int i = 0; i < r; ++i) {
                if ((b->msgs[i].msg_hdr.msg_flags & MSG_TRUNC) != 0 ||
                    b->msgs[i].msg_len == 0u ||
                    (size_t)b->msgs[i].msg_hdr.msg_namelen < sizeof(struct sockaddr_in)) {
                    b->len[i] = 0u;
                } else {
                    b->len[i] = (size_t)b->msgs[i].msg_len;
                }
            }
            return r;
        }
        if (r == 0 || errno == EAGAIN || errno == EWOULDBLOCK) return 0;
        if (errno != ENOSYS) return 0;
        g_recvmmsg_enosys = 1;
    }
    int out = 0;
    for (int iter = 0; iter < max_pkts; ++iter) {
        socklen_compat_t sl = (socklen_compat_t)sizeof(b->src[out]);
        ssize_t n = recvfrom(s, b->buf[out], RX_BUF_CAP - 1u, MSG_DONTWAIT,
                             (struct sockaddr *)&b->src[out], &sl);
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (n > 0) {
            b->len[out] = (size_t)n;
            out++;
        }
    }
    return out;
#elif defined(_WIN32)
    int out = 0;
    for (int iter = 0; iter < max_pkts; ++iter) {
        socklen_compat_t sl = (socklen_compat_t)sizeof(b->src[out]);
        int n = recvfrom(s, (char *)b->buf[out], (int)(RX_BUF_CAP - 1u), 0,
                         (struct sockaddr *)&b->src[out], &sl);
        if (n == SOCKET_ERROR) {
            int err = WSAGetLastError();
            if (err == WSAECONNRESET || err == WSAENETRESET || err == WSAEMSGSIZE) {
                continue;
            }
            if (err == WSAEWOULDBLOCK || err == WSAEINTR) {
                break;
            }
            break;
        }
        if (n > 0) {
            b->len[out] = (size_t)n;
            out++;
        }
    }
    return out;
#else
    int out = 0;
    for (int iter = 0; iter < max_pkts; ++iter) {
        socklen_compat_t sl = (socklen_compat_t)sizeof(b->src[out]);
        ssize_t n = recvfrom(s, b->buf[out], RX_BUF_CAP - 1u, MSG_DONTWAIT,
                             (struct sockaddr *)&b->src[out], &sl);
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (n > 0) {
            b->len[out] = (size_t)n;
            out++;
        }
    }
    return out;
#endif
}

#ifdef __linux__
static uint64_t linux_mono_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static int linux_check_egress_qdisc_fq(const struct sockaddr_in *peer_opt, char *qdisc_out, size_t qdisc_cap, char *ifname_out, size_t ifname_cap) {
    if (qdisc_out && qdisc_cap > 0u) qdisc_out[0] = '\0';
    if (ifname_out && ifname_cap > 0u) ifname_out[0] = '\0';
    int nls = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
    if (nls < 0) return 0;
    struct timeval tv;
    tv.tv_sec = 0;
    tv.tv_usec = 250000;
    (void)setsockopt(nls, SOL_SOCKET, SO_RCVTIMEO, &tv, (socklen_t)sizeof(tv));

    /* 1. Resolve egress interface index via RTM_GETROUTE. */
    struct {
        struct nlmsghdr nlh;
        struct rtmsg    rtm;
        uint8_t         attrs[64];
    } req;
    memset(&req, 0, sizeof(req));
    req.nlh.nlmsg_len = NLMSG_LENGTH(sizeof(struct rtmsg));
    req.nlh.nlmsg_type = RTM_GETROUTE;
    req.nlh.nlmsg_flags = NLM_F_REQUEST;
    req.nlh.nlmsg_seq = 1u;
    req.rtm.rtm_family = AF_INET;
    if (peer_opt && peer_opt->sin_addr.s_addr != htonl(INADDR_ANY)) {
        struct rtattr *rta = (struct rtattr *)req.attrs;
        rta->rta_type = RTA_DST;
        rta->rta_len = (unsigned short)RTA_LENGTH(4);
        memcpy(RTA_DATA(rta), &peer_opt->sin_addr.s_addr, 4);
        req.rtm.rtm_dst_len = 32;
        req.nlh.nlmsg_len = NLMSG_ALIGN(req.nlh.nlmsg_len) + RTA_ALIGN(rta->rta_len);
    } else {
        req.nlh.nlmsg_flags |= NLM_F_DUMP;
        req.rtm.rtm_table = RT_TABLE_MAIN;
    }
    int oif = 0;
    if (send(nls, &req, req.nlh.nlmsg_len, 0) > 0) {
        uint8_t rbuf[8192];
        int rdone = 0;
        while (!rdone) {
            ssize_t n = recv(nls, rbuf, sizeof(rbuf), 0);
            if (n <= 0) break;
            for (struct nlmsghdr *h = (struct nlmsghdr *)rbuf; NLMSG_OK(h, (size_t)n); h = NLMSG_NEXT(h, n)) {
                if (h->nlmsg_type == NLMSG_ERROR || h->nlmsg_type == NLMSG_DONE) {
                    rdone = 1;
                    break;
                }
                if (h->nlmsg_type != RTM_NEWROUTE) continue;
                struct rtmsg *rtm = (struct rtmsg *)NLMSG_DATA(h);
                if (!peer_opt && (rtm->rtm_dst_len != 0 || rtm->rtm_table != RT_TABLE_MAIN)) continue;
                int rlen = (int)RTM_PAYLOAD(h);
                for (struct rtattr *a = RTM_RTA(rtm); RTA_OK(a, rlen); a = RTA_NEXT(a, rlen)) {
                    if (a->rta_type == RTA_OIF && RTA_PAYLOAD(a) >= sizeof(int)) {
                        memcpy(&oif, RTA_DATA(a), sizeof(int));
                        break;
                    }
                }
                if (oif > 0) {
                    rdone = 1;
                    break;
                }
            }
            if (!(req.nlh.nlmsg_flags & NLM_F_DUMP)) break;
        }
    }
    if (oif <= 0) {
        close(nls);
        return 0;
    }
    if (ifname_out && ifname_cap >= IF_NAMESIZE) {
        (void)if_indextoname((unsigned int)oif, ifname_out);
    }

    /* 2. Query root qdisc on oif via RTM_GETQDISC dump. */
    struct {
        struct nlmsghdr nlh;
        struct tcmsg    tcm;
    } qreq;
    memset(&qreq, 0, sizeof(qreq));
    qreq.nlh.nlmsg_len = NLMSG_LENGTH(sizeof(struct tcmsg));
    qreq.nlh.nlmsg_type = RTM_GETQDISC;
    qreq.nlh.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
    qreq.nlh.nlmsg_seq = 2u;
    qreq.tcm.tcm_family = AF_UNSPEC;
    qreq.tcm.tcm_ifindex = oif;
    if (send(nls, &qreq, qreq.nlh.nlmsg_len, 0) <= 0) {
        close(nls);
        return 0;
    }
    int found_fq = 0;
    int done = 0;
    uint8_t qbuf[16384];
    while (!done) {
        ssize_t n = recv(nls, qbuf, sizeof(qbuf), 0);
        if (n <= 0) break;
        for (struct nlmsghdr *h = (struct nlmsghdr *)qbuf; NLMSG_OK(h, (size_t)n); h = NLMSG_NEXT(h, n)) {
            if (h->nlmsg_type == NLMSG_DONE || h->nlmsg_type == NLMSG_ERROR) {
                done = 1;
                break;
            }
            if (h->nlmsg_type != RTM_NEWQDISC) continue;
            struct tcmsg *tcm = (struct tcmsg *)NLMSG_DATA(h);
            if (tcm->tcm_ifindex != oif || tcm->tcm_parent != TC_H_ROOT) continue;
            int alen = (int)NLMSG_PAYLOAD(h, sizeof(struct tcmsg));
            for (struct rtattr *a = (struct rtattr *)((uint8_t *)tcm + NLMSG_ALIGN(sizeof(struct tcmsg)));
                 RTA_OK(a, alen); a = RTA_NEXT(a, alen)) {
                if (a->rta_type == TCA_KIND) {
                    const char *kind = (const char *)RTA_DATA(a);
                    size_t kl = strnlen(kind, (size_t)RTA_PAYLOAD(a));
                    if (qdisc_out && qdisc_cap > 0u) {
                        if (kl >= qdisc_cap) kl = qdisc_cap - 1u;
                        memcpy(qdisc_out, kind, kl);
                        qdisc_out[kl] = '\0';
                    }
                    if (kl == 2u && memcmp(kind, "fq", 2u) == 0) {
                        found_fq = 1;
                    }
                    done = 1;
                    break;
                }
            }
            if (done) break;
        }
    }
    close(nls);
    return found_fq;
}
#endif

typedef struct tx_batch_s {
#ifdef __linux__
    sock_t             sock;
    int                count;
    uint8_t            buf[TX_BATCH_MAX][SWFEC_MAX_WIRE];
    size_t             len[TX_BATCH_MAX];
    struct sockaddr_in dst[TX_BATCH_MAX];
    uint64_t           txtime_ns[TX_BATCH_MAX];
    union {
        struct cmsghdr align;
        uint8_t        raw[CMSG_SPACE(sizeof(uint64_t))];
    } cmsg_buf[TX_BATCH_MAX];
    uint64_t          *err_cnt[TX_BATCH_MAX];
    struct mmsghdr     msgs[TX_BATCH_MAX];
    struct iovec       iov[TX_BATCH_MAX];
#else
    int                unused;
#endif
} tx_batch_t;

#ifdef __linux__
static void tx_batch_flush(tx_batch_t *txb) {
    if (!txb || txb->count <= 0) return;
    sock_t s = txb->sock;
    int total = txb->count;
    int idx = 0;
    int any_txtime = 0;
    uint64_t fresh_ns = 0ULL;
    for (int i = 0; i < total; ++i) {
        if (txb->txtime_ns[i] != 0ULL) {
            any_txtime = 1;
            break;
        }
    }
    if (any_txtime) {
        fresh_ns = linux_mono_ns();
    }
    if (s != INVALID_SOCK_VAL && (!g_sendmmsg_enosys || any_txtime)) {
        for (int i = 0; i < total; ++i) {
            txb->iov[i].iov_base = txb->buf[i];
            txb->iov[i].iov_len = txb->len[i];
            memset(&txb->msgs[i], 0, sizeof(txb->msgs[i]));
            txb->msgs[i].msg_hdr.msg_name = &txb->dst[i];
            txb->msgs[i].msg_hdr.msg_namelen = (socklen_t)sizeof(txb->dst[i]);
            txb->msgs[i].msg_hdr.msg_iov = &txb->iov[i];
            txb->msgs[i].msg_hdr.msg_iovlen = 1;
            if (txb->txtime_ns[i] != 0ULL) {
                uint64_t tx_t = txb->txtime_ns[i];
                if (tx_t < fresh_ns + TXTIME_MIN_LEAD_NS) {
                    tx_t = fresh_ns + TXTIME_MIN_LEAD_NS;
                }
                memset(txb->cmsg_buf[i].raw, 0, sizeof(txb->cmsg_buf[i].raw));
                txb->msgs[i].msg_hdr.msg_control = txb->cmsg_buf[i].raw;
                txb->msgs[i].msg_hdr.msg_controllen = sizeof(txb->cmsg_buf[i].raw);
                struct cmsghdr *cm = CMSG_FIRSTHDR(&txb->msgs[i].msg_hdr);
                cm->cmsg_level = SOL_SOCKET;
                cm->cmsg_type = SCM_TXTIME;
                cm->cmsg_len = CMSG_LEN(sizeof(uint64_t));
                memcpy(CMSG_DATA(cm), &tx_t, sizeof(uint64_t));
            }
        }
        while (idx < total) {
            int r;
            do {
                r = sendmmsg(s, &txb->msgs[idx], (unsigned int)(total - idx), MSG_DONTWAIT);
            } while (r < 0 && errno == EINTR);
            if (r > 0) {
                idx += r;
            } else if (r == 0) {
                break;
            } else if (errno == ENOSYS) {
                g_sendmmsg_enosys = 1;
                break;
            } else if (errno == EAGAIN || errno == EWOULDBLOCK) {
                /* Do not fall back to blocking non-cmsg sendto on EAGAIN. */
                for (; idx < total; ++idx) {
                    if (txb->err_cnt[idx]) (*txb->err_cnt[idx])++;
                }
                break;
            } else {
                if (txb->err_cnt[idx]) (*txb->err_cnt[idx])++;
                idx++;
            }
        }
    }
    if (g_sendmmsg_enosys && idx < total) {
        for (; idx < total; ++idx) {
            if (txb->txtime_ns[idx] == 0ULL) {
                send_udp(s, txb->buf[idx], txb->len[idx], &txb->dst[idx], txb->err_cnt[idx]);
            } else if (txb->err_cnt[idx]) {
                (*txb->err_cnt[idx])++;
            }
        }
    }
    txb->count = 0;
    txb->sock = INVALID_SOCK_VAL;
}

static void tx_batch_push_txtime(tx_batch_t *txb, sock_t s, const uint8_t *buf, size_t len, const struct sockaddr_in *dst, uint64_t *err_cnt, uint64_t txtime_ns) {
    if (s == INVALID_SOCK_VAL || !dst || len == 0u) return;
    if (!txb || len > SWFEC_MAX_WIRE) {
        if (txb) tx_batch_flush(txb);
        if (txtime_ns == 0ULL) {
            send_udp(s, buf, len, dst, err_cnt);
        } else if (err_cnt) {
            (*err_cnt)++;
        }
        return;
    }
    if (txb->count > 0 && (txb->sock != s || txb->count >= TX_BATCH_MAX)) {
        tx_batch_flush(txb);
    }
    int idx = txb->count;
    memcpy(txb->buf[idx], buf, len);
    txb->len[idx] = len;
    txb->dst[idx] = *dst;
    txb->txtime_ns[idx] = txtime_ns;
    txb->err_cnt[idx] = err_cnt;
    txb->sock = s;
    txb->count = idx + 1;
}

static void tx_batch_push(tx_batch_t *txb, sock_t s, const uint8_t *buf, size_t len, const struct sockaddr_in *dst, uint64_t *err_cnt) {
    tx_batch_push_txtime(txb, s, buf, len, dst, err_cnt, 0ULL);
}
#else
static inline void tx_batch_flush(tx_batch_t *txb) { (void)txb; }
static inline void tx_batch_push(tx_batch_t *txb, sock_t s, const uint8_t *buf, size_t len, const struct sockaddr_in *dst, uint64_t *err_cnt) {
    (void)txb;
    send_udp(s, buf, len, dst, err_cnt);
}
#endif

/* Non-blocking staggered repair pacing queue (PKT_SOURCE sends at 0 ms; ONLY PKT_REPAIR queued). */
typedef struct repair_item_s {
    uint8_t            used;
    uint64_t           send_at_us;
    struct sockaddr_in dst;
    size_t             len;
    uint8_t            buf[SWFEC_MAX_WIRE];
    uint64_t          *err_cnt;
} repair_item_t;

static repair_item_t g_repair_q[REPAIR_Q_CAP];

static void repair_q_push(sock_t s, tx_batch_t *txb, const struct sockaddr_in *dst, const uint8_t *buf, size_t len, uint64_t send_at_us, uint64_t *err_cnt) {
    if (len > SWFEC_MAX_WIRE) return;
    int slot = -1;
    uint64_t earliest = UINT64_MAX;
    int earliest_idx = 0;
    for (int i = 0; i < REPAIR_Q_CAP; ++i) {
        if (!g_repair_q[i].used) { slot = i; break; }
        if (g_repair_q[i].send_at_us < earliest) { earliest = g_repair_q[i].send_at_us; earliest_idx = i; }
    }
    if (slot < 0) {
        /* Queue full: flush queued sources first, then evict earliest through tx_batch. */
        slot = earliest_idx;
        tx_batch_flush(txb);
        tx_batch_push(txb, s, g_repair_q[slot].buf, g_repair_q[slot].len, &g_repair_q[slot].dst, g_repair_q[slot].err_cnt);
    }
    g_repair_q[slot].used = 1u;
    g_repair_q[slot].send_at_us = send_at_us;
    g_repair_q[slot].dst = *dst;
    g_repair_q[slot].len = len;
    memcpy(g_repair_q[slot].buf, buf, len);
    g_repair_q[slot].err_cnt = err_cnt;
}

static void repair_q_clear_owner(const uint64_t *err_cnt) {
    if (!err_cnt) return;
    for (int i = 0; i < REPAIR_Q_CAP; ++i) {
        if (g_repair_q[i].used && g_repair_q[i].err_cnt == err_cnt) {
            g_repair_q[i].used = 0u;
        }
    }
}

static uint64_t repair_q_drain(sock_t s, tx_batch_t *txb, uint64_t now_u) {
    uint64_t next_due = UINT64_MAX;
    for (int i = 0; i < REPAIR_Q_CAP; ++i) {
        if (!g_repair_q[i].used) continue;
        if (g_repair_q[i].send_at_us <= now_u) {
            tx_batch_push(txb, s, g_repair_q[i].buf, g_repair_q[i].len, &g_repair_q[i].dst, g_repair_q[i].err_cnt);
            g_repair_q[i].used = 0u;
        } else if (g_repair_q[i].send_at_us < next_due) {
            next_due = g_repair_q[i].send_at_us;
        }
    }
    tx_batch_flush(txb);
    return next_due;
}

/* Lazy-allocated authenticated server peer state (bounded RSS footprint). */
typedef struct auth_peer_s {
    uint8_t            used;
    uint32_t           peer_sid;
    uint32_t           ip_nbo;
    uint16_t           port_nbo;
    struct sockaddr_in peer_addr;
    sock_t             up_sock;
    swfec_encoder_t    enc;
    swfec_decoder_t    dec;
    owd_tracker_t      owd;
    uint64_t           last_seen_ms;
    uint64_t           last_beacon_us;
    uint32_t           beacon_seq;
    uint32_t           last_fb_sr, last_fb_lr;
} auth_peer_t;

typedef struct app_ctx_s {
    int                is_server;
    int                has_peer;
    int                has_upstream;
    int                has_app;
    uint8_t            psk_c2s[SWFEC_PSK_LEN];
    uint8_t            psk_s2c[SWFEC_PSK_LEN];
    uint8_t            k_mask[16];
    uint8_t            k_mac[16];
    uint32_t           local_listen_ip_nbo;
    swfec_mode_t       default_mode;
    uint32_t           default_window_w;
    uint64_t           default_expiry_ms;
    uint32_t           repair_delay_ms;
    sock_t             local_sock;
    sock_t             tun_sock;
    sock_t             stats_sock;
    struct sockaddr_in peer_addr;
    struct sockaddr_in app_addr;
    struct sockaddr_in up_addr;
    struct sockaddr_in up_bind_addr;
    swfec_encoder_t   *client_enc;
    swfec_decoder_t   *client_dec;
    owd_tracker_t      client_owd;
    auth_peer_t       *peers[MAX_AUTH_PEERS];
    uint32_t           retired_sids[SERVER_RETIRED_SIDS_CAP];
    swfec_sid_ring_t   retired_ring;
    swfec_stats_t      retired_enc_stats;
    swfec_stats_t      retired_dec_stats;
    swfec_out_pkt_t    out_pkts[2];
    rx_batch_t         rx_batch;
    tx_batch_t         tx_batch;
    uint64_t           client_last_beacon_us;
    uint32_t           client_last_fb_sr, client_last_fb_lr;
    uint64_t           now_ms;
    int                txtime_fq_req;
    int                txtime_fq_active;
} app_ctx_t;

static void fold_stats(swfec_stats_t *dst, const swfec_stats_t *src) {
    dst->tx_src += src->tx_src;
    dst->tx_rep += src->tx_rep;
    dst->tx_small_src += src->tx_small_src;
    dst->tx_small_rep += src->tx_small_rep;
    dst->tx_large_src += src->tx_large_src;
    dst->tx_large_rep += src->tx_large_rep;
    dst->rx_src += src->rx_src;
    dst->rx_rep += src->rx_rep;
    dst->rx_dup_dropped += src->rx_dup_dropped;
    dst->delivered += src->delivered;
    dst->recovered += src->recovered;
    dst->expired_unrecovered += src->expired_unrecovered;
    dst->loss_events += src->loss_events;
    dst->oversize_passthrough += src->oversize_passthrough;
    dst->auth_errors += src->auth_errors;
    dst->malformed += src->malformed;
    dst->resync_count += src->resync_count;
    dst->send_errors += src->send_errors;
    dst->enc_sack_excluded += src->enc_sack_excluded;
    if (src->dec_max_rep_span > dst->dec_max_rep_span) dst->dec_max_rep_span = src->dec_max_rep_span;
    dst->dec_sum_rep_span += src->dec_sum_rep_span;
    dst->dec_rep_span_samples += src->dec_rep_span_samples;
    if (src->dec_max_active_cols > dst->dec_max_active_cols) dst->dec_max_active_cols = src->dec_max_active_cols;
    dst->dec_sum_row_cols += src->dec_sum_row_cols;
    dst->dec_row_col_samples += src->dec_row_col_samples;
    dst->prefade_triggers += src->prefade_triggers;
}

static uint32_t eff_repair_delay_ms(uint32_t base_delay_ms, uint8_t bucket_id) {
    if (bucket_id == SWFEC_BUCKET_SMALL && base_delay_ms >= 5u) {
        uint32_t d = (base_delay_ms > 2u) ? (base_delay_ms - 2u) : 0u;
        return (d < 5u) ? 5u : d;
    }
    return base_delay_ms;
}

static void emit_encoded(app_ctx_t *app, swfec_encoder_t *enc, const struct sockaddr_in *dst, const uint8_t *payload, size_t len, uint64_t now_u) {
    int n = swfec_encode_packet(enc, payload, len, app->now_ms, app->out_pkts, 2);
    for (int i = 0; i < n; ++i) {
        uint32_t delay_ms = eff_repair_delay_ms(app->repair_delay_ms, app->out_pkts[i].bucket_id);
        if (app->out_pkts[i].is_repair && delay_ms > 0u) {
#ifdef __linux__
            if (app->txtime_fq_active) {
                uint64_t d_ns = (uint64_t)delay_ms * 1000000ULL;
                if (d_ns < TXTIME_MIN_LEAD_NS) d_ns = TXTIME_MIN_LEAD_NS;
                uint64_t tx_t = linux_mono_ns() + d_ns;
                tx_batch_push_txtime(&app->tx_batch, app->tun_sock, app->out_pkts[i].buf,
                                     app->out_pkts[i].len, dst, &enc->stats.send_errors, tx_t);
                continue;
            }
#endif
            repair_q_push(app->tun_sock, &app->tx_batch, dst, app->out_pkts[i].buf, app->out_pkts[i].len,
                          now_u + (uint64_t)delay_ms * 1000ULL, &enc->stats.send_errors);
        } else {
            tx_batch_push(&app->tx_batch, app->tun_sock, app->out_pkts[i].buf, app->out_pkts[i].len, dst, &enc->stats.send_errors);
        }
    }
}

static void maybe_send_beacon(
    app_ctx_t *app,
    swfec_encoder_t *enc,
    const swfec_decoder_t *dec,
    const owd_tracker_t *owd,
    const struct sockaddr_in *dst,
    uint64_t *last_us,
    uint32_t *lsr,
    uint32_t *llr,
    uint32_t *bseq,
    uint64_t t_us,
    uint64_t intv_us
) {
    int periodic = (intv_us > 0ULL && (*last_us == 0ULL || t_us >= *last_us + intv_us));
    double lat_ms = owd_tracker_latest_ms(owd);
    double echo_d = (lat_ms > 0.0) ? (lat_ms * 1000.0) : 0.0;
    uint32_t echo_us = (echo_d >= (double)UINT32_MAX) ? UINT32_MAX : (uint32_t)echo_d;
    /* 16B base beacon reply compat gated on dec->beacon_started. */
    if (dec->beacon_started && !dec->peer_has_ext) {
        if (!periodic) return;
        uint8_t lbuf[SWFEC_HDR_SIZE + SWFEC_BEACON_BODY_SIZE];
        size_t blen = swfec_encode_beacon(enc, ++(*bseq), t_us, echo_us,
                                          (uint32_t)dec->stats.loss_events, lbuf, sizeof(lbuf));
        if (blen > 0u) tx_batch_push(&app->tx_batch, app->tun_sock, lbuf, blen, dst, &enc->stats.send_errors);
        *last_us = t_us;
        return;
    }
    int gap = (dec->small_b.raw_loss_cnt != *lsr || dec->large_b.raw_loss_cnt != *llr);
    if (!periodic && !(gap && (*last_us == 0ULL || t_us >= *last_us + BEACON_GAP_COOLDOWN_US))) return;
    uint8_t bbuf[SWFEC_HDR_SIZE + SWFEC_BEACON_V3_SIZE];
    size_t blen = swfec_encode_beacon_v3(enc, dec, ++(*bseq), t_us, echo_us, app->now_ms, bbuf, sizeof(bbuf));
    if (blen > 0u) tx_batch_push(&app->tx_batch, app->tun_sock, bbuf, blen, dst, &enc->stats.send_errors);
    *last_us = t_us;
    *lsr = dec->small_b.raw_loss_cnt;
    *llr = dec->large_b.raw_loss_cnt;
}

typedef struct deliver_ctx_s {
    app_ctx_t   *app;
    auth_peer_t *peer;
} deliver_ctx_t;

static void on_delivered(const uint8_t *payload, size_t len, void *ctx_ptr) {
    deliver_ctx_t *dc = (deliver_ctx_t *)ctx_ptr;
    app_ctx_t *app = dc->app;
    if (app->is_server) {
        if (dc->peer && app->has_upstream && dc->peer->up_sock != INVALID_SOCK_VAL) {
            tx_batch_push(&app->tx_batch, dc->peer->up_sock, payload, len, &app->up_addr, &dc->peer->dec.stats.send_errors);
        }
    } else if (app->has_app) {
        tx_batch_push(&app->tx_batch, app->local_sock, payload, len, &app->app_addr, &app->client_dec->stats.send_errors);
    }
}

static int server_sid_is_retired(const app_ctx_t *app, uint32_t sid) {
    return swfec_sid_ring_contains(&app->retired_ring, sid);
}

static void server_record_retired_sid(app_ctx_t *app, uint32_t sid) {
    swfec_sid_ring_record(&app->retired_ring, sid);
}

static auth_peer_t *server_get_peer(app_ctx_t *app, const struct sockaddr_in *src, const swfec_hdr_info_t *h) {
    uint32_t peer_sid = h->session_id;
    for (int i = 0; i < MAX_AUTH_PEERS; ++i) {
        auth_peer_t *p = app->peers[i];
        if (!p || !p->used) continue;
        if (peer_sid != 0u && p->peer_sid == peer_sid) {
            return p;
        }
    }
    if (server_sid_is_retired(app, peer_sid)) {
        app->retired_dec_stats.rx_dup_dropped++;
        return NULL;
    }
    if (h->type == PKT_REPAIR) {
        return NULL;
    }
    uint32_t sid = crypto_nonzero_u32();
    uint32_t rseed = crypto_nonzero_u32();
    if (sid == 0u || rseed == 0u) {
        return NULL;
    }
    int slot = -1;
    uint64_t oldest = UINT64_MAX;
    int oldest_idx = 0;
    for (int i = 0; i < MAX_AUTH_PEERS; ++i) {
        if (!app->peers[i] || !app->peers[i]->used) { slot = i; break; }
        if (app->peers[i]->last_seen_ms < oldest) {
            oldest = app->peers[i]->last_seen_ms;
            oldest_idx = i;
        }
    }
    if (slot < 0) {
        int oldest_active = (app->now_ms >= oldest && (app->now_ms - oldest) <= PEER_BEACON_IDLE_MS);
        if (oldest_active && h->u32_a >= 32u) {
            return NULL;
        }
        slot = oldest_idx;
        tx_batch_flush(&app->tx_batch);
        server_record_retired_sid(app, app->peers[slot]->peer_sid);
        repair_q_clear_owner(&app->peers[slot]->enc.stats.send_errors);
        fold_stats(&app->retired_enc_stats, &app->peers[slot]->enc.stats);
        fold_stats(&app->retired_dec_stats, &app->peers[slot]->dec.stats);
        if (app->peers[slot]->up_sock != INVALID_SOCK_VAL) sock_close(app->peers[slot]->up_sock);
    }
    if (!app->peers[slot]) {
        app->peers[slot] = (auth_peer_t *)calloc(1, sizeof(auth_peer_t));
        if (!app->peers[slot]) return NULL;
    }
    auth_peer_t *p = app->peers[slot];
    swfec_secure_zero(p, sizeof(*p));
    p->used = 1u;
    p->peer_sid = peer_sid;
    p->ip_nbo = src->sin_addr.s_addr;
    p->port_nbo = src->sin_port;
    p->peer_addr = *src;
    p->up_sock = app->has_upstream ? bind_udp(&app->up_bind_addr, 524288, 0) : INVALID_SOCK_VAL;
    if (app->has_upstream && p->up_sock == INVALID_SOCK_VAL) {
        p->used = 0u;
        return NULL;
    }
    p->last_seen_ms = app->now_ms;
    swfec_encoder_init(&p->enc, app->default_mode, app->default_window_w, app->psk_s2c);
    swfec_encoder_set_max_age_ms(&p->enc, app->default_expiry_ms * 2ULL);
    swfec_encoder_set_session_id(&p->enc, sid);
    swfec_encoder_seed_rng(&p->enc, rseed);
    swfec_decoder_init(&p->dec, app->default_window_w, app->default_expiry_ms, app->psk_c2s);
    owd_tracker_init(&p->owd);
    return p;
}

static void format_stats_json(const app_ctx_t *app, char *out, size_t out_cap) {
    swfec_stats_t enc_st, dec_st;
    memset(&enc_st, 0, sizeof(enc_st));
    memset(&dec_st, 0, sizeof(dec_st));
    double ul_delta = 0.0, dl_delta = 0.0, p50 = 0.0, p95 = 0.0;
    swfec_mode_t mode = app->default_mode;
    swfec_mode_t eff_mode = app->default_mode;
    uint32_t win_w = app->default_window_w;
    int active_peers = 0;
    char ip_list[512] = "";
    size_t ip_off = 0;

    if (app->is_server) {
        fold_stats(&enc_st, &app->retired_enc_stats);
        fold_stats(&dec_st, &app->retired_dec_stats);
        for (int i = 0; i < MAX_AUTH_PEERS; ++i) {
            const auth_peer_t *p = app->peers[i];
            if (!p || !p->used) continue;
            fold_stats(&enc_st, &p->enc.stats);
            fold_stats(&dec_st, &p->dec.stats);
            int is_live = (app->now_ms >= p->last_seen_ms && (app->now_ms - p->last_seen_ms) <= 15000ULL);
            if (!is_live) continue;
            active_peers++;
            double u = owd_tracker_latest_ms(&p->owd);
            double d = (double)p->dec.peer_echo_owd_delta_us / 1000.0;
            if (u > ul_delta) ul_delta = u;
            if (d > dl_delta) dl_delta = d;
            double tp50 = 0.0, tp95 = 0.0;
            owd_tracker_percentiles(&p->owd, &tp50, &tp95);
            if (tp95 > p95) { p50 = tp50; p95 = tp95; }
            char ipb[INET_ADDRSTRLEN];
            if (inet_ntop(AF_INET, &p->peer_addr.sin_addr, ipb, sizeof(ipb)) && ip_off + 24 < sizeof(ip_list)) {
                ip_off += (size_t)snprintf(ip_list + ip_off, sizeof(ip_list) - ip_off, "%s\"%s\"", ip_off ? "," : "", ipb);
            }
        }
    } else {
        enc_st = app->client_enc->stats;
        dec_st = app->client_dec->stats;
        mode = app->client_enc->mode;
        eff_mode = swfec_encoder_effective_mode(app->client_enc);
        win_w = app->client_enc->window_w;
        dl_delta = owd_tracker_latest_ms(&app->client_owd);
        ul_delta = (double)app->client_dec->peer_echo_owd_delta_us / 1000.0;
        owd_tracker_percentiles(&app->client_owd, &p50, &p95);
        active_peers = app->has_peer ? 1 : 0;
    }

    snprintf(
        out, out_cap,
        "{\"version\":\"" STAYWIRE_VERSION_STR "\",\"role\":\"%s\",\"mode\":\"%s\",\"effective_mode\":\"%s\",\"window_w\":%u,"
        "\"repair_delay_ms\":%u,\"txtime_fq_active\":%d,\"active_peers\":%d,"
        "\"ul_owd_delta_ms\":%.3f,\"dl_owd_delta_ms\":%.3f,\"owd_p50_ms\":%.3f,\"owd_p95_ms\":%.3f,"
        "\"tx_src\":%llu,\"tx_rep\":%llu,\"tx_small_src\":%llu,\"tx_small_rep\":%llu,"
        "\"tx_large_src\":%llu,\"tx_large_rep\":%llu,\"rx_src\":%llu,\"rx_rep\":%llu,"
        "\"rx_dup_dropped\":%llu,\"delivered\":%llu,\"recovered\":%llu,"
        "\"expired_unrecovered\":%llu,\"oversize_passthrough\":%llu,"
        "\"enc_sack_excluded\":%llu,\"dec_max_rep_span\":%llu,\"dec_sum_rep_span\":%llu,"
        "\"dec_rep_span_samples\":%llu,\"dec_max_active_cols\":%llu,\"dec_sum_row_cols\":%llu,"
        "\"dec_row_col_samples\":%llu,\"prefade_triggers\":%llu,"
        "\"auth_errors\":%llu,\"malformed\":%llu,\"resync_count\":%llu,"
        "\"send_errors\":%llu,\"rss_kb\":%llu,\"active_peer_ips\":[%s]}",
        app->is_server ? "server" : "client",
        swfec_mode_name(mode),
        swfec_mode_name(eff_mode),
        win_w,
        app->repair_delay_ms,
        app->txtime_fq_active,
        active_peers,
        ul_delta, dl_delta, p50, p95,
        (unsigned long long)enc_st.tx_src,
        (unsigned long long)enc_st.tx_rep,
        (unsigned long long)enc_st.tx_small_src,
        (unsigned long long)enc_st.tx_small_rep,
        (unsigned long long)enc_st.tx_large_src,
        (unsigned long long)enc_st.tx_large_rep,
        (unsigned long long)dec_st.rx_src,
        (unsigned long long)dec_st.rx_rep,
        (unsigned long long)dec_st.rx_dup_dropped,
        (unsigned long long)dec_st.delivered,
        (unsigned long long)dec_st.recovered,
        (unsigned long long)dec_st.expired_unrecovered,
        (unsigned long long)enc_st.oversize_passthrough,
        (unsigned long long)enc_st.enc_sack_excluded,
        (unsigned long long)dec_st.dec_max_rep_span,
        (unsigned long long)dec_st.dec_sum_rep_span,
        (unsigned long long)dec_st.dec_rep_span_samples,
        (unsigned long long)dec_st.dec_max_active_cols,
        (unsigned long long)dec_st.dec_sum_row_cols,
        (unsigned long long)dec_st.dec_row_col_samples,
        (unsigned long long)enc_st.prefade_triggers,
        (unsigned long long)dec_st.auth_errors,
        (unsigned long long)dec_st.malformed,
        (unsigned long long)dec_st.resync_count,
        (unsigned long long)(enc_st.send_errors + dec_st.send_errors),
        (unsigned long long)get_rss_kb(),
        ip_list
    );
}

static void handle_stats_cmd(app_ctx_t *app, char *cmd, const struct sockaddr_in *from) {
    char reply[3072];
    while (*cmd == ' ' || *cmd == '\t') cmd++;
    size_t clen = strlen(cmd);
    while (clen > 0 && (cmd[clen - 1] == '\n' || cmd[clen - 1] == '\r' || cmd[clen - 1] == ' ')) cmd[--clen] = '\0';

    if (strcmp(cmd, "STATS") == 0) {
        format_stats_json(app, reply, sizeof(reply));
    } else {
        snprintf(reply, sizeof(reply), "{\"ok\":false,\"error\":\"unknown command\"}");
    }
    tx_batch_push(&app->tx_batch, app->stats_sock, (const uint8_t *)reply, strlen(reply), from, NULL);
}

int main(int argc, char **argv) {
    const char *role_str = "client";
    const char *mode_str = "adaptive";
    const char *listen_str = NULL;
    const char *peer_str = NULL;
    const char *upstream_str = NULL;
    const char *stats_str = "";
    const char *psk_file = NULL;
    const char *psk_hex = NULL;
    uint32_t window_w = 8u;
    uint64_t expiry_ms = 80u;
    uint32_t repair_delay_ms = 7u;
    uint32_t beacon_hz = 10u;
    int txtime_fq_req = 0;
    int ready_stdout = 0;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            print_usage(stdout, argv[0]);
            return 0;
        }
        else if (strcmp(argv[i], "--role") == 0 && i + 1 < argc) role_str = argv[++i];
        else if (strcmp(argv[i], "--mode") == 0 && i + 1 < argc) mode_str = argv[++i];
        else if (strcmp(argv[i], "--listen") == 0 && i + 1 < argc) listen_str = argv[++i];
        else if (strcmp(argv[i], "--peer") == 0 && i + 1 < argc) peer_str = argv[++i];
        else if (strcmp(argv[i], "--upstream") == 0 && i + 1 < argc) upstream_str = argv[++i];
        else if (strcmp(argv[i], "--stats-bind") == 0 && i + 1 < argc) stats_str = argv[++i];
        else if (strcmp(argv[i], "--psk-file") == 0 && i + 1 < argc) psk_file = argv[++i];
        else if (strcmp(argv[i], "--psk-hex") == 0 && i + 1 < argc) psk_hex = argv[++i];
        else if (strcmp(argv[i], "--window") == 0 && i + 1 < argc) {
            uint64_t tmp = 0;
            if (parse_u64_strict(argv[++i], &tmp) != 0 || tmp > UINT32_MAX) {
                fprintf(stderr, "invalid --window: %s\n", argv[i]);
                return 2;
            }
            window_w = (uint32_t)tmp;
        }
        else if (strcmp(argv[i], "--expiry-ms") == 0 && i + 1 < argc) {
            if (parse_u64_strict(argv[++i], &expiry_ms) != 0) {
                fprintf(stderr, "invalid --expiry-ms: %s\n", argv[i]);
                return 2;
            }
        }
        else if (strcmp(argv[i], "--repair-delay-ms") == 0 && i + 1 < argc) {
            uint64_t tmp = 0;
            if (parse_u64_strict(argv[++i], &tmp) != 0 || tmp > UINT32_MAX) {
                fprintf(stderr, "invalid --repair-delay-ms: %s\n", argv[i]);
                return 2;
            }
            repair_delay_ms = (uint32_t)tmp;
        }
        else if (strcmp(argv[i], "--beacon-hz") == 0 && i + 1 < argc) {
            uint64_t tmp = 0;
            if (parse_u64_strict(argv[++i], &tmp) != 0 || tmp > UINT32_MAX) {
                fprintf(stderr, "invalid --beacon-hz: %s\n", argv[i]);
                return 2;
            }
            beacon_hz = (uint32_t)tmp;
        }
        else if (strcmp(argv[i], "--txtime-fq") == 0) txtime_fq_req = 1;
        else if (strcmp(argv[i], "--ready-stdout") == 0) ready_stdout = 1;
        else {
            fprintf(stderr, "unknown or incomplete arg: %s\n", argv[i]);
            print_usage(stderr, argv[0]);
            return 2;
        }
    }

    if (strcmp(role_str, "client") != 0 && strcmp(role_str, "server") != 0) {
        fprintf(stderr, "invalid --role: %s (expected client or server)\n", role_str);
        return 2;
    }

    swfec_mode_t mode;
    if (swfec_parse_mode(mode_str, &mode) != 0 || !listen_str) {
        fprintf(stderr, "invalid --mode or missing --listen\n");
        return 2;
    }
    if (window_w < 1u) window_w = 1u;
    if (window_w > SWFEC_MAX_W) window_w = SWFEC_MAX_W;
    if (repair_delay_ms > 50u) repair_delay_ms = 50u;
    if (beacon_hz > 1000u) beacon_hz = 1000u;

    static app_ctx_t app;
    memset(&app, 0, sizeof(app));
    app.local_sock = INVALID_SOCK_VAL;
    app.tun_sock = INVALID_SOCK_VAL;
    app.stats_sock = INVALID_SOCK_VAL;
#ifdef __linux__
    app.tx_batch.sock = INVALID_SOCK_VAL;
#endif
    app.is_server = (strcmp(role_str, "server") == 0);
    app.default_mode = mode;
    app.default_window_w = window_w;
    app.default_expiry_ms = expiry_ms;
    app.repair_delay_ms = repair_delay_ms;
    app.txtime_fq_req = txtime_fq_req;
    swfec_sid_ring_init(&app.retired_ring, app.retired_sids, SERVER_RETIRED_SIDS_CAP);

    uint8_t master_psk[SWFEC_PSK_LEN];
    if (psk_file) {
        if (load_psk_file(psk_file, master_psk) != 0) {
            fprintf(stderr, "failed to load PSK from %s\n", psk_file);
            return 2;
        }
    } else if (psk_hex) {
        if (swfec_parse_psk_hex(psk_hex, master_psk) != 0) {
            fprintf(stderr, "invalid --psk-hex\n");
            return 2;
        }
    } else {
        fprintf(stderr, "missing --psk-file or --psk-hex\n");
        return 2;
    }
    swfec_derive_dir_psk(master_psk, 1u, app.psk_c2s);
    swfec_derive_dir_psk(master_psk, 2u, app.psk_s2c);
    swfec_secure_zero(master_psk, sizeof(master_psk));
    memcpy(app.k_mask, app.psk_c2s, 16u);
    memcpy(app.k_mac, app.psk_c2s + 16, 16u);

    int exit_code = 0;
#ifdef _WIN32
    int wsa_started = 0;
    HMODULE winmm_mod = NULL;
    typedef UINT (WINAPI *time_period_fn)(UINT);
    time_period_fn p_time_end = NULL;
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) { exit_code = 1; goto cleanup; }
    wsa_started = 1;
    SetPriorityClass(GetCurrentProcess(), HIGH_PRIORITY_CLASS);
    SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_TIME_CRITICAL);
    winmm_mod = LoadLibraryA("winmm.dll");
    if (winmm_mod) {
        time_period_fn p_time_begin = (time_period_fn)(uintptr_t)GetProcAddress(winmm_mod, "timeBeginPeriod");
        p_time_end = (time_period_fn)(uintptr_t)GetProcAddress(winmm_mod, "timeEndPeriod");
        if (p_time_begin) {
            if (p_time_begin(1u) != 0u) p_time_end = NULL;
        } else {
            p_time_end = NULL;
        }
    }
    {
        /* Opt out of Windows 11 windowless process timer-resolution throttling. */
        typedef struct sw_power_throttling_s {
            ULONG Version;
            ULONG ControlMask;
            ULONG StateMask;
        } sw_power_throttling_t;
        typedef BOOL (WINAPI *set_proc_info_fn)(HANDLE, int, LPVOID, DWORD);
        HMODULE k32 = GetModuleHandleA("kernel32.dll");
        if (k32) {
            set_proc_info_fn p_spi = (set_proc_info_fn)(uintptr_t)GetProcAddress(k32, "SetProcessInformation");
            if (p_spi) {
                sw_power_throttling_t pts;
                pts.Version = 1u;
                pts.ControlMask = 0x4u; /* PROCESS_POWER_THROTTLING_IGNORE_TIMER_RESOLUTION */
                pts.StateMask = 0u;
                (void)p_spi(GetCurrentProcess(), 4 /* ProcessPowerThrottling */, &pts, (DWORD)sizeof(pts));
            }
        }
    }
#endif
    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);

    struct sockaddr_in listen_addr, stats_addr, any_addr;
    if (parse_addr(listen_str, &listen_addr, 1) != 0) {
        fprintf(stderr, "invalid --listen: %s\n", listen_str);
        exit_code = 2;
        goto cleanup;
    }
    memset(&any_addr, 0, sizeof(any_addr));
    any_addr.sin_family = AF_INET;
    any_addr.sin_addr.s_addr = htonl(INADDR_ANY);
    app.up_bind_addr = any_addr;

    if (app.is_server) {
        app.tun_sock = bind_udp(&listen_addr, 2 * 1024 * 1024, 1);
        if (app.tun_sock == INVALID_SOCK_VAL) {
            fprintf(stderr, "failed to bind server socket %s\n", listen_str);
            exit_code = 1;
            goto cleanup;
        }
        if (upstream_str) {
            if (parse_addr(upstream_str, &app.up_addr, 0) != 0) {
                fprintf(stderr, "invalid --upstream: %s\n", upstream_str);
                exit_code = 2;
                goto cleanup;
            }
            if ((ntohl(app.up_addr.sin_addr.s_addr) >> 24u) == 127u) {
                app.up_bind_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            }
            app.has_upstream = 1;
        }
    } else {
        if (!peer_str || parse_addr(peer_str, &app.peer_addr, 0) != 0) {
            fprintf(stderr, "client requires valid --peer\n");
            exit_code = 2;
            goto cleanup;
        }
        app.has_peer = 1;
        app.local_listen_ip_nbo = listen_addr.sin_addr.s_addr;
        app.client_enc = (swfec_encoder_t *)calloc(1, sizeof(swfec_encoder_t));
        app.client_dec = (swfec_decoder_t *)calloc(1, sizeof(swfec_decoder_t));
        if (!app.client_enc || !app.client_dec) { exit_code = 1; goto cleanup; }
        swfec_encoder_init(app.client_enc, mode, window_w, app.psk_c2s);
        swfec_encoder_set_max_age_ms(app.client_enc, expiry_ms * 2ULL);
        uint32_t sid = crypto_nonzero_u32();
        uint32_t rseed = crypto_nonzero_u32();
        if (sid == 0u || rseed == 0u) {
            fprintf(stderr, "CSPRNG failed\n");
            exit_code = 1;
            goto cleanup;
        }
        swfec_encoder_set_session_id(app.client_enc, sid);
        swfec_encoder_seed_rng(app.client_enc, rseed);
        swfec_decoder_init(app.client_dec, window_w, expiry_ms, app.psk_s2c);
        owd_tracker_init(&app.client_owd);

        app.now_ms = now_us() / 1000ULL;
        app.local_sock = bind_udp(&listen_addr, 1024 * 1024, 0);
        app.tun_sock = bind_udp(&any_addr, 1024 * 1024, 1);
        if (app.local_sock == INVALID_SOCK_VAL || app.tun_sock == INVALID_SOCK_VAL) {
            fprintf(stderr, "failed to bind client sockets\n");
            exit_code = 1;
            goto cleanup;
        }
    }

    if (stats_str && stats_str[0]) {
        if (parse_addr(stats_str, &stats_addr, 1) != 0) {
            fprintf(stderr, "invalid --stats-bind: %s\n", stats_str);
            exit_code = 2;
            goto cleanup;
        }
        if ((ntohl(stats_addr.sin_addr.s_addr) >> 24u) != 127u) {
            fprintf(stderr, "--stats-bind must be a loopback address (127.0.0.0/8): %s\n", stats_str);
            exit_code = 2;
            goto cleanup;
        }
        app.stats_sock = bind_udp(&stats_addr, 65536, 0);
        if (app.stats_sock == INVALID_SOCK_VAL) {
            fprintf(stderr, "failed to bind stats socket %s\n", stats_str);
            exit_code = 1;
            goto cleanup;
        }
    }

    if (app.txtime_fq_req) {
#ifdef __linux__
        char qdisc_name[64];
        char ifname[IF_NAMESIZE];
        const struct sockaddr_in *probe_dst = app.is_server ? NULL : &app.peer_addr;
        int is_fq = linux_check_egress_qdisc_fq(probe_dst, qdisc_name, sizeof(qdisc_name), ifname, sizeof(ifname));
        if (!is_fq) {
            fprintf(stderr, "txtime-fq disabled: egress %s root qdisc is '%s' (expected 'fq'); falling back to userspace repair_q\n",
                    ifname[0] ? ifname : "dev", qdisc_name[0] ? qdisc_name : "unknown");
        } else {
            struct sock_txtime txcfg;
            memset(&txcfg, 0, sizeof(txcfg));
            txcfg.clockid = CLOCK_MONOTONIC;
            txcfg.flags = 0u; /* SOF_TXTIME_DEADLINE_MODE=0, SOF_TXTIME_REPORT_ERRORS=0 */
            if (setsockopt(app.tun_sock, SOL_SOCKET, SO_TXTIME, &txcfg, (socklen_t)sizeof(txcfg)) == 0) {
                app.txtime_fq_active = 1;
            } else {
                fprintf(stderr, "txtime-fq disabled: setsockopt(SO_TXTIME) failed (errno=%d); falling back to userspace repair_q\n", errno);
            }
        }
#else
        fprintf(stderr, "txtime-fq disabled: Linux-only flag; using userspace repair_q\n");
#endif
    }

    if (ready_stdout) {
        struct sockaddr_in b;
        socklen_compat_t bl = (socklen_compat_t)sizeof(b);
        sock_t rs = app.is_server ? app.tun_sock : app.local_sock;
        getsockname(rs, (struct sockaddr *)&b, &bl);
        printf("{\"ready\":true,\"version\":\"" STAYWIRE_VERSION_STR "\",\"port\":%u,\"mode\":\"%s\",\"window_w\":%u,\"repair_delay_ms\":%u,\"txtime_fq_active\":%d}\n",
               (unsigned)ntohs(b.sin_port), swfec_mode_name(mode), window_w, repair_delay_ms, app.txtime_fq_active);
        fflush(stdout);
    }

    uint64_t next_beacon_us = now_us();
    uint64_t beacon_interval_us = (beacon_hz > 0u) ? (1000000ULL / (uint64_t)beacon_hz) : 0ULL;
    uint32_t beacon_seq = 0u;

    while (!g_stop) {
        uint64_t t_now_us = now_us();
        app.now_ms = t_now_us / 1000ULL;

        uint64_t next_rep_us = repair_q_drain(app.tun_sock, &app.tx_batch, t_now_us);

        if (beacon_interval_us > 0ULL && t_now_us >= next_beacon_us) {
            uint64_t next_due = t_now_us + beacon_interval_us;
            if (app.is_server) {
                for (int i = 0; i < MAX_AUTH_PEERS; ++i) {
                    auth_peer_t *p = app.peers[i];
                    if (!p || !p->used) continue;
                    if (app.now_ms >= p->last_seen_ms && (app.now_ms - p->last_seen_ms) <= PEER_BEACON_IDLE_MS) {
                        maybe_send_beacon(&app, &p->enc, &p->dec, &p->owd, &p->peer_addr,
                                          &p->last_beacon_us, &p->last_fb_sr, &p->last_fb_lr,
                                          &p->beacon_seq, t_now_us, beacon_interval_us);
                        uint64_t p_due = p->last_beacon_us + beacon_interval_us;
                        if (p->last_beacon_us > 0ULL && p_due > t_now_us && p_due < next_due) next_due = p_due;
                    }
                }
            } else if (app.has_peer) {
                maybe_send_beacon(&app, app.client_enc, app.client_dec, &app.client_owd, &app.peer_addr,
                                  &app.client_last_beacon_us, &app.client_last_fb_sr, &app.client_last_fb_lr,
                                  &beacon_seq, t_now_us, beacon_interval_us);
                if (app.client_last_beacon_us > 0ULL) {
                    uint64_t c_due = app.client_last_beacon_us + beacon_interval_us;
                    if (c_due > t_now_us && c_due < next_due) next_due = c_due;
                }
            }
            tx_batch_flush(&app.tx_batch);
            next_beacon_us = next_due;
        }

        if (app.is_server) {
            static uint64_t next_retire_ms = 0ULL;
            int do_retire = (app.now_ms >= next_retire_ms);
            if (do_retire) next_retire_ms = app.now_ms + 5000ULL;
            for (int i = 0; i < MAX_AUTH_PEERS; ++i) {
                auth_peer_t *p = app.peers[i];
                if (!p || !p->used) continue;
                if (do_retire && app.now_ms >= p->last_seen_ms && (app.now_ms - p->last_seen_ms) > 120000ULL) {
                    tx_batch_flush(&app.tx_batch);
                    server_record_retired_sid(&app, p->peer_sid);
                    repair_q_clear_owner(&p->enc.stats.send_errors);
                    fold_stats(&app.retired_enc_stats, &p->enc.stats);
                    fold_stats(&app.retired_dec_stats, &p->dec.stats);
                    if (p->up_sock != INVALID_SOCK_VAL) {
                        sock_close(p->up_sock);
                    }
                    swfec_secure_zero(p, sizeof(*p));
                    p->up_sock = INVALID_SOCK_VAL;
                    p->used = 0u;
                    continue;
                }
                swfec_decoder_tick(&p->dec, app.now_ms);
            }
        } else {
            swfec_decoder_tick(app.client_dec, app.now_ms);
        }

        fd_set rfds;
        FD_ZERO(&rfds);
        int max_fd = 0;
        FD_SET(app.tun_sock, &rfds);
#ifndef _WIN32
        if ((int)app.tun_sock > max_fd) max_fd = (int)app.tun_sock;
#endif
        if (app.local_sock != INVALID_SOCK_VAL) {
            FD_SET(app.local_sock, &rfds);
#ifndef _WIN32
            if ((int)app.local_sock > max_fd) max_fd = (int)app.local_sock;
#endif
        }
        if (app.stats_sock != INVALID_SOCK_VAL) {
            FD_SET(app.stats_sock, &rfds);
#ifndef _WIN32
            if ((int)app.stats_sock > max_fd) max_fd = (int)app.stats_sock;
#endif
        }
        if (app.is_server) {
            for (int i = 0; i < MAX_AUTH_PEERS; ++i) {
                if (app.peers[i] && app.peers[i]->used && app.peers[i]->up_sock != INVALID_SOCK_VAL) {
                    FD_SET(app.peers[i]->up_sock, &rfds);
#ifndef _WIN32
                    if ((int)app.peers[i]->up_sock > max_fd) max_fd = (int)app.peers[i]->up_sock;
#endif
                }
            }
        }

        uint64_t wait_us = 10000ULL;
        if (next_rep_us != UINT64_MAX) {
            uint64_t rem = (next_rep_us > t_now_us) ? (next_rep_us - t_now_us) : 0ULL;
            if (rem < wait_us) wait_us = rem;
        }
        if (beacon_interval_us > 0ULL) {
            uint64_t brem = (next_beacon_us > t_now_us) ? (next_beacon_us - t_now_us) : 0ULL;
            if (brem < wait_us) wait_us = brem;
        }
        if (wait_us < 250ULL && next_rep_us == UINT64_MAX) wait_us = 250ULL;
        struct timeval tv;
        tv.tv_sec = 0;
        tv.tv_usec = (long)wait_us;

        int rc = select(max_fd + 1, &rfds, NULL, NULL, &tv);
        if (rc <= 0) continue;

        uint64_t rx_us = now_us();
        app.now_ms = rx_us / 1000ULL;

        if (app.stats_sock != INVALID_SOCK_VAL && FD_ISSET(app.stats_sock, &rfds)) {
            int nb = recv_udp_batch(app.stats_sock, &app.rx_batch, RX_BATCH_MAX);
            for (int bi = 0; bi < nb; ++bi) {
                size_t n = app.rx_batch.len[bi];
                if (n > 0u && n < RX_BUF_CAP && (ntohl(app.rx_batch.src[bi].sin_addr.s_addr) >> 24u) == 127u) {
                    app.rx_batch.buf[bi][n] = '\0';
                    handle_stats_cmd(&app, (char *)app.rx_batch.buf[bi], &app.rx_batch.src[bi]);
                }
            }
            tx_batch_flush(&app.tx_batch);
        }

        if (!app.is_server && app.local_sock != INVALID_SOCK_VAL && FD_ISSET(app.local_sock, &rfds)) {
            int nb = recv_udp_batch(app.local_sock, &app.rx_batch, RX_BATCH_MAX);
            for (int bi = 0; bi < nb; ++bi) {
                size_t n = app.rx_batch.len[bi];
                if (n > 0u && n <= SWFEC_MAX_PASSTHROUGH_PAYLOAD) {
                    struct sockaddr_in src = app.rx_batch.src[bi];
                    int src_ok = ((ntohl(src.sin_addr.s_addr) >> 24u) == 127u) ||
                                 (app.local_listen_ip_nbo != htonl(INADDR_ANY) &&
                                  src.sin_addr.s_addr == app.local_listen_ip_nbo);
                    if (src_ok) {
                        app.app_addr = src;
                        app.has_app = 1;
                        emit_encoded(&app, app.client_enc, &app.peer_addr, app.rx_batch.buf[bi], n, rx_us);
                    }
                }
            }
            tx_batch_flush(&app.tx_batch);
        }

        if (app.is_server) {
            for (int i = 0; i < MAX_AUTH_PEERS; ++i) {
                auth_peer_t *p = app.peers[i];
                if (!p || !p->used || p->up_sock == INVALID_SOCK_VAL || !FD_ISSET(p->up_sock, &rfds)) continue;
                int nb = recv_udp_batch(p->up_sock, &app.rx_batch, RX_BATCH_MAX);
                for (int bi = 0; bi < nb; ++bi) {
                    size_t n = app.rx_batch.len[bi];
                    if (n > 0u && n <= SWFEC_MAX_PASSTHROUGH_PAYLOAD &&
                        app.rx_batch.src[bi].sin_addr.s_addr == app.up_addr.sin_addr.s_addr &&
                        app.rx_batch.src[bi].sin_port == app.up_addr.sin_port) {
                        emit_encoded(&app, &p->enc, &p->peer_addr, app.rx_batch.buf[bi], n, rx_us);
                    }
                }
                tx_batch_flush(&app.tx_batch);
            }
        }

        if (FD_ISSET(app.tun_sock, &rfds)) {
            int nb = recv_udp_batch(app.tun_sock, &app.rx_batch, RX_BATCH_MAX);
            for (int bi = 0; bi < nb; ++bi) {
                size_t n = app.rx_batch.len[bi];
                if (n == 0u) continue;
                const uint8_t *pkt = app.rx_batch.buf[bi];
                struct sockaddr_in src = app.rx_batch.src[bi];
                if (app.is_server) {
                    swfec_hdr_info_t h;
                    if (swfec_auth_and_parse(app.k_mask, app.k_mac, pkt, n, &h) != 0) {
                        app.retired_dec_stats.auth_errors++;
                    } else {
                        auth_peer_t *p = server_get_peer(&app, &src, &h);
                        if (p) {
                            int accepted = 0;
                            deliver_ctx_t dc = {&app, p};
                            (void)swfec_decode_packet(&p->dec, pkt, n, app.now_ms,
                                                      on_delivered, &dc, &p->owd, rx_us, &accepted, NULL);
                            if (accepted) {
                                p->last_seen_ms = app.now_ms;
                                if (h.type != PKT_REPAIR) {
                                    p->peer_addr = src;
                                    p->ip_nbo = src.sin_addr.s_addr;
                                    p->port_nbo = src.sin_port;
                                }
                                if (h.type == PKT_SOURCE || h.type == PKT_OWD_BEACON) {
                                    if (h.mode != p->enc.mode || (h.u8_b >= 1u && h.u8_b <= SWFEC_MAX_W && h.u8_b != p->enc.window_w)) {
                                        swfec_encoder_set_mode(&p->enc, h.mode, (h.u8_b >= 1u && h.u8_b <= SWFEC_MAX_W) ? h.u8_b : p->enc.window_w);
                                    }
                                    if (h.type == PKT_OWD_BEACON) {
                                        swfec_encoder_on_peer_feedback_ex(&p->enc, &p->dec, app.now_ms);
                                    }
                                }
                                if (h.type != PKT_OWD_BEACON && beacon_interval_us > 0ULL) {
                                    maybe_send_beacon(&app, &p->enc, &p->dec, &p->owd, &p->peer_addr,
                                                      &p->last_beacon_us, &p->last_fb_sr, &p->last_fb_lr,
                                                      &p->beacon_seq, rx_us, beacon_interval_us);
                                }
                            }
                        }
                    }
                } else {
                    if (src.sin_addr.s_addr == app.peer_addr.sin_addr.s_addr &&
                        src.sin_port == app.peer_addr.sin_port) {
                        int accepted = 0;
                        deliver_ctx_t dc = {&app, NULL};
                        swfec_hdr_info_t h;
                        memset(&h, 0, sizeof(h));
                        (void)swfec_decode_packet(app.client_dec, pkt, n, app.now_ms,
                                                  on_delivered, &dc, &app.client_owd, rx_us, &accepted, &h);
                        if (accepted) {
                            if (h.type == PKT_OWD_BEACON) {
                                swfec_encoder_on_peer_feedback_ex(app.client_enc, app.client_dec, app.now_ms);
                            } else if (beacon_interval_us > 0ULL) {
                                maybe_send_beacon(&app, app.client_enc, app.client_dec, &app.client_owd, &app.peer_addr,
                                                  &app.client_last_beacon_us, &app.client_last_fb_sr, &app.client_last_fb_lr,
                                                  &beacon_seq, rx_us, beacon_interval_us);
                            }
                        }
                    }
                }
            }
            tx_batch_flush(&app.tx_batch);
        }
    }

cleanup:
    if (app.local_sock != INVALID_SOCK_VAL) sock_close(app.local_sock);
    if (app.tun_sock != INVALID_SOCK_VAL) sock_close(app.tun_sock);
    if (app.stats_sock != INVALID_SOCK_VAL) sock_close(app.stats_sock);
    for (int i = 0; i < MAX_AUTH_PEERS; ++i) {
        if (app.peers[i]) {
            if (app.peers[i]->up_sock != INVALID_SOCK_VAL) sock_close(app.peers[i]->up_sock);
            swfec_secure_zero(app.peers[i], sizeof(*app.peers[i]));
            free(app.peers[i]);
        }
    }
    if (app.client_enc) {
        swfec_secure_zero(app.client_enc, sizeof(*app.client_enc));
        free(app.client_enc);
    }
    if (app.client_dec) {
        swfec_secure_zero(app.client_dec, sizeof(*app.client_dec));
        free(app.client_dec);
    }
    swfec_secure_zero(app.psk_c2s, sizeof(app.psk_c2s));
    swfec_secure_zero(app.psk_s2c, sizeof(app.psk_s2c));
    swfec_secure_zero(app.k_mask, sizeof(app.k_mask));
    swfec_secure_zero(app.k_mac, sizeof(app.k_mac));
#ifdef _WIN32
    if (p_time_end) p_time_end(1u);
    if (winmm_mod) FreeLibrary(winmm_mod);
    if (wsa_started) WSACleanup();
#endif
    return exit_code;
}
