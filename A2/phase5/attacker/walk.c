/* NSEC zone-walker. Queries an authoritative server for <name> NSEC over
 * libpcap (raw inject + capture) and follows the NSEC next-name chain to
 * recover every name in the zone. Blocked by NSEC3 (hashed denial). */
#include <arpa/inet.h>
#include <net/if.h>
#include <net/if_arp.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/udp.h>
#include <pcap.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <time.h>
#include <unistd.h>

#define ETH_HLEN 14
#define IFACE "eth0"

static unsigned char own_mac[6], gw_mac[6];
static uint32_t own_ip;

static int if_info(void) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return -1;
    struct ifreq ifr;
    memset(&ifr, 0, sizeof ifr);
    strncpy(ifr.ifr_name, IFACE, IFNAMSIZ - 1);
    if (ioctl(fd, SIOCGIFHWADDR, &ifr) < 0) { close(fd); return -1; }
    memcpy(own_mac, ifr.ifr_hwaddr.sa_data, 6);
    if (ioctl(fd, SIOCGIFADDR, &ifr) < 0) { close(fd); return -1; }
    own_ip = ((struct sockaddr_in*)&ifr.ifr_addr)->sin_addr.s_addr;
    close(fd);
    return 0;
}

static int arp_mac(const char* ip, unsigned char mac[6]) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return -1;
    struct sockaddr_in dst;
    memset(&dst, 0, sizeof dst);
    dst.sin_family = AF_INET;
    dst.sin_port = htons(9);
    inet_pton(AF_INET, ip, &dst.sin_addr);
    sendto(fd, "", 1, 0, (struct sockaddr*)&dst, sizeof dst);
    for (int i = 0; i < 50; i++) {
        struct arpreq ar;
        memset(&ar, 0, sizeof ar);
        struct sockaddr_in* pa = (struct sockaddr_in*)&ar.arp_pa;
        pa->sin_family = AF_INET;
        inet_pton(AF_INET, ip, &pa->sin_addr);
        strncpy(ar.arp_dev, IFACE, sizeof ar.arp_dev - 1);
        if (ioctl(fd, SIOCGARP, &ar) == 0 && (ar.arp_flags & ATF_COM)) {
            memcpy(mac, ar.arp_ha.sa_data, 6);
            close(fd);
            return 0;
        }
        usleep(100000);
    }
    close(fd);
    return -1;
}

static void ip_cksum(struct iphdr* ip) {
    ip->check = 0;
    uint32_t s = 0;
    uint16_t* w = (uint16_t*)ip;
    for (int n = ip->ihl * 2; n > 0; n--) s += *w++;
    while (s >> 16) s = (s & 0xffff) + (s >> 16);
    ip->check = (uint16_t)~s;
}

static void udp_cksum(struct iphdr* ip, struct udphdr* udp) {
    unsigned int ulen = ntohs(udp->len);
    udp->check = 0;
    uint32_t s = 0;
    s += (ip->saddr & 0xffff) + (ip->saddr >> 16);
    s += (ip->daddr & 0xffff) + (ip->daddr >> 16);
    s += htons(IPPROTO_UDP) + htons(ulen);
    uint16_t* w = (uint16_t*)udp;
    unsigned int n = ulen;
    while (n > 1) { s += *w++; n -= 2; }
    if (n == 1) s += *(uint8_t*)w;
    while (s >> 16) s = (s & 0xffff) + (s >> 16);
    udp->check = (uint16_t)~s;
    if (udp->check == 0) udp->check = 0xffff;
}

/* "mail.example.com" -> length-prefixed labels; returns bytes written. */
static int encode_name(unsigned char* out, const char* name) {
    int w = 0, start = 0, i = 0;
    for (;; i++) {
        if (name[i] == '.' || name[i] == 0) {
            int len = i - start;
            if (len > 0) {
                out[w++] = len;
                memcpy(out + w, name + start, len);
                w += len;
            }
            start = i + 1;
            if (name[i] == 0) break;
        }
    }
    out[w++] = 0;
    return w;
}

/* decode a (possibly compressed) name at msg+off into out; returns the offset
 * just past the name in the wire (following only the first pointer). */
static int decode_name(const unsigned char* msg, int off, char* out) {
    int o = 0, after = -1;
    for (;;) {
        unsigned int len = msg[off];
        if (len == 0) { off++; break; }
        if ((len & 0xc0) == 0xc0) {
            int ptr = ((len & 0x3f) << 8) | msg[off + 1];
            if (after < 0) after = off + 2;
            off = ptr;
            continue;
        }
        off++;
        for (unsigned int i = 0; i < len; i++) out[o++] = msg[off++];
        out[o++] = '.';
    }
    if (o == 0) out[o++] = '.';
    out[o] = 0;
    return after < 0 ? off : after;
}

/* send <name> NSEC to server, capture the reply, return next owner name in
 * `next` (empty if no NSEC in the answer). Returns 0 on success. */
static int query_nsec(pcap_t* h, uint32_t server, const char* name,
                      char* next) {
    unsigned char buf[1500];
    struct iphdr* ip = (struct iphdr*)(buf + ETH_HLEN);
    struct udphdr* udp = (struct udphdr*)(buf + ETH_HLEN + 20);
    unsigned char* dns = (unsigned char*)udp + 8;

    memcpy(buf, gw_mac, 6);
    memcpy(buf + 6, own_mac, 6);
    buf[12] = 0x08; buf[13] = 0x00;

    uint16_t id = rand() & 0xffff;
    uint16_t sport = 20000 + (rand() % 20000);
    dns[0] = id >> 8; dns[1] = id & 0xff;
    dns[2] = 0; dns[3] = 0;          /* flags: plain query */
    dns[4] = 0; dns[5] = 1;          /* QDCOUNT = 1 */
    dns[6] = dns[7] = dns[8] = dns[9] = dns[10] = dns[11] = 0;
    int qn = encode_name(dns + 12, name);
    unsigned char* q = dns + 12 + qn;
    q[0] = 0; q[1] = 47;             /* QTYPE = NSEC */
    q[2] = 0; q[3] = 1;              /* QCLASS = IN */
    int dns_len = 12 + qn + 4;

    udp->source = htons(sport);
    udp->dest = htons(53);
    udp->len = htons(8 + dns_len);
    ip->ihl = 5; ip->version = 4; ip->tos = 0;
    ip->tot_len = htons(20 + 8 + dns_len);
    ip->id = htons(rand() & 0xffff);
    ip->frag_off = 0; ip->ttl = 64; ip->protocol = IPPROTO_UDP;
    ip->saddr = own_ip; ip->daddr = server;
    ip_cksum(ip);
    udp_cksum(ip, udp);
    int flen = ETH_HLEN + 20 + 8 + dns_len;

    for (int try = 0; try < 5; try++) {
        if (pcap_inject(h, buf, flen) != flen) return -1;
        for (int k = 0; k < 20; k++) {
            struct pcap_pkthdr* hdr;
            const u_char* pkt;
            int r = pcap_next_ex(h, &hdr, &pkt);
            if (r <= 0) continue;
            const unsigned char* rip = pkt + ETH_HLEN;
            int rihl = (rip[0] & 0x0f) * 4;
            const unsigned char* rudp = rip + rihl;
            if (rip[9] != IPPROTO_UDP) continue;
            if ((rudp[0] << 8 | rudp[1]) != 53) continue;      /* src port */
            const unsigned char* m = rudp + 8;                 /* dns */
            if ((m[0] << 8 | m[1]) != id) continue;            /* our id */
            int an = (m[6] << 8) | m[7];
            char tmp[256];
            int off = decode_name(m, 12, tmp);
            off += 4;                                          /* qtype/class */
            for (int i = 0; i < an; i++) {
                off = decode_name(m, off, tmp);
                int type = (m[off] << 8) | m[off + 1];
                int rdlen = (m[off + 8] << 8) | m[off + 9];
                int rdata = off + 10;
                if (type == 47) {                              /* NSEC */
                    decode_name(m, rdata, next);
                    return 0;
                }
                off = rdata + rdlen;
            }
            next[0] = 0;                                        /* no NSEC */
            return 0;
        }
    }
    return -1;
}

int main(int argc, char** argv) {
    if (argc < 3) {
        fprintf(stderr, "usage: %s <zone> <server-ip>\n", argv[0]);
        return 1;
    }
    const char* zone = argv[1];
    uint32_t server;
    inet_pton(AF_INET, argv[2], &server);
    srand(time(NULL) ^ getpid());

    if (if_info() != 0) { fprintf(stderr, "if_info failed\n"); return 1; }
    if (arp_mac("172.16.2.3", gw_mac) != 0) {
        fprintf(stderr, "arp_mac(gateway) failed\n");
        return 1;
    }

    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_t* h = pcap_open_live(IFACE, 65535, 1, 100, errbuf);
    if (!h) { fprintf(stderr, "open: %s\n", errbuf); return 1; }

    char cur[256], next[256];
    snprintf(cur, sizeof cur, "%s.", zone);
    printf("walking %s via NSEC at %s\n", zone, argv[2]);
    printf("  %s\n", cur);
    for (int i = 0; i < 100; i++) {
        if (query_nsec(h, server, cur, next) != 0) {
            printf("  (no response)\n");
            break;
        }
        if (next[0] == 0) {
            printf("  (no NSEC in answer - walk blocked)\n");
            break;
        }
        if (strcasecmp(next, cur) == 0) break;
        char apex[256];
        snprintf(apex, sizeof apex, "%s.", zone);
        if (strcasecmp(next, apex) == 0) break;                /* wrapped */
        printf("  %s\n", next);
        strcpy(cur, next);
    }
    pcap_close(h);
    return 0;
}
