#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <net/ethernet.h>

#include "io.h"

struct as_io
{
    pcap_t *handle;
    bool is_live;
    char source[256];
};

as_io_t *io_open_live(const char *iface, int snaplen, int promisc)
{
    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_t *h = pcap_open_live(iface, snaplen, promisc, 1000, errbuf);
    if (!h)
    {
        fprintf(stderr, "io_open_live(%s): %s\n", iface, errbuf);
        return NULL;
    }

    as_io_t *io = calloc(1, sizeof(*io));
    io->handle = h;
    io->is_live = true;
    snprintf(io->source, sizeof(io->source), "%s", iface);
    return io;
}

as_io_t *io_open_pcap(const char *filename)
{
    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_t *h = pcap_open_offline(filename, errbuf);
    if (!h)
    {
        fprintf(stderr, "io_open_pcap(%s): %s\n", filename, errbuf);
        return NULL;
    }

    as_io_t *io = calloc(1, sizeof(*io));
    io->handle = h;
    io->is_live = false;
    snprintf(io->source, sizeof(io->source), "%s", filename);
    return io;
}

void io_close(as_io_t *io)
{
    if (!io)
        return;
    pcap_close(io->handle);
    free(io);
}

// 5-tuple from ethernet frame
bool io_parse_flow_key(const uint8_t *pkt, size_t pkt_len, flow_key_t *key_out)
{
    if (pkt_len < sizeof(struct ether_header))
        return false;

    const struct ether_header *eth = (const struct ether_header *)pkt;
    if (ntohs(eth->ether_type) != ETHERTYPE_IP)
        return false;

    size_t ip_offset = sizeof(struct ether_header);
    if (pkt_len < ip_offset + sizeof(struct ip))
        return false;

    const struct ip *iph = (const struct ip *)(pkt + ip_offset);
    size_t ip_hlen = iph->ip_hl * 4;

    memset(key_out, 0, sizeof(*key_out));
    key_out->src_ip = iph->ip_src.s_addr;
    key_out->dst_ip = iph->ip_dst.s_addr;
    key_out->proto = iph->ip_p;

    size_t l4_offset = ip_offset + ip_hlen;

    if (iph->ip_p == IPPROTO_TCP)
    {
        if (pkt_len < l4_offset + sizeof(struct tcphdr))
            return false;
        const struct tcphdr *th = (const struct tcphdr *)(pkt + l4_offset);
        key_out->src_port = th->th_sport;
        key_out->dst_port = th->th_dport;
    }
    else if (iph->ip_p == IPPROTO_UDP)
    {
        if (pkt_len < l4_offset + sizeof(struct udphdr))
            return false;
        const struct udphdr *uh = (const struct udphdr *)(pkt + l4_offset);
        key_out->src_port = uh->uh_sport;
        key_out->dst_port = uh->uh_dport;
    }

    return true;
}

typedef struct
{
    packet_handler_t handler;
    void *user_data;
    uint64_t max_packets;
    uint64_t count;
} loop_ctx_t;

static void pcap_callback(u_char *user,const struct pcap_pkthdr *hdr,const u_char *pkt)
{
    loop_ctx_t *ctx = (loop_ctx_t *)user;
    ctx->handler(pkt, hdr->caplen, ctx->user_data);
    ctx->count++;
}

// pcap processing loop
uint64_t io_loop(as_io_t *io, packet_handler_t handler, void *user_data, uint64_t max_packets)
{
    loop_ctx_t ctx = {
        .handler = handler,
        .user_data = user_data,
        .max_packets = max_packets,
        .count = 0,
    };

    int limit = (max_packets == 0) ? -1 : (int)max_packets;
    pcap_loop(io->handle, limit, pcap_callback, (u_char *)&ctx);
    return ctx.count;
}

void io_print_stats(const as_io_t *io)
{
    struct pcap_stat ps;
    if (!io->is_live)
    {
        printf("IO source: %s (offline replay)\n", io->source);
        return;
    }
    if (pcap_stats(io->handle, &ps) == 0)
    {
        printf("IO source  : %s (live)\n", io->source);
        printf("  received : %u\n", ps.ps_recv);
        printf("  dropped  : %u (kernel)\n", ps.ps_drop);
        printf("  ifdrop   : %u (interface)\n", ps.ps_ifdrop);
    }
}
