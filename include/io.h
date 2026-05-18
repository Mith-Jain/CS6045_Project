#ifndef IO_H
#define IO_H
#include "adaptswitch.h"
#include <pcap/pcap.h>

typedef void (*packet_handler_t)(const uint8_t *pkt, size_t pkt_len, void *user_data);
typedef struct as_io as_io_t;

as_io_t *io_open_live(const char *iface, int snaplen, int promisc);
as_io_t *io_open_pcap(const char *filename);
void io_close(as_io_t *io);
uint64_t io_loop(as_io_t *io, packet_handler_t handler, void *user_data, uint64_t max_packets);
bool io_parse_flow_key(const uint8_t *pkt, size_t pkt_len, flow_key_t *key_out);
void io_print_stats(const as_io_t *io);
#endif
