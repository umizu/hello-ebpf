#include <bcc/proto.h>
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>

int tcpconnect(void *ctx) {
  bpf_trace_printk("[tcpconnect]\n");
  return 0;
}

int socket_filter(struct __sk_buff *skb) {
  unsigned char *cursor = 0;

  struct ethernet_t *ethernet = cursor_advance(cursor, sizeof(*ethernet));
  // look for ipv4 packets
  if (ethernet->type != 0x0800) {
    return 0;
  }

  struct ip_t *ip = cursor_advance(cursor, sizeof(*ip));

  // copy incoming icmp packet to userspace; ignore anything else
  if (ip->nextp == 0x01 && skb->pkt_type == 0) {
    bpf_trace_printk("[socket_filter] recv: ICMP packet");
    return -1;
  }
  return 0;
}
