/**********************************************************************
 * file:  sr_router.c
 * date:  Mon Feb 18 12:50:42 PST 2002
 * Contact: casado@stanford.edu
 *
 * Description:
 *
 * This file contains all the functions that interact directly
 * with the routing table, as well as the main entry method
 * for routing.
 *
 **********************************************************************/

#include <stdio.h>
#include <assert.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "sr_if.h"
#include "sr_rt.h"
#include "sr_router.h"
#include "sr_protocol.h"
#include "sr_arpcache.h"
#include "sr_utils.h"

/*---------------------------------------------------------------------
 * Method: sr_init(void)
 * Scope:  Global
 *
 * Initialize the routing subsystem
 *
 *---------------------------------------------------------------------*/

void sr_init(struct sr_instance* sr)
{
    /* REQUIRES */
    assert(sr);

    /* Initialize cache and cache cleanup thread */
    sr_arpcache_init(&(sr->cache));

    pthread_attr_init(&(sr->attr));
    pthread_attr_setdetachstate(&(sr->attr), PTHREAD_CREATE_JOINABLE);
    pthread_attr_setscope(&(sr->attr), PTHREAD_SCOPE_SYSTEM);
    pthread_attr_setscope(&(sr->attr), PTHREAD_SCOPE_SYSTEM);
    pthread_t thread;

    pthread_create(&thread, &(sr->attr), sr_arpcache_timeout, sr);
    
    /* Add initialization code here! */

} /* -- sr_init -- */

/*---------------------------------------------------------------------
 * Helpers
 *---------------------------------------------------------------------*/

/* Longest prefix match: among entries whose network matches dst,
   return the one with the longest (largest) mask. */
static struct sr_rt *rt_lookup_lpm(struct sr_instance *sr, uint32_t dst)
{
  struct sr_rt *rt, *best = NULL;
  uint32_t best_mask = 0;

  for (rt = sr->routing_table; rt != NULL; rt = rt->next) {
    uint32_t mask = rt->mask.s_addr;
    if ((dst & mask) == (rt->dest.s_addr & mask)) {
      if (best == NULL || ntohl(mask) > best_mask) {
        best = rt;
        best_mask = ntohl(mask);
      }
    }
  }
  return best;
}

/* Return the router interface that owns this IP (network order), or NULL */
static struct sr_if *iface_with_ip(struct sr_instance *sr, uint32_t ip)
{
  struct sr_if *ifp;
  for (ifp = sr->if_list; ifp != NULL; ifp = ifp->next) {
    if (ifp->ip == ip) return ifp;
  }
  return NULL;
}

/* Broadcast "who has target_ip?" out iface_name. */
void sr_send_arp_request(struct sr_instance *sr, uint32_t target_ip,
                         const char *iface_name)
{
  unsigned int out_len;
  uint8_t *buf;
  sr_ethernet_hdr_t *eth;
  sr_arp_hdr_t *req;
  struct sr_if *iface = sr_get_interface(sr, iface_name);
  if (!iface) return;

  out_len = sizeof(sr_ethernet_hdr_t) + sizeof(sr_arp_hdr_t);
  buf = (uint8_t *)malloc(out_len);
  if (!buf) return;
  eth = (sr_ethernet_hdr_t *)buf;
  req = (sr_arp_hdr_t *)(buf + sizeof(sr_ethernet_hdr_t));

  memset(eth->ether_dhost, 0xff, ETHER_ADDR_LEN);        /* broadcast */
  memcpy(eth->ether_shost, iface->addr, ETHER_ADDR_LEN);
  eth->ether_type = htons(ethertype_arp);

  req->ar_hrd = htons(arp_hrd_ethernet);
  req->ar_pro = htons(ethertype_ip);
  req->ar_hln = ETHER_ADDR_LEN;
  req->ar_pln = 4;
  req->ar_op  = htons(arp_op_request);
  memcpy(req->ar_sha, iface->addr, ETHER_ADDR_LEN);
  req->ar_sip = iface->ip;
  memset(req->ar_tha, 0x00, ETHER_ADDR_LEN);              /* unknown */
  req->ar_tip = target_ip;

  sr_send_packet(sr, buf, out_len, (char *)iface_name);
  free(buf);
}

/* Put a fully built frame (dest MAC still unknown) on the ARP queue
   for rt's next hop. Sends an ARP request if none is outstanding.
   queuereq copies the frame, so the caller still frees its buffer. */
static void queue_for_next_hop(struct sr_instance *sr, uint8_t *frame,
                               unsigned int len, struct sr_rt *rt)
{
  struct sr_arpreq *req;
  struct sr_arpentry *entry;

  /* Cache hit: we already know the next hop's MAC, send now */
  entry = sr_arpcache_lookup(&(sr->cache), rt->gw.s_addr);
  if (entry) {
    sr_ethernet_hdr_t *eth = (sr_ethernet_hdr_t *)frame;
    memcpy(eth->ether_dhost, entry->mac, ETHER_ADDR_LEN);
    sr_send_packet(sr, frame, len, rt->interface);
    free(entry);
    return;
  }

  /* Cache miss: existing code below stays exactly the same */
  pthread_mutex_lock(&(sr->cache.lock));
  req = sr_arpcache_queuereq(&(sr->cache), rt->gw.s_addr,
                             frame, len, rt->interface);
  if (req && req->times_sent == 0) {
    /* New request: ask right away instead of waiting for the sweep */
    sr_send_arp_request(sr, rt->gw.s_addr, rt->interface);
    req->sent = time(NULL);
    req->times_sent = 1;
  }
  pthread_mutex_unlock(&(sr->cache.lock));
}

/* Send an ICMP error (type 3 or 11) back to the source of orig_frame.
   orig_frame is a full Ethernet frame containing the offending IP packet.
   Not static: sr_arpcache.c calls this for host unreachable. */
void sr_send_icmp_error(struct sr_instance *sr, uint8_t *orig_frame,
                        uint8_t type, uint8_t code)
{
  sr_ip_hdr_t *oip;
  unsigned int ohl, olen, copy_len, out_len;
  struct sr_rt *rt;
  struct sr_if *out_if;
  uint8_t *buf;
  sr_ethernet_hdr_t *eth;
  sr_ip_hdr_t *ip;
  sr_icmp_t3_hdr_t *icmp;

  oip  = (sr_ip_hdr_t *)(orig_frame + sizeof(sr_ethernet_hdr_t));
  ohl  = oip->ip_hl * 4;
  olen = ntohs(oip->ip_len);

  /* Never send an ICMP error about an ICMP error (only echo is OK) */
  if (oip->ip_p == ip_protocol_icmp && olen >= ohl + sizeof(sr_icmp_hdr_t)) {
    sr_icmp_hdr_t *oicmp = (sr_icmp_hdr_t *)((uint8_t *)oip + ohl);
    if (oicmp->icmp_type != 8 && oicmp->icmp_type != 0) return;
  }

  /* How do we get back to the original sender? */
  rt = rt_lookup_lpm(sr, oip->ip_src);
  if (!rt) return;
  out_if = sr_get_interface(sr, rt->interface);
  if (!out_if) return;

  out_len = sizeof(sr_ethernet_hdr_t) + sizeof(sr_ip_hdr_t)
          + sizeof(sr_icmp_t3_hdr_t);
  buf = (uint8_t *)calloc(1, out_len);
  if (!buf) return;
  eth  = (sr_ethernet_hdr_t *)buf;
  ip   = (sr_ip_hdr_t *)(buf + sizeof(sr_ethernet_hdr_t));
  icmp = (sr_icmp_t3_hdr_t *)((uint8_t *)ip + sizeof(sr_ip_hdr_t));

  /* Ethernet: dest MAC filled in when the ARP reply arrives */
  memcpy(eth->ether_shost, out_if->addr, ETHER_ADDR_LEN);
  eth->ether_type = htons(ethertype_ip);

  /* New IP header from the router to the original sender */
  ip->ip_v   = 4;
  ip->ip_hl  = 5;
  ip->ip_tos = 0;
  ip->ip_len = htons(sizeof(sr_ip_hdr_t) + sizeof(sr_icmp_t3_hdr_t));
  ip->ip_id  = 0;
  ip->ip_off = 0;
  ip->ip_ttl = 64;
  ip->ip_p   = ip_protocol_icmp;
  ip->ip_src = out_if->ip;
  ip->ip_dst = oip->ip_src;
  ip->ip_sum = 0;
  ip->ip_sum = cksum(ip, sizeof(sr_ip_hdr_t));

  /* ICMP: type/code + original IP header and first 8 bytes of payload */
  icmp->icmp_type = type;
  icmp->icmp_code = code;
  icmp->unused    = 0;
  icmp->next_mtu  = 0;
  copy_len = (olen < ICMP_DATA_SIZE) ? olen : ICMP_DATA_SIZE;
  memcpy(icmp->data, oip, copy_len);
  icmp->icmp_sum = 0;
  icmp->icmp_sum = cksum(icmp, sizeof(sr_icmp_t3_hdr_t));

  queue_for_next_hop(sr, buf, out_len, rt);
  free(buf);
}

/*---------------------------------------------------------------------
 * ARP
 *---------------------------------------------------------------------*/
static void handle_arp(struct sr_instance *sr, uint8_t *packet,
                       unsigned int len, char *interface)
{
  sr_arp_hdr_t *arp;
  struct sr_if *iface;

  /* Frame must hold an Ethernet header plus an ARP header */
  if (len < sizeof(sr_ethernet_hdr_t) + sizeof(sr_arp_hdr_t)) return;

  arp = (sr_arp_hdr_t *)(packet + sizeof(sr_ethernet_hdr_t));
  iface = sr_get_interface(sr, interface);
  if (!iface) return;

  if (ntohs(arp->ar_op) == arp_op_request) {
    unsigned int out_len;
    uint8_t *buf;
    sr_ethernet_hdr_t *eth;
    sr_arp_hdr_t *rep;

    /* Only answer if they're asking for THIS interface's IP */
    if (arp->ar_tip != iface->ip) return;

    out_len = sizeof(sr_ethernet_hdr_t) + sizeof(sr_arp_hdr_t);
    buf = (uint8_t *)malloc(out_len);
    if (!buf) return;
    eth = (sr_ethernet_hdr_t *)buf;
    rep = (sr_arp_hdr_t *)(buf + sizeof(sr_ethernet_hdr_t));

    /* Ethernet: send straight back to whoever asked */
    memcpy(eth->ether_dhost, arp->ar_sha, ETHER_ADDR_LEN);
    memcpy(eth->ether_shost, iface->addr, ETHER_ADDR_LEN);
    eth->ether_type = htons(ethertype_arp);

    /* ARP reply: "I'm iface->ip, my MAC is iface->addr" */
    rep->ar_hrd = htons(arp_hrd_ethernet);
    rep->ar_pro = htons(ethertype_ip);
    rep->ar_hln = ETHER_ADDR_LEN;
    rep->ar_pln = 4;
    rep->ar_op  = htons(arp_op_reply);
    memcpy(rep->ar_sha, iface->addr, ETHER_ADDR_LEN);
    rep->ar_sip = iface->ip;
    memcpy(rep->ar_tha, arp->ar_sha, ETHER_ADDR_LEN);
    rep->ar_tip = arp->ar_sip;

    sr_send_packet(sr, buf, out_len, interface);
    free(buf);   /* sr_send_packet doesn't free it for us */
  }
  else if (ntohs(arp->ar_op) == arp_op_reply) {
    struct sr_arpreq *req;
    struct sr_packet *p;

    pthread_mutex_lock(&(sr->cache.lock));

    /* Save IP->MAC in the cache. If packets were waiting on this IP,
       insert unlinks that request from the queue and returns it. */
    req = sr_arpcache_insert(&(sr->cache), arp->ar_sha, arp->ar_sip);

    if (req) {
      for (p = req->packets; p != NULL; p = p->next) {
        sr_ethernet_hdr_t *e = (sr_ethernet_hdr_t *)p->buf;
        memcpy(e->ether_dhost, arp->ar_sha, ETHER_ADDR_LEN);
        sr_send_packet(sr, p->buf, p->len, p->iface);
      }
      sr_arpreq_destroy(&(sr->cache), req);   /* frees queued packets */
    }

    pthread_mutex_unlock(&(sr->cache.lock));
  }
}

/*---------------------------------------------------------------------
 * ICMP echo reply
 *---------------------------------------------------------------------*/
static void send_echo_reply(struct sr_instance *sr, uint8_t *packet,
                            unsigned int ip_total_len, char *interface)
{
  unsigned int out_len, hl;
  uint8_t *buf;
  sr_ethernet_hdr_t *eth;
  sr_ip_hdr_t *ip;
  sr_icmp_hdr_t *icmp;
  struct sr_if *iface;
  uint32_t tmp_ip;

  iface = sr_get_interface(sr, interface);
  if (!iface) return;

  /* Copy the whole request, then turn it around in place.
     This keeps the full echo data field exactly as it came in. */
  out_len = sizeof(sr_ethernet_hdr_t) + ip_total_len;
  buf = (uint8_t *)malloc(out_len);
  if (!buf) return;
  memcpy(buf, packet, out_len);

  eth  = (sr_ethernet_hdr_t *)buf;
  ip   = (sr_ip_hdr_t *)(buf + sizeof(sr_ethernet_hdr_t));
  hl   = ip->ip_hl * 4;
  icmp = (sr_icmp_hdr_t *)((uint8_t *)ip + hl);

  /* Ethernet: back to the sender, from our interface */
  memcpy(eth->ether_dhost, eth->ether_shost, ETHER_ADDR_LEN);
  memcpy(eth->ether_shost, iface->addr, ETHER_ADDR_LEN);

  /* IP: swap source and destination, fresh TTL, new checksum */
  tmp_ip     = ip->ip_src;
  ip->ip_src = ip->ip_dst;   /* the router IP they pinged */
  ip->ip_dst = tmp_ip;
  ip->ip_ttl = 64;
  ip->ip_sum = 0;
  ip->ip_sum = cksum(ip, hl);

  /* ICMP: type 0 (echo reply), checksum over header + data */
  icmp->icmp_type = 0;
  icmp->icmp_code = 0;
  icmp->icmp_sum  = 0;
  icmp->icmp_sum  = cksum(icmp, ip_total_len - hl);

  sr_send_packet(sr, buf, out_len, interface);
  free(buf);
}

/*---------------------------------------------------------------------
 * IP
 *---------------------------------------------------------------------*/
static void handle_ip(struct sr_instance *sr, uint8_t *packet,
                      unsigned int len, char *interface)
{
  sr_ip_hdr_t *ip;
  unsigned int hl, ip_total_len;
  uint16_t saved_sum, computed_sum;

  /* --- Sanity checks --- */
  if (len < sizeof(sr_ethernet_hdr_t) + sizeof(sr_ip_hdr_t)) return;
  ip = (sr_ip_hdr_t *)(packet + sizeof(sr_ethernet_hdr_t));

  hl = ip->ip_hl * 4;
  if (hl < sizeof(sr_ip_hdr_t)) return;
  ip_total_len = ntohs(ip->ip_len);
  if (ip_total_len < hl) return;
  if (len < sizeof(sr_ethernet_hdr_t) + ip_total_len) return;

  /* IP checksum covers the header only */
  saved_sum  = ip->ip_sum;
  ip->ip_sum = 0;
  computed_sum = cksum(ip, hl);
  ip->ip_sum = saved_sum;          /* restore: we don't own this buffer */
  if (computed_sum != saved_sum) return;

  /* --- Is it for us? --- */
  if (iface_with_ip(sr, ip->ip_dst) != NULL) {
    if (ip->ip_p == ip_protocol_icmp) {
      sr_icmp_hdr_t *icmp;
      unsigned int icmp_len = ip_total_len - hl;
      if (icmp_len < sizeof(sr_icmp_hdr_t)) return;
      icmp = (sr_icmp_hdr_t *)((uint8_t *)ip + hl);

      /* ICMP checksum covers header + data */
      saved_sum = icmp->icmp_sum;
      icmp->icmp_sum = 0;
      computed_sum = cksum(icmp, icmp_len);
      icmp->icmp_sum = saved_sum;
      if (computed_sum != saved_sum) return;

      if (icmp->icmp_type == 8 && icmp->icmp_code == 0) {
        send_echo_reply(sr, packet, ip_total_len, interface);
      }
    }
    else if (ip->ip_p == 6 || ip->ip_p == 17) {   /* TCP or UDP */
      sr_send_icmp_error(sr, packet, 3, 3);       /* port unreachable */
    }
    return;   /* anything else addressed to the router is ignored */
  }

  /* --- Not for us: forward it --- */
  {
    struct sr_rt *rt;
    struct sr_if *out_if;
    uint8_t *copy;
    unsigned int out_len;
    sr_ethernet_hdr_t *eth;
    sr_ip_hdr_t *cip;

    if (ip->ip_ttl <= 1) {
      sr_send_icmp_error(sr, packet, 11, 0);   /* time exceeded */
      return;
    }

    rt = rt_lookup_lpm(sr, ip->ip_dst);
    if (!rt) {
      sr_send_icmp_error(sr, packet, 3, 0);    /* net unreachable */
      return;
    }
    out_if = sr_get_interface(sr, rt->interface);
    if (!out_if) return;

    /* Work on a copy; the incoming buffer is only lent to us */
    out_len = sizeof(sr_ethernet_hdr_t) + ip_total_len;
    copy = (uint8_t *)malloc(out_len);
    if (!copy) return;
    memcpy(copy, packet, out_len);
    eth = (sr_ethernet_hdr_t *)copy;
    cip = (sr_ip_hdr_t *)(copy + sizeof(sr_ethernet_hdr_t));

    cip->ip_ttl--;
    cip->ip_sum = 0;
    cip->ip_sum = cksum(cip, hl);

    /* Source MAC is known now; destination MAC is filled on ARP reply */
    memcpy(eth->ether_shost, out_if->addr, ETHER_ADDR_LEN);

    queue_for_next_hop(sr, copy, out_len, rt);
    free(copy);   /* queuereq made its own copy */
  }
}

/*---------------------------------------------------------------------
 * Method: sr_handlepacket(uint8_t* p,char* interface)
 * Scope:  Global
 *
 * This method is called each time the router receives a packet on the
 * interface.  The packet buffer, the packet length and the receiving
 * interface are passed in as parameters. The packet is complete with
 * ethernet headers.
 *
 * Note: Both the packet buffer and the character's memory are handled
 * by sr_vns_comm.c that means do NOT delete either.  Make a copy of the
 * packet instead if you intend to keep it around beyond the scope of
 * the method call.
 *
 *---------------------------------------------------------------------*/

void sr_handlepacket(struct sr_instance* sr,
        uint8_t * packet/* lent */,
        unsigned int len,
        char* interface/* lent */)
{
  uint16_t type;

  /* REQUIRES */
  assert(sr);
  assert(packet);
  assert(interface);

  printf("*** -> Received packet of length %d \n",len);

  if (len < sizeof(sr_ethernet_hdr_t)) return;

  type = ethertype(packet);
  if (type == ethertype_arp) {
    handle_arp(sr, packet, len, interface);
  } else if (type == ethertype_ip) {
    handle_ip(sr, packet, len, interface);
  }

}/* end sr_ForwardPacket */