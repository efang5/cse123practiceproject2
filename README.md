# pa2a-starter

## Info

Name: Ethan Fang

PID: A17840169

Email: e1fang@ucsd.edu

## Description and Overview
This router handles raw Ethernet frames and supports ARP, ICMP, and IP
forwarding over a static routing table.

### Packet handling (`sr_router.c`)
`sr_handlepacket` checks the ethertype and sends each frame to an ARP
handler or an IP handler.

**ARP**
- **Requests:** The router replies only when the target IP is the IP of the
  interface the request arrived on. The reply carries that interface's MAC
  address.
- **Replies:** The router finds the outstanding request for the sender's IP,
  fills in the destination MAC on every packet queued for it, sends them all,
  and destroys the request. ARP replies are never cached.

**IP**
- Every IP packet is checked first: it must meet the minimum length, the
  header and total lengths must be consistent, and the header checksum must be
  valid. Bad packets are dropped.
- **Packets addressed to a router interface:** ICMP echo requests with a valid
  checksum get an echo reply. The reply is built from a copy of the request,
  so the whole data field comes back unchanged. All other packets addressed
  to the router are ignored.
- **Packets for other hosts:**
  1. If the TTL would reach 0, send ICMP Time Exceeded (type 11, code 0).
  2. Look up the destination in the routing table by exact match. If there is
     no entry, send ICMP Net Unreachable (type 3, code 0).
  3. Otherwise, decrement the TTL, recompute the checksum, set the source MAC
     to the outgoing interface's MAC, and queue the packet on the ARP request
     for the next hop. If no request is outstanding for that IP, a new one is
     created and an ARP request is sent right away. If one is already
     outstanding, the packet joins that request's queue.

**ICMP errors**
`sr_send_icmp_error` builds a type 3 or type 11 message for the original
sender. Its payload is the original IP header plus the first 8 bytes of
data. The error is routed back through the same ARP queue as any other
packet, so it follows the no-caching rule. The router never sends an ICMP
error in response to another ICMP error.

### ARP retries (`sr_arpcache.c`)
`sr_arpcache_sweepreqs` runs once per second on its own thread. For each
request that hasn't been sent in the last second:
- If it has been sent 5 times, send ICMP Host Unreachable (type 3, code 1) to
  the sender of every queued packet, then destroy the request.
- Otherwise, broadcast the ARP request again and increment its send count.

Because this runs on a timer, the timeout fires even when no new packets
arrive.

### Other changes
- Added packed `sr_icmp_hdr_t` and `sr_icmp_t3_hdr_t` structs to
  `sr_protocol.h`.
- Added prototypes for `sr_send_arp_request` and `sr_send_icmp_error` to
  `sr_router.h` so `sr_arpcache.c` can use them.
- The ARP request list is shared with the sweep thread, so all access to it
  happens while holding the cache's recursive mutex.

### Testing
- Pinged all three router interfaces and both servers from the client,
  including a 1000-byte payload.
- Time Exceeded: `client ping --ttl=1 server2`
- Net Unreachable: `client ping 8.8.8.8`
- Host Unreachable: took server2's interface down, then pinged it
- All provided tests in `tests/` pass.