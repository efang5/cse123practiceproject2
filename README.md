# pa2b

## Info

Name: Ethan Fang

PID: A17840169

Email: e1fang@ucsd.edu

## Description and Overview
This router handles raw Ethernet frames and supports ARP (with caching), ICMP,
and IP forwarding using longest prefix match over a static routing table. Each
of the four routers in the multi-router topology runs an identical copy.

### Packet handling (`sr_router.c`)
`sr_handlepacket` checks the ethertype and sends each frame to an ARP
handler or an IP handler.

**ARP**
- **Requests:** The router replies only when the target IP is the IP of the
  interface the request arrived on. The reply carries that interface's MAC
  address.
- **Replies:** The router stores the sender's IP-to-MAC mapping in the ARP
  cache with `sr_arpcache_insert`, which also removes and returns any
  outstanding request for that IP. The router fills in the destination MAC on
  every packet queued on that request, sends them all, and destroys the
  request. Cache entries expire after 15 seconds.

**IP**
- Every IP packet is checked first: it must meet the minimum length, the
  header and total lengths must be consistent, and the header checksum must be
  valid. Bad packets are dropped.
- **Packets addressed to a router interface:**
  - ICMP echo requests with a valid checksum get an echo reply. The reply is
    built from a copy of the request, so the whole data field comes back
    unchanged.
  - TCP or UDP packets get ICMP Port Unreachable (type 3, code 3). This lets
    traceroute to a router's interface complete.
  - All other packets addressed to the router are ignored.
- **Packets for other hosts:**
  1. If the TTL would reach 0, send ICMP Time Exceeded (type 11, code 0).
  2. Look up the destination in the routing table using longest prefix match:
     among the entries where `(dest & mask) == (entry & mask)`, pick the one
     with the longest mask. If no entry matches, send ICMP Net Unreachable
     (type 3, code 0).
  3. Otherwise, decrement the TTL, recompute the checksum, and set the source
     MAC to the outgoing interface's MAC.
  4. Check the ARP cache for the next hop (the route's gateway). On a hit,
     fill in the destination MAC and send immediately. On a miss, queue the
     packet on the ARP request for the next hop. If no request is outstanding
     for that IP, a new one is created and an ARP request is sent right away.
     If one is already outstanding, the packet joins that request's queue.

**ICMP errors**
`sr_send_icmp_error` builds a type 3 or type 11 message for the original
sender. Its payload is the original IP header plus the first 8 bytes of
data. The return route is found with longest prefix match, and the error
then goes through the same ARP cache and queue as any other packet. The
router never sends an ICMP error in response to another ICMP error.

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
All tests were run from the client on the four-router topology.
- Ping: all router interfaces tested and both servers (TTL 63 from sw1,
  TTL 61 from the servers).
- Traceroute to `192.168.2.2`: four hops (192.168.1.1, 192.168.0.1,
  192.168.0.6, 192.168.2.2), matching the expected output.
- Traceroute to a router interface (`192.168.0.1`): completes via Port
  Unreachable.
- Net Unreachable: `client traceroute 172.64.3.10` shows `!N` from 192.168.1.1.
- Host Unreachable: took server2's interface down, then pinged it; received
  Destination Host Unreachable from 192.168.0.10 after the ARP retries.
- HTTP: `client curl http://192.168.2.2` and `http://192.168.3.2` both return
  the server pages.