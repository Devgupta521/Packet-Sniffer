from scapy.all import IP, UDP, sr

def trace_route(destination, max_hops=20, timeout=2):
    """Run a conventional UDP traceroute and return (ttl, responding_ip, rtt_ms)."""
    if not destination.strip():
        raise ValueError("Enter a destination hostname or IP address.")
    answers, _ = sr(
        IP(dst=destination, ttl=(1, max_hops)) / UDP(dport=33434),
        timeout=timeout, verbose=False, retry=0
    )
    hops = []
    seen = set()
    for sent, received in answers:
        ttl = int(sent.ttl)
        addr = received.src
        if ttl not in seen:
            hops.append((ttl, addr, round((received.time - sent.sent_time) * 1000, 2)))
            seen.add(ttl)
    return sorted(hops, key=lambda x: x[0])
