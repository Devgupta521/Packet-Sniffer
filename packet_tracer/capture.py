import threading
from datetime import datetime
from scapy.all import sniff, get_if_list

class CaptureWorker:
    """Small capture controller. The callback receives decoded packet metadata."""
    def __init__(self, iface, bpf_filter, on_packet, on_error, on_stopped):
        self.iface = iface
        self.bpf_filter = bpf_filter.strip() or None
        self.on_packet = on_packet
        self.on_error = on_error
        self.on_stopped = on_stopped
        self._stop = threading.Event()
        self._thread = None

    @staticmethod
    def interfaces():
        try:
            return get_if_list()
        except Exception:
            return []

    def start(self):
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def stop(self):
        self._stop.set()

    def _run(self):
        try:
            while not self._stop.is_set():
                sniff(
                    iface=self.iface or None,
                    filter=self.bpf_filter,
                    prn=self._handle_packet,
                    store=False,
                    timeout=1
                )
        except Exception as exc:
            self.on_error(str(exc))
        finally:
            self.on_stopped()

    def _handle_packet(self, packet):
        if self._stop.is_set():
            return
        try:
            from scapy.all import Ether, IP, IPv6, TCP, UDP, ICMP, ARP, DNS
            timestamp = datetime.fromtimestamp(float(packet.time)).strftime("%H:%M:%S.%f")[:-3]
            src = dst = "—"
            protocol = "OTHER"
            src_port = dst_port = ""
            info = packet.summary()

            if ARP in packet:
                protocol = "ARP"
                src = packet[ARP].psrc or packet[ARP].hwsrc
                dst = packet[ARP].pdst or packet[ARP].hwdst
            elif IP in packet:
                src, dst = packet[IP].src, packet[IP].dst
                if TCP in packet:
                    protocol = "TCP"
                    src_port, dst_port = str(packet[TCP].sport), str(packet[TCP].dport)
                    info = f"{src_port} → {dst_port}  Flags={packet[TCP].flags}"
                elif UDP in packet:
                    protocol = "UDP"
                    src_port, dst_port = str(packet[UDP].sport), str(packet[UDP].dport)
                    info = f"{src_port} → {dst_port}"
                elif ICMP in packet:
                    protocol = "ICMP"
                    info = f"Type={packet[ICMP].type} Code={packet[ICMP].code}"
                else:
                    protocol = "IPv4"
            elif IPv6 in packet:
                src, dst = packet[IPv6].src, packet[IPv6].dst
                protocol = "IPv6"
                if TCP in packet:
                    protocol = "TCP6"
                elif UDP in packet:
                    protocol = "UDP6"
            if DNS in packet:
                protocol = "DNS"
                try:
                    qname = packet[DNS].qd.qname.decode(errors="replace") if packet[DNS].qd else ""
                    info = f"DNS query: {qname}"
                except Exception:
                    pass

            raw = bytes(packet)
            record = {
                "time": timestamp, "src": str(src), "dst": str(dst),
                "protocol": protocol, "length": len(raw),
                "src_port": src_port, "dst_port": dst_port,
                "info": info, "raw": raw
            }
            self.on_packet(record)
        except Exception as exc:
            self.on_error(f"Packet decode error: {exc}")
