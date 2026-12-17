import io
import uuid
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import APIRouter, File, HTTPException, UploadFile
from scapy.all import ARP, DNS, DNSQR, Ether, ICMP, IP, Raw, TCP, UDP, get_if_list, sniff
from scapy.utils import rdpcap

from models.packet import CaptureSession, CaptureStartRequest, CaptureStopResponse, InterfacesResponse, PacketSummary, PcapAnalysis, ProtocolLayer, SampleInfo, SamplesResponse, Talker

router = APIRouter()
_capture: list[Any] = []
_session: CaptureSession | None = None

SAMPLES = [
    SampleInfo(id="credentials", label="HTTP credentials", description="Cleartext form submission", packet_count=3),
    SampleInfo(id="dns", label="DNS query storm", description="Repeated DNS lookups", packet_count=4),
    SampleInfo(id="tls", label="TLS 1.3 handshake", description="Encrypted application flow", packet_count=3),
    SampleInfo(id="syn_flood", label="SYN port scan", description="Recon burst", packet_count=5),
]


def _sample_packets(sample_id: str) -> list[Any]:
    if sample_id == "credentials":
        return [
            Ether()/IP(src="10.10.0.14", dst="198.51.100.24")/TCP(sport=51514, dport=80, flags="PA")/Raw(load=b"POST /login HTTP/1.1\r\nHost: training.local\r\n\r\nusername=analyst&password=demo-pass"),
            Ether()/IP(src="198.51.100.24", dst="10.10.0.14")/TCP(sport=80, dport=51514, flags="PA")/Raw(load=b"HTTP/1.1 302 Found\r\nLocation: /dashboard"),
            Ether()/IP(src="10.10.0.14", dst="198.51.100.24")/TCP(sport=51514, dport=80, flags="A"),
        ]
    if sample_id == "tls":
        return [Ether()/IP(src="10.10.0.14", dst="203.0.113.18")/TCP(sport=49220, dport=443, flags=flag)/Raw(load=b"TLS ClientHello | version 1.3 | SNI telemetry.example") for flag in ["S", "SA", "PA"]]
    if sample_id == "syn_flood":
        return [Ether()/IP(src="172.16.4.22", dst="10.10.0.14")/TCP(sport=44000+i, dport=port, flags="S") for i, port in enumerate([22, 80, 443, 8080, 8443])]
    return [
        Ether()/IP(src="10.10.0.14", dst="10.10.0.1")/UDP(sport=53000+i, dport=53)/DNS(rd=1, qd=DNSQR(qname=name))
        for i, name in enumerate(["api.telemetry.example", "cdn.telemetry.example", "a9f2.long-subdomain.training.example"])
    ] + [Ether()/IP(src="10.10.0.1", dst="10.10.0.14")/UDP(sport=53, dport=53002)/Raw(load=b"DNS response: NXDOMAIN")]


def _preview(value: bytes) -> str:
    return "".join(char if char in "\n\r\t" or 32 <= ord(char) < 127 else "·" for char in value.decode("utf-8", errors="replace")).strip()[:800]


def _summary(packet: Any, number: int, start: float, session_id: str) -> PacketSummary:
    source = destination = "—"
    if packet.haslayer(IP):
        source, destination = packet[IP].src, packet[IP].dst
    elif packet.haslayer(ARP):
        source, destination = packet[ARP].psrc, packet[ARP].pdst
    protocol, sport, dport, info = "Ethernet", None, None, packet.summary()
    layers = [ProtocolLayer(name="Frame", fields={"length": str(len(packet))})]
    if packet.haslayer(IP):
        layers.append(ProtocolLayer(name="IPv4", fields={"src": source, "dst": destination, "ttl": str(packet[IP].ttl)}))
        if packet.haslayer(TCP):
            tcp = packet[TCP]; sport, dport = int(tcp.sport), int(tcp.dport); protocol = "HTTP" if 80 in (sport, dport) else "TLS" if 443 in (sport, dport) else "TCP"
            layers.append(ProtocolLayer(name="TCP", fields={"sport": str(sport), "dport": str(dport), "flags": str(tcp.flags), "seq": str(tcp.seq), "ack": str(tcp.ack)})); info = f"{tcp.flags} {sport} → {dport}"
        elif packet.haslayer(UDP):
            udp = packet[UDP]; sport, dport = int(udp.sport), int(udp.dport); protocol = "DNS" if packet.haslayer(DNS) else "UDP"
            layers.append(ProtocolLayer(name="UDP", fields={"sport": str(sport), "dport": str(dport)})); info = f"{protocol} {sport} → {dport}"
            if packet.haslayer(DNS) and packet[DNS].qd: info = f"DNS query {packet[DNS].qd.qname.decode(errors='replace').rstrip('.') }"; layers.append(ProtocolLayer(name="DNS", fields={"qname": packet[DNS].qd.qname.decode(errors="replace")}))
        elif packet.haslayer(ICMP):
            protocol = "ICMP"; layers.append(ProtocolLayer(name="ICMP", fields={"type": str(packet[ICMP].type), "code": str(packet[ICMP].code)}))
    elif packet.haslayer(ARP):
        protocol = "ARP"; layers.append(ProtocolLayer(name="ARP", fields={"op": str(packet[ARP].op), "psrc": source, "pdst": destination}))
    payload = _preview(bytes(packet[Raw].load)) if packet.haslayer(Raw) else ""
    if payload: info += " · payload decoded"
    stamp = float(getattr(packet, "time", start))
    return PacketSummary(id=f"{session_id}-{number}", number=number, timestamp=datetime.fromtimestamp(stamp, timezone.utc).isoformat(), relative_time=max(0, stamp-start), source_ip=source, source_port=sport, destination_ip=destination, destination_port=dport, protocol=protocol, length=len(packet), info=info, payload_preview=payload, layers=layers, metadata={})


def analyze(packets: list[Any], filename: str, session_id: str) -> PcapAnalysis:
    if not packets: return PcapAnalysis(session_id=session_id, filename=filename, packet_count=0, total_bytes=0, duration_seconds=0)
    times = [float(getattr(packet, "time", i)) for i, packet in enumerate(packets)]; start = min(times)
    rows = [_summary(packet, i+1, start, session_id) for i, packet in enumerate(packets)]
    counts = Counter(row.protocol for row in rows); talker = Counter(row.source_ip for row in rows)
    top = [Talker(ip=ip, packets=count, bytes=sum(row.length for row in rows if row.source_ip == ip)) for ip, count in talker.most_common(5)]
    return PcapAnalysis(session_id=session_id, filename=filename, packet_count=len(rows), total_bytes=sum(row.length for row in rows), duration_seconds=max(0, times[-1]-start), protocols=dict(counts), top_talkers=top, packets=rows)


@router.get("/interfaces", response_model=InterfacesResponse)
async def interfaces():
    return InterfacesResponse(interfaces=["any", *[name for name in get_if_list() if name != "any"]])


@router.get("/pcap/samples", response_model=SamplesResponse)
async def samples(): return SamplesResponse(samples=SAMPLES)


@router.get("/pcap/samples/{sample_id}", response_model=PcapAnalysis)
async def sample(sample_id: str):
    if sample_id not in {item.id for item in SAMPLES}: raise HTTPException(404, "Sample PCAP not found")
    return analyze(_sample_packets(sample_id), f"sample_{sample_id}.pcap", f"sample-{sample_id}")


@router.post("/pcap/upload", response_model=PcapAnalysis)
async def upload(file: UploadFile = File(...)):
    if not file.filename or Path(file.filename).suffix.lower() not in {".pcap", ".pcapng"}: raise HTTPException(400, "Upload a .pcap or .pcapng file")
    try: packets = list(rdpcap(io.BytesIO(await file.read())))
    except Exception as exc: raise HTTPException(400, f"Could not parse PCAP: {exc}") from exc
    return analyze(packets, file.filename, f"upload-{uuid.uuid4().hex[:8]}")


@router.post("/capture/start", response_model=CaptureSession)
async def start(request: CaptureStartRequest):
    global _capture, _session
    _capture = list(sniff(iface=None if request.interface_name == "any" else request.interface_name, count=request.packet_limit, timeout=request.duration_seconds))
    _session = CaptureSession(active=False, interface_name=request.interface_name, packet_limit=request.packet_limit, duration_seconds=request.duration_seconds, packet_count=len(_capture), started_at=datetime.now(timezone.utc).isoformat(), message="Capture complete")
    return _session


@router.post("/capture/stop", response_model=CaptureStopResponse)
async def stop():
    session = _session or CaptureSession(active=False, interface_name="any", packet_limit=100, duration_seconds=30, packet_count=0, message="No active capture")
    return CaptureStopResponse(session=session, analysis=analyze(_capture, "live_capture.pcap", f"capture-{uuid.uuid4().hex[:8]}") if _capture else None)


@router.get("/capture/packets", response_model=list[PacketSummary])
async def packets(protocol: str | None = None, ip: str | None = None, port: int | None = None):
    rows = analyze(_capture, "live_capture.pcap", "capture-stream").packets
    return [row for row in rows if (not protocol or row.protocol == protocol) and (not ip or ip in (row.source_ip, row.destination_ip)) and (not port or port in (row.source_port, row.destination_port))]
