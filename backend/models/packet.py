from typing import Any

from pydantic import BaseModel, Field


class ProtocolLayer(BaseModel):
    name: str
    fields: dict[str, str] = Field(default_factory=dict)


class PacketSummary(BaseModel):
    id: str
    number: int
    timestamp: str
    relative_time: float
    source_ip: str
    source_port: int | None = None
    destination_ip: str
    destination_port: int | None = None
    protocol: str
    length: int
    info: str
    payload_preview: str = ""
    layers: list[ProtocolLayer] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)


class Talker(BaseModel):
    ip: str
    packets: int
    bytes: int


class PcapAnalysis(BaseModel):
    session_id: str
    filename: str
    packet_count: int
    total_bytes: int
    duration_seconds: float
    protocols: dict[str, int] = Field(default_factory=dict)
    top_talkers: list[Talker] = Field(default_factory=list)
    packets: list[PacketSummary] = Field(default_factory=list)


class CaptureStartRequest(BaseModel):
    interface_name: str = "any"
    packet_limit: int = Field(default=100, ge=0, le=10000)
    duration_seconds: int = Field(default=30, ge=1, le=3600)
    protocol_filter: str | None = None
    ip_filter: str | None = None
    port_filter: int | None = Field(default=None, ge=1, le=65535)


class CaptureSession(BaseModel):
    active: bool
    interface_name: str
    packet_limit: int
    duration_seconds: int
    packet_count: int
    started_at: str | None = None
    message: str


class CaptureStopResponse(BaseModel):
    session: CaptureSession
    analysis: PcapAnalysis | None = None


class InterfacesResponse(BaseModel):
    interfaces: list[str]


class SampleInfo(BaseModel):
    id: str
    label: str
    description: str
    packet_count: int


class SamplesResponse(BaseModel):
    samples: list[SampleInfo]
