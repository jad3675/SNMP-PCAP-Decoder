"""
Data models for SNMP messages and JSON export.
"""

import json
from datetime import datetime
from collections import defaultdict
from dataclasses import dataclass, field


@dataclass
class VarBind:
    oid: str
    oid_name: str
    value: str
    raw_tag: str = ""


@dataclass
class SnmpMessage:
    timestamp: float
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    version: int  # 0=v1, 1=v2c, 3=v3
    community: str  # or username for v3
    pdu_type: str
    request_id: int
    error_status: str
    error_index: int
    varbinds: list[VarBind] = field(default_factory=list)
    raw_hex: str = ""
    v3_engine_id: str = ""
    v3_context_name: str = ""
    v3_security_level: int = 0
    decode_error: str = ""

    @property
    def version_str(self) -> str:
        return {0: "v1", 1: "v2c", 3: "v3"}.get(self.version, f"?({self.version})")

    @property
    def direction_label(self) -> str:
        return f"{self.src_ip}:{self.src_port} → {self.dst_ip}:{self.dst_port}"

    def to_dict(self, include_raw: bool = False) -> dict:
        """Convert to a JSON-serializable dictionary."""
        d = {
            "timestamp": self.timestamp,
            "timestamp_iso": datetime.fromtimestamp(self.timestamp).isoformat(),
            "source": {"ip": self.src_ip, "port": self.src_port},
            "destination": {"ip": self.dst_ip, "port": self.dst_port},
            "snmp_version": self.version_str,
            "pdu_type": self.pdu_type,
            "request_id": self.request_id,
        }
        if self.version == 3:
            d["username"] = self.community
            d["engine_id"] = self.v3_engine_id
            d["context_name"] = self.v3_context_name
            sec = {0: "noAuthNoPriv", 1: "authNoPriv", 3: "authPriv"}
            d["security_level"] = sec.get(self.v3_security_level, str(self.v3_security_level))
        else:
            d["community"] = self.community

        if self.error_status != "noError":
            d["error_status"] = self.error_status
            d["error_index"] = self.error_index

        if self.decode_error:
            d["decode_error"] = self.decode_error

        d["varbinds"] = [
            {
                "oid": vb.oid,
                "name": vb.oid_name,
                "value": vb.value,
            }
            for vb in self.varbinds
        ]

        if include_raw:
            d["raw_hex"] = self.raw_hex

        return d


def export_json(messages: list[SnmpMessage], filepath: str,
                include_raw: bool = False, pretty: bool = True):
    """Export decoded SNMP messages to a JSON file."""
    # Build request/response conversation pairs
    req_map: dict[int, list] = defaultdict(list)
    for msg in messages:
        req_map[msg.request_id].append(msg)

    conversations = []
    seen_ids = set()

    for msg in messages:
        rid = msg.request_id
        if rid in seen_ids:
            continue
        seen_ids.add(rid)

        group = req_map[rid]
        requests = [m for m in group if m.pdu_type in
                    ("GetRequest", "GetNextRequest", "GetBulkRequest", "SetRequest")]
        responses = [m for m in group if m.pdu_type == "GetResponse"]
        others = [m for m in group if m not in requests and m not in responses]

        if requests and responses:
            for req in requests:
                # Find best matching response
                resp = None
                for r in responses:
                    if r.src_ip == req.dst_ip:
                        resp = r
                        break
                conv = {
                    "request_id": rid,
                    "request": req.to_dict(include_raw),
                    "response": resp.to_dict(include_raw) if resp else None,
                }
                conversations.append(conv)
        else:
            # Standalone packets (traps, informs, unmatched, etc.)
            for m in group:
                conversations.append({
                    "request_id": rid,
                    "packet": m.to_dict(include_raw),
                })

    output = {
        "metadata": {
            "exported_at": datetime.now().isoformat(),
            "total_packets": len(messages),
            "conversations": len(conversations),
        },
        "packets": [m.to_dict(include_raw) for m in messages],
        "conversations": conversations,
    }

    indent = 2 if pretty else None
    with open(filepath, "w", encoding="utf-8") as f:
        json.dump(output, f, indent=indent, ensure_ascii=False)
