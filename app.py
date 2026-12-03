import asyncio
import time
from collections import defaultdict
from datetime import datetime
from typing import Dict, Any

import joblib
import pandas as pd
from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from scapy.all import AsyncSniffer, IP, TCP, UDP, ICMP

app = FastAPI(title="NetGuard AI — Real-Time Wi-Fi NIDS")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# Load trained KNN Joblib artifact
artifact = joblib.load("knn_intrusion_model.joblib")
pipeline = artifact["pipeline"]
label_encoder = artifact["label_encoder"]
feature_names = artifact["feature_names"]

# Active WebSocket clients
connected_clients = set()

# Rolling flow tracker per (src_ip, dst_ip, protocol)
flow_table: Dict[tuple, Dict[str, Any]] = defaultdict(lambda: {
    "start_time": time.time(),
    "last_seen": time.time(),
    "src_bytes": 0,
    "dst_bytes": 0,
    "packets_fwd": 0,
    "packets_bwd": 0,
    "syn_count": 0,
    "rst_count": 0,
    "ports": set(),
    "service": "other",
})

PORT_SERVICE_MAP = {80: "http", 443: "https", 53: "dns", 22: "ssh", 25: "smtp", 21: "ftp"}

def map_service(dport: int, sport: int) -> str:
    return PORT_SERVICE_MAP.get(dport) or PORT_SERVICE_MAP.get(sport) or "other"

def packet_callback(pkt):
    """Extracts live Wi-Fi IP/TCP/UDP/ICMP metadata into flow buckets."""
    if IP not in pkt:
        return
    src_ip = pkt[IP].src
    dst_ip = pkt[IP].dst
    pkt_len = len(pkt)
    now = time.time()

    proto = "icmp"
    dport, sport = 0, 0
    syn_inc, rst_inc = 0, 0

    if TCP in pkt:
        proto = "tcp"
        dport, sport = pkt[TCP].dport, pkt[TCP].sport
        flags = str(pkt[TCP].flags)
        if "S" in flags and "A" not in flags:
            syn_inc = 1
        if "R" in flags:
            rst_inc = 1
    elif UDP in pkt:
        proto = "udp"
        dport, sport = pkt[UDP].dport, pkt[UDP].sport

    key = (src_ip, dst_ip, proto)
    entry = flow_table[key]
    entry["last_seen"] = now
    entry["src_bytes"] += pkt_len
    entry["packets_fwd"] += 1
    entry["syn_count"] += syn_inc
    entry["rst_count"] += rst_inc
    if dport:
        entry["ports"].add(dport)
        entry["service"] = map_service(dport, sport)

async def flow_evaluator_loop():
    """Every 1.5s, scores active Wi-Fi flows with KNN and broadcasts to UI."""
    while True:
        await asyncio.sleep(1.5)
        if not flow_table or not connected_clients:
            continue

        snapshot = list(flow_table.items())
        flow_table.clear()

        for (src_ip, dst_ip, proto), stats in snapshot[:10]:
            duration = max(0.05, round(stats["last_seen"] - stats["start_time"], 2))
            total_packets = max(1, stats["packets_fwd"] + stats["packets_bwd"])
            total_bytes = stats["src_bytes"] + stats["dst_bytes"]
            unique_ports = max(1, len(stats["ports"]))

            features = {
                "protocol_type": proto,
                "service": stats["service"],
                "duration": duration,
                "src_bytes": float(stats["src_bytes"]),
                "dst_bytes": float(stats["dst_bytes"]),
                "packets_fwd": stats["packets_fwd"],
                "packets_bwd": stats["packets_bwd"],
                "syn_count": stats["syn_count"],
                "rst_count": stats["rst_count"],
                "failed_logins": 0,
                "connection_count": len(snapshot),
                "srv_count": max(1, sum(1 for _, s in snapshot if s["service"] == stats["service"])),
                "serror_rate": round(stats["syn_count"] / total_packets, 3),
                "rerror_rate": round(stats["rst_count"] / total_packets, 3),
                "same_srv_rate": 1.0 if unique_ports == 1 else round(1.0 / unique_ports, 3),
                "diff_srv_rate": 0.0 if unique_ports == 1 else round(1.0 - (1.0 / unique_ports), 3),
                "dst_host_count": min(255, len(snapshot)),
                "unique_ports_contacted": unique_ports,
                "login_success": 0,
                "avg_packet_size": round(total_bytes / total_packets, 2),
                "flow_bytes_per_sec": round(total_bytes / duration, 2),
                "flow_packets_per_sec": round(total_packets / duration, 2),
            }

            df_row = pd.DataFrame([features])[feature_names]
            pred_idx = pipeline.predict(df_row)[0]
            pred_class = label_encoder.inverse_transform([pred_idx])[0]
            confidence = round(float(max(pipeline.predict_proba(df_row)[0])) * 100, 1)

            payload = {
                "id": f"FLW-{int(time.time() * 1000) % 1000000}",
                "timestamp": datetime.now().strftime("%H:%M:%S"),
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "predicted_class": pred_class,
                "confidence": confidence,
                "features": features,
            }

            dead_ws = []
            for ws in connected_clients:
                try:
                    await ws.send_json(payload)
                except Exception:
                    dead_ws.append(ws)
            for ws in dead_ws:
                connected_clients.discard(ws)

@app.on_event("startup")
async def start_sniffer():
    # Change iface="wlan0" (Linux) or iface="Wi-Fi" (Windows) to match your Wi-Fi adapter
    sniffer = AsyncSniffer(prn=packet_callback, store=False)
    sniffer.start()
    asyncio.create_task(flow_evaluator_loop())

@app.get("/")
async def serve_dashboard():
    return FileResponse("netguard_wifi_nids.html")

@app.websocket("/ws/wifi-stream")
async def wifi_stream_ws(websocket: WebSocket):
    await websocket.accept()
    connected_clients.add(websocket)
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        connected_clients.discard(websocket)