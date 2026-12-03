# NetGuard AI — Deployment package

## What this package does
- Hosts the FastAPI dashboard and KNN model on Render.
- Supports CSV inference using the model's 22 input features.
- Receives authenticated live-flow predictions from a separate local Scapy agent.
- Provides a WebSocket feed to the dashboard.

## Important architecture limitation
A hosted cloud service cannot capture packets from your laptop's Wi-Fi adapter. Run `local_agent/agent.py` on the machine/network you are authorized to monitor. The agent sends derived flow features to the hosted API over HTTPS. Packet capture permissions and (on Windows) Npcap may be required.

## Deploy to Render
1. Create a GitHub repository, for example `NetGuard-AI`.
2. Upload/push the contents of this folder to the repository root. Keep `knn_intrusion_model.joblib` at the root.
3. In Render, choose **New + → Blueprint**, connect the GitHub repository, and deploy. Render reads `render.yaml`.
4. Wait for build completion, then open the generated `https://...onrender.com` URL.
5. Check `https://YOUR-APP.onrender.com/health`. It should return `status: ok`.
6. In Render → Environment, copy the generated `AGENT_API_TOKEN` value for the local agent. Never publish it in GitHub or share it publicly.

## Run the local Wi-Fi agent
Create a separate Python 3.11 virtual environment on the computer to monitor.

Windows PowerShell:
```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r local_agent/requirements.txt
$env:NETGUARD_URL="https://YOUR-APP.onrender.com"
$env:AGENT_API_TOKEN="PASTE_RENDER_SECRET_HERE"
python local_agent/agent.py
```

Optional interface:
```powershell
python local_agent/agent.py --interface "Wi-Fi"
```
Run the terminal as Administrator if packet capture requires it. On Windows install Npcap from its official site. On Linux, use the correct interface name (for example `wlan0`) and grant packet-capture permissions.

## CSV input
Upload a CSV containing these exact feature columns (the `label` target column is not required):
`protocol_type`, `service`, `duration`, `src_bytes`, `dst_bytes`, `packets_fwd`, `packets_bwd`, `syn_count`, `rst_count`, `failed_logins`, `connection_count`, `srv_count`, `serror_rate`, `rerror_rate`, `same_srv_rate`, `diff_srv_rate`, `dst_host_count`, `unique_ports_contacted`, `login_success`, `avg_packet_size`, `flow_bytes_per_sec`, `flow_packets_per_sec`.

The API returns a preview of up to 500 rows; the full uploaded CSV is evaluated. Do not upload sensitive traffic captures unless you are authorized to process them.

## API endpoints
- `GET /health`
- `GET /api/classes`
- `POST /api/predict` — JSON: `{"features": {...}}`
- `POST /api/predict-csv` — multipart CSV upload
- `POST /api/live-flow` — local agent endpoint, requires `X-Agent-Token`
- `WS /ws/wifi-stream` — live dashboard stream

## Model compatibility
The provided model was serialized with scikit-learn 1.5.2. This package pins scikit-learn 1.5.2 and uses Python 3.11 to reduce pickle compatibility problems. Do not casually upgrade scikit-learn: retrain and re-export the model if you change the version. Only load this joblib file if you trust its source.
