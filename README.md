# NetGuard: KNN Network Intrusion Detection System

NetGuard is a machine-learning based **Network Intrusion Detection System (NIDS)** with a web interface. A K-Nearest Neighbors (KNN) model classifies network traffic into **6 classes**: Normal, DoS, PortScan, BruteForce, Botnet and WebAttack. It can check a single flow, a CSV of flows, or **live traffic from your own Wi-Fi/Ethernet adapter**, and it raises an alert when an attack is detected.

> Built as a Cyber Security + Machine Learning project (Python, scikit-learn, Flask, HTML/CSS/JS).

---

## Features

| Feature | What it does |
|---|---|
| **Single flow check** | Enter the 22 traffic features (or load a sample for each class) and get the predicted class with a confidence score and per-class probability bars. |
| **Batch CSV analysis** | Upload a CSV (up to 5,000 rows) and get a summary of how many flows fall in each class plus a per-row table. |
| **Live monitor** | Captures packets from your network adapter, groups them into flows, builds the model features and classifies each flow in real time. |
| **Alerts** | Attacks above a confidence threshold show a red banner, play a beep, send a browser notification and are saved to `alerts.log`. |
| **Demo mode** | Simulated traffic to try the alert system without admin rights or Npcap. |
| **REST API** | `/api/predict`, `/api/predict_batch`, `/api/live/*` endpoints for use in other tools. |

---

## Model

- **Algorithm:** `KNeighborsClassifier` (k = 3, distance-weighted, Euclidean)
- **Preprocessing:** `StandardScaler` on numeric features + `OneHotEncoder` on `protocol_type` and `service` (scikit-learn `Pipeline`)
- **Dataset:** 58,000 network flows, 22 features, 6 labels (80/20 train-test split, `random_state=42`)
- **Saved model:** `knn_intrusion_model.joblib` (pipeline + label encoder + feature names)

### Test results (11,600 unseen flows)

| Class | Precision | Recall | F1-score | Support |
|---|---|---|---|---|
| Botnet | 0.9739 | 0.9643 | 0.9691 | 812 |
| BruteForce | 0.9875 | 0.9577 | 0.9724 | 992 |
| DoS | 0.9880 | 0.9869 | 0.9874 | 1753 |
| Normal | 0.9824 | 0.9927 | 0.9875 | 6012 |
| PortScan | 0.9850 | 0.9801 | 0.9825 | 1405 |
| WebAttack | 0.9590 | 0.9345 | 0.9466 | 626 |
| **Overall accuracy** | | | **0.9822** | 11600 |

### Input features (22)

- **Connection:** `protocol_type`, `service`, `duration`, `src_bytes`, `dst_bytes`
- **Packets and flags:** `packets_fwd`, `packets_bwd`, `syn_count`, `rst_count`
- **Authentication:** `failed_logins`, `login_success`
- **Traffic statistics:** `connection_count`, `srv_count`, `serror_rate`, `rerror_rate`, `same_srv_rate`, `diff_srv_rate`, `dst_host_count`, `unique_ports_contacted`
- **Flow metrics:** `avg_packet_size`, `flow_bytes_per_sec`, `flow_packets_per_sec`

---

## Project structure

```
NetGuard/
├── README.md
└── ids_app/
    ├── app.py                       # Flask server and API routes
    ├── sniffer.py                   # Live packet capture, flow builder, alert logic
    ├── knn_intrusion_model.joblib   # Trained KNN pipeline
    ├── network_intrusion_dataset.csv# Training dataset
    ├── test_4000_rows.csv           # 4,000 unseen rows for testing the batch tab
    ├── requirements.txt
    ├── templates/
    │   └── index.html               # Web page
    └── static/
        ├── style.css                # Styling (dark/light theme)
        ├── script.js                # UI logic, API calls, live alerts
        ├── samples.json             # Example flow for each class
        └── ranges.json              # Feature value ranges
```

---

## Requirements

- Python 3.10 or newer (tested on 3.13)
- A modern browser (Chrome, Edge, Firefox)
- For **live capture only**:
  - **Windows:** [Npcap](https://npcap.com) installed with *"WinPcap API-compatible Mode"* ticked, and a terminal run as **Administrator**
  - **Linux/macOS:** run with `sudo`

Python packages (installed from `requirements.txt`): `flask`, `scikit-learn==1.5.2`, `numpy<2.2`, `pandas`, `joblib`, `scapy`.

> `scikit-learn` is pinned to **1.5.2** because the model was saved with that version. Other versions may fail to load it.

---

## Installation and usage

```bash
git clone https://github.com/gupteshmahale04-arch/NetGuard.git
cd NetGuard/ids_app

python -m venv venv
venv\Scripts\activate          # Windows
# source venv/bin/activate     # Linux / macOS

pip install -r requirements.txt
python app.py
```

Open **http://127.0.0.1:5000** in your browser.

### 1. Single flow
Open the **Single flow** tab, click a class chip (for example *DoS*) to load an example, or type your own values, then press **Analyze flow**.

### 2. Batch CSV
Open **Batch CSV**, drop `test_4000_rows.csv` (or your own file with the same columns) and press **Run batch**. A `label` column, if present, is ignored.

### 3. Live monitor
1. Run the terminal **as Administrator** (Windows) or with `sudo` (Linux/macOS), then `python app.py`.
2. Open the **Live monitor** tab, choose your Wi-Fi adapter and set the alert threshold.
3. Press **Start monitoring**. Detected attacks appear highlighted in the table, and alerts are appended to `alerts.log`.
4. No admin rights? Choose **Demo** mode to see the alerts with simulated traffic.

---

## How the live monitor works

```
Network adapter -> scapy packet capture -> flows (grouped by protocol, IPs and ports)
   -> 22 features per flow (5-second window statistics) -> KNN pipeline
   -> label + confidence -> alert if attack and confidence >= threshold
```

A flow is finished when it is idle for 3 seconds, closes (FIN), or lasts 10 seconds. Window features such as `connection_count`, `serror_rate` and `unique_ports_contacted` are computed from the last 5 seconds of flows.

## API

| Method | Endpoint | Description |
|---|---|---|
| GET | `/api/health` | Model status, class names, feature names |
| POST | `/api/predict` | JSON with the 22 features, returns prediction and probabilities |
| POST | `/api/predict_batch` | CSV upload in field `file`, returns class counts and rows |
| POST | `/api/live/start` | Start monitoring (`mode`: `live` or `demo`, `iface`, `threshold`) |
| POST | `/api/live/stop` | Stop monitoring |
| GET | `/api/live/status` | Counts and new flow events |

Example:

```bash
curl -X POST http://127.0.0.1:5000/api/predict \
  -H "Content-Type: application/json" \
  -d '{"protocol_type":"tcp","service":"http","duration":1.5,"src_bytes":300,"dst_bytes":500,"packets_fwd":10,"packets_bwd":10,"syn_count":1,"rst_count":0,"failed_logins":0,"connection_count":10,"srv_count":8,"serror_rate":0.05,"rerror_rate":0.05,"same_srv_rate":0.85,"diff_srv_rate":0.05,"dst_host_count":5,"unique_ports_contacted":3,"login_success":0,"avg_packet_size":30,"flow_bytes_per_sec":300,"flow_packets_per_sec":10}'
```

---

## Limitations

- Some live features are **estimated from packets** with simple rules (for example `failed_logins` and `login_success`), because packets do not state them directly.
- The model is trained on this CSV only. On real traffic it may produce **false alerts**, so test on your own home network first.
- Traffic on unknown ports is treated as `http`. Only IPv4 TCP/UDP/ICMP is analysed.
- KNN keeps the whole training set in memory and compares against it, so it is not meant for very high-speed networks.

## Ethical use

Only monitor networks that you **own or have permission to test**. Capturing other people's traffic without authorisation may be illegal.

## Possible improvements

- Compare with Random Forest / XGBoost and tune `k`
- Train on real captured data (CICIDS2017, NSL-KDD)
- IPv6 support and a saved history of alerts in a database
- Email / Telegram alert notifications

## Author

**Guptesh Mahale** - BTech Cyber Security, SIRT
