# NetGuard – KNN Network Intrusion Detector UI

Flask backend + HTML/CSS/JS frontend for `knn_intrusion_model.joblib`.

## Run
```bash
python -m venv venv
venv\Scripts\activate        # Windows  (macOS/Linux: source venv/bin/activate)
pip install -r requirements.txt
python app.py
```
Open http://127.0.0.1:5000

`scikit-learn==1.5.2` is pinned because the model was pickled with that version.

## Files
- `app.py` – server, `/api/predict`, `/api/predict_batch`, `/api/health`
- `templates/index.html`, `static/style.css`, `static/script.js` – UI
- `static/samples.json` – example flows per class (from your dataset)
- `knn_intrusion_model.joblib` – your trained pipeline
- `network_intrusion_dataset.csv` – dataset (only needed for retraining / batch-test files)

## Live monitor (real-time Wi-Fi traffic + alerts)
1. `pip install -r requirements.txt` (adds `scapy`).
2. **Windows:** install Npcap (https://npcap.com) and run the terminal **as Administrator**. **Linux/macOS:** `sudo python app.py`.
3. Open the *Live monitor* tab, choose your Wi-Fi adapter, press **Start monitoring**.
4. Attack verdicts above the alert threshold show a red banner, beep, a browser notification and are saved to `alerts.log`.
5. *Demo mode* simulates traffic and needs no admin rights.

Note: the 22 model features are derived from packets with heuristics (e.g. failed_logins). The model was trained on your CSV, so live accuracy on real traffic may differ. Monitor only networks you own or are authorised to test.
