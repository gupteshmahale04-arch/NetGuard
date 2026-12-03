"""Live traffic monitor: capture packets -> build flows -> KNN features -> alerts.

Needs `scapy` (+ Npcap on Windows) and Administrator/root rights for live capture.
Demo mode needs neither: it replays sample flows so you can try the alert UI.
"""
import itertools
import json
import os
import random
import threading
import time
from collections import deque
from datetime import datetime

BASE = os.path.dirname(os.path.abspath(__file__))
SERVICES = {53: "dns", 21: "ftp", 80: "http", 8080: "http", 443: "https", 25: "smtp", 587: "smtp", 22: "ssh"}
WINDOW = 5.0        # seconds of history used for the "traffic statistics" features
IDLE_FLUSH = 3.0    # a flow with no packets this long is finished
MAX_LIFE = 10.0     # long flows are cut into chunks of this length


class Flow:
    __slots__ = ("proto", "src", "dst", "dport", "t0", "t1", "fp", "bp", "fb", "bb", "syn", "rst", "synack", "fin")

    def __init__(self, proto, src, dst, dport, t):
        self.proto, self.src, self.dst, self.dport = proto, src, dst, dport
        self.t0 = self.t1 = t
        self.fp = self.bp = self.fb = self.bb = self.syn = self.rst = 0
        self.synack = self.fin = False


class LiveMonitor:
    def __init__(self, predict_fn, threshold=0.6, log_path=None):
        self.predict = predict_fn
        self.threshold = threshold
        self.log_path = log_path or os.path.join(BASE, "alerts.log")
        self.lock = threading.Lock()
        self.flows = {}
        self.history = deque()            # recent finished flows for window statistics
        self.events = deque(maxlen=300)
        self.counts = {}
        self.ids = itertools.count(1)
        self.running = False
        self.mode = None
        self.iface = None
        self.error = None
        self._threads = []
        self._sniffer = None

    # ---------- control ----------
    def start(self, mode="live", iface=None, threshold=None):
        if self.running:
            return
        if threshold is not None:
            self.threshold = float(threshold)
        self.error, self.mode, self.iface = None, mode, iface
        self.running = True
        if mode == "live":
            try:
                from scapy.all import AsyncSniffer
                self._sniffer = AsyncSniffer(iface=iface or None, prn=self.handle_packet, store=False)
                self._sniffer.start()
                time.sleep(0.6)
                if getattr(self._sniffer, "exception", None):
                    raise self._sniffer.exception
            except Exception as exc:
                self.running = False
                self._sniffer = None
                raise RuntimeError(
                    f"Could not start capture: {exc}. Run as Administrator/root and (Windows) install Npcap.")
            targets = [self._expire_loop]
        else:
            targets = [self._demo_loop]
        self._threads = [threading.Thread(target=t, daemon=True) for t in targets]
        for t in self._threads:
            t.start()

    def stop(self):
        self.running = False
        if self._sniffer is not None:
            try:
                self._sniffer.stop()
            except Exception:
                pass
            self._sniffer = None

    def clear(self):
        with self.lock:
            self.events.clear()
            self.counts = {}

    # ---------- packet handling ----------
    def handle_packet(self, pkt):
        try:
            from scapy.all import IP, TCP, UDP, ICMP
            if IP not in pkt:
                return
            ip = pkt[IP]
            now = float(pkt.time)
            size = len(pkt)
            if TCP in pkt:
                proto, sp, dp, fl = "tcp", pkt[TCP].sport, pkt[TCP].dport, int(pkt[TCP].flags)
            elif UDP in pkt:
                proto, sp, dp, fl = "udp", pkt[UDP].sport, pkt[UDP].dport, 0
            elif ICMP in pkt:
                proto, sp, dp, fl = "icmp", 0, 0, 0
            else:
                return
            a, b = (ip.src, sp), (ip.dst, dp)
            key = (proto,) + tuple(sorted([a, b]))
            with self.lock:
                f = self.flows.get(key)
                if f is None:
                    f = Flow(proto, ip.src, ip.dst, dp, now)
                    self.flows[key] = f
                forward = ip.src == f.src
                f.t1 = now
                if forward:
                    f.fp += 1; f.fb += size
                else:
                    f.bp += 1; f.bb += size
                if proto == "tcp":
                    if fl & 0x02 and not fl & 0x10:
                        f.syn += 1
                    if fl & 0x02 and fl & 0x10 and not forward:
                        f.synack = True
                    if fl & 0x04:
                        f.rst += 1
                    if fl & 0x01:
                        f.fin = True
        except Exception:
            pass

    def _expire_loop(self):
        while self.running:
            time.sleep(1.0)
            now = time.time()
            done = []
            with self.lock:
                for k, f in list(self.flows.items()):
                    idle = now - f.t1
                    if idle > IDLE_FLUSH or (f.fin and idle > 1.0) or (f.t1 - f.t0) > MAX_LIFE:
                        done.append(self.flows.pop(k))
            for f in done:
                self._finish(f)

    # ---------- feature building ----------
    @staticmethod
    def _service(f):
        if f.proto == "icmp":
            return "http"
        return SERVICES.get(f.dport, "other")

    def _finish(self, f):
        service = self._service(f)
        now = f.t1
        serr = f.proto == "tcp" and f.syn > 0 and not f.synack
        rerr = f.rst > 0
        with self.lock:
            self.history.append((now, f.src, f.dst, f.dport, service, serr, rerr))
            while self.history and now - self.history[0][0] > WINDOW:
                self.history.popleft()
            hist = list(self.history)
        same_dst = [h for h in hist if h[2] == f.dst] or hist[-1:]
        n = len(same_dst)
        same_srv = sum(1 for h in same_dst if h[4] == service)
        from_src = [h for h in hist if h[1] == f.src]
        login_ports = sum(1 for h in from_src if h[3] in (21, 22, 3389))
        dur = max(f.t1 - f.t0, 0.001)
        pkts = f.fp + f.bp
        total = f.fb + f.bb
        row = {
            "protocol_type": f.proto, "service": service if service != "other" else "http",
            "duration": round(dur, 3), "src_bytes": f.fb, "dst_bytes": f.bb,
            "packets_fwd": f.fp, "packets_bwd": f.bp, "syn_count": f.syn, "rst_count": f.rst,
            "failed_logins": login_ports if login_ports >= 3 else 0,
            "connection_count": n,
            "srv_count": sum(1 for h in hist if h[4] == service and h[2] == f.dst),
            "serror_rate": sum(1 for h in same_dst if h[5]) / n,
            "rerror_rate": sum(1 for h in same_dst if h[6]) / n,
            "same_srv_rate": same_srv / n, "diff_srv_rate": (n - same_srv) / n,
            "dst_host_count": len({h[2] for h in from_src}),
            "unique_ports_contacted": len({h[3] for h in from_src}),
            "login_success": int(f.dport in (21, 22) and f.fb > 0 and f.bb > 0 and f.rst == 0),
            "avg_packet_size": total / max(pkts, 1),
            "flow_bytes_per_sec": total / dur, "flow_packets_per_sec": pkts / dur,
        }
        self._emit(row, f.src, f.dst, f.dport, f.proto, service)

    # ---------- predict + alert ----------
    def _emit(self, row, src, dst, dport, proto, service, demo=False):
        try:
            res = self.predict(row)
        except Exception as exc:
            self.error = str(exc)
            return
        label, conf = res["prediction"], res["confidence"]
        alert = label != "Normal" and conf >= self.threshold
        ev = {"id": next(self.ids), "time": datetime.now().strftime("%H:%M:%S"),
              "src": src, "dst": dst, "dport": dport, "proto": proto, "service": service,
              "prediction": label, "confidence": conf, "alert": alert, "demo": demo,
              "packets": row["packets_fwd"] + row["packets_bwd"], "bytes": int(row["src_bytes"] + row["dst_bytes"])}
        with self.lock:
            self.events.append(ev)
            self.counts[label] = self.counts.get(label, 0) + 1
        if alert:
            try:
                with open(self.log_path, "a", encoding="utf-8") as fh:
                    fh.write(json.dumps(ev) + "\n")
            except OSError:
                pass

    def _demo_loop(self):
        path = os.path.join(BASE, "static", "samples.json")
        samples = json.load(open(path))
        pool = {k: v for k, v in samples.items()}
        while self.running:
            time.sleep(random.uniform(0.4, 1.1))
            label = "Normal" if random.random() < 0.65 else random.choice([k for k in pool if k != "Normal"])
            row = dict(random.choice(pool[label]))
            src = f"192.168.1.{random.randint(2, 60)}" if label == "Normal" else f"10.0.0.{random.randint(2, 250)}"
            self._emit(row, src, "192.168.1.1", 80, row["protocol_type"], row["service"], demo=True)

    # ---------- reading ----------
    def snapshot(self, after=0):
        with self.lock:
            evs = [e for e in self.events if e["id"] > after]
            return {"running": self.running, "mode": self.mode, "iface": self.iface, "error": self.error,
                    "threshold": self.threshold, "counts": dict(self.counts), "events": evs,
                    "active_flows": len(self.flows)}


def list_interfaces():
    try:
        from scapy.all import conf
        out = []
        for i in conf.ifaces.values():
            ips = getattr(i, "ips", None)
            ip = getattr(i, "ip", "") or ""
            name = getattr(i, "network_name", None) or i.name
            out.append({"name": name, "label": f"{getattr(i, 'description', i.name) or i.name} ({ip})" if ip else (getattr(i, 'description', i.name) or i.name)})
        return out
    except Exception:
        return []
