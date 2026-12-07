"""Live analysis (T-083, PS: "captured traffic or live network streams").

Two sources, one pipeline:
  - interface: dumpcap writes a ring buffer of W-second files (capture filter:
    IKE, NAT-T, ESP, AH only), so memory and disk stay bounded;
  - follow:    a directory another sensor rotates files into (a tap or router
    running `tcpdump -G`), which needs no capture privilege here.
Each CLOSED file is one window: analysed with the normal pipeline, fed to the
anomaly history (so a tunnel is compared with its own past windows), then
deleted unless keep=True. The newest file is never read while it may still be
growing: it is only taken once a newer file exists or it has been idle for
two windows.
"""
from __future__ import annotations

import collections
import os
import shutil
import subprocess
import threading
import time
from pathlib import Path

from ..errors import DependencyError, InputError

CAPTURE_FILTER = "udp port 500 or udp port 4500 or ip proto 50 or ip proto 51 or ip6 proto 50 or ip6 proto 51"
# T-141 / EXP-33: headers-only capture. The same interface is opened twice: IKE (incl. IKE on 4500, whose first 4
# UDP payload bytes are the zero non-ESP marker) at full length; ESP/AH (incl. ESP-in-UDP) stored to ESP_SNAPLEN
# bytes: Ethernet + IPv6 + UDP + the 8-byte ESP header fit (78). The original length of every packet is still
# recorded, which is all the analysis uses from ESP/AH. NAT-T keepalives match neither filter.
IKE_FILTER = "udp port 500 or (udp port 4500 and udp[8:4] = 0)"
ESP_FILTER = "ip proto 50 or ip proto 51 or ip6 proto 50 or ip6 proto 51 or (udp port 4500 and udp[8:4] != 0)"
ESP_SNAPLEN = 80


def capture_command(dumpcap: str, interface: str, out: str, window: int, headers_only: bool,
                    ring_files: int = 20) -> list[str]:
    """The dumpcap command live mode and the site sensor run (also used by EXP-33's harness, so what was measured
    is what ships)."""
    if headers_only:
        src = ["-i", interface, "-f", IKE_FILTER, "-s", "0", "-i", interface, "-f", ESP_FILTER, "-s", str(ESP_SNAPLEN)]
    else:
        src = ["-i", interface, "-f", CAPTURE_FILTER]
    ring = ["-b", f"duration:{window}", "-b", f"files:{ring_files}"] if window else []
    return [dumpcap, "-q", *src, *ring, "-w", out]
EXTS = (".pcap", ".pcapng")


def _file_stat_info(path: Path) -> tuple[float, tuple[str, int, int]] | None:
    """Return (mtime, (name, st_size, st_mtime_ns)) for a file, or None if vanished/unreadable."""
    try:
        st = path.stat()
        return st.st_mtime, (path.name, st.st_size, st.st_mtime_ns)
    except OSError:
        return None


class LiveMonitor:
    def __init__(self, interface: str | None = None, follow: str | None = None, window: int = 30,
                 history: str | None = None, keep: bool = False, max_windows: int = 50, workdir: str | None = None,
                 alerts: str | None = None, alert_format: str = "jsonl", headers_only: bool = False):
        if bool(interface) == bool(follow):
            raise InputError("live: give exactly one of --interface or --follow")
        self.interface, self.window, self.history, self.keep = interface, max(5, int(window)), history, keep
        self.alerts, self.alert_format = alerts, alert_format      # T-134: high-severity changes -> alert lines
        self.headers_only = headers_only                           # T-141: store ESP/AH headers only
        self.dir = Path(follow or workdir or Path.home() / ".tunnelscope-live")
        self.windows: collections.deque = collections.deque(maxlen=max_windows)
        self.errors: collections.deque = collections.deque(maxlen=20)
        self._done_max = max(256, int(max_windows or 50) * 10)
        self.done: collections.OrderedDict[tuple[str, int, int], None] = collections.OrderedDict()
        self.lock = threading.Lock()
        self.proc: subprocess.Popen | None = None
        self.started = time.time()
        self._stop = threading.Event()

    # ---------------------------------------------------------------- capture
    def start_capture(self) -> None:
        if not self.interface:
            if not self.dir.is_dir():
                raise InputError(f"live --follow: directory not found: {self.dir}")
            return
        dumpcap = shutil.which("dumpcap")
        if not dumpcap:
            raise DependencyError("live --interface needs dumpcap (it ships with Wireshark/tshark)")
        self.dir.mkdir(parents=True, exist_ok=True)
        cmd = capture_command(dumpcap, self.interface, str(self.dir / "live.pcapng"), self.window, self.headers_only)
        # stderr goes to a file, not a pipe: nothing reads a pipe while the capture runs, so once it filled dumpcap
        # would block on its next message and the capture would stall silently.
        self._errlog = self.dir / "dumpcap.log"
        with open(self._errlog, "w") as errfh:
            self.proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=errfh, text=True)
        time.sleep(1.0)
        if self.proc.poll() is not None:
            try:
                err = self._errlog.read_text().strip()
            except OSError:
                err = ""
            raise DependencyError(
                f"live: cannot capture on '{self.interface}': {err or 'dumpcap exited'}. "
                "Capturing needs permission: on macOS install Wireshark's ChmodBPF, on Linux "
                "`sudo setcap cap_net_raw,cap_net_admin+eip $(which dumpcap)`. Or capture on a sensor "
                "with `tcpdump -G <seconds>` and use --follow DIR.")

    def stop(self) -> None:
        self._stop.set()
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=2)

    # ---------------------------------------------------------------- windows
    def ready_files(self) -> list[Path]:
        # A capture process (dumpcap's ring buffer, a sensor's rotation) can remove a file between the listing and
        # the stat; an unhandled error here used to end the monitor thread for good, with /api/live still "enabled".
        candidates = []
        present: set[tuple[str, int, int]] = set()
        try:
            for p in self.dir.iterdir():
                if p.suffix in EXTS:
                    info = _file_stat_info(p)
                    if info is None:
                        continue
                    mtime, ident = info
                    present.add(ident)
                    candidates.append((mtime, p.name, p, ident))
        except OSError:
            return []
        with self.lock:
            for k in [k for k in self.done if k not in present]:
                del self.done[k]
            seen = [(mtime, name, p) for mtime, name, p, ident in candidates if ident not in self.done]
        seen.sort(key=lambda x: (x[0], x[1]))
        if not seen:
            return []
        files = [p for _, _, p in seen]
        idle = time.time() - seen[-1][0] > 2 * self.window
        return files if idle else files[:-1]

    def process(self, path: Path) -> dict:
        from ..api.server import analysis_json
        from ..report.report import analyze
        from ..anomaly.anomaly import History, observe
        t0 = time.time()
        info = _file_stat_info(path)
        at, ident = info if info is not None else (t0, None)
        row = {"file": path.name, "at": at, "ok": True}
        failed = False
        try:
            a = analyze(str(path))
            anomalies = observe(History(self.history), a["sas"], f"live:{path.name}") if self.history else None
            if anomalies:
                from ..anomaly.alerts import alerts_from, write_alerts
                items = alerts_from(anomalies, f"live:{path.name}", at)
                if items:
                    row["alert_items"] = items             # T-139: the site sensor forwards these
                if self.alerts:
                    row["alerts"] = write_alerts(items, self.alerts, self.alert_format)
            j = analysis_json(a, path.name, anomalies)
            row.update(n_sas=j["n_sas"], sas=j["sas"], seconds=round(time.time() - t0, 2))
        except Exception as e:           # one bad window must not stop the monitor
            failed = True
            row.update(ok=False, error=f"{type(e).__name__}: {e}"[:300])
        if not self.keep:
            try:
                path.unlink()
            except OSError:
                pass
        with self.lock:
            if failed:
                self.errors.append(row)
            if ident is not None:
                self.done[ident] = None
                self.done.move_to_end(ident)
                while len(self.done) > self._done_max:
                    self.done.popitem(last=False)
            self.windows.append(row)
        return row

    def poll_once(self) -> list[dict]:
        return [self.process(p) for p in self.ready_files()]

    def run(self, on_window=None, max_windows: int | None = None) -> None:
        n = 0
        while not self._stop.is_set():
            for row in self.poll_once():
                n += 1
                if on_window:
                    on_window(row)
                if max_windows and n >= max_windows:
                    return
            self._stop.wait(1.0)

    def status(self) -> dict:
        with self.lock:
            ws = list(self.windows)
            errs = list(self.errors)[-5:]
        last = ws[-1]["at"] if ws else None
        return {"enabled": True, "source": f"interface {self.interface}" if self.interface else f"folder {self.dir}",
                "window_s": self.window, "started": self.started, "windows": ws[::-1],
                "last_at": last, "errors": errs,
                "capturing": bool(self.proc and self.proc.poll() is None) if self.interface else None}
