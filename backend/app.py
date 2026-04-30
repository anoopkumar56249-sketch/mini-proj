"""
File Integrity Checker - Backend API
=====================================
Python Version: 3.12.3
Framework: Flask 3.x
"""

import os
import sys
import json
import time
import hashlib
import hmac
import threading
import datetime
from pathlib import Path
from flask import Flask, request, jsonify
from flask_cors import CORS
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

# ─── App Config ──────────────────────────────────────────────────────────────
app = Flask(__name__)
CORS(app)

BASE_DIR     = Path(__file__).parent.parent
DB_FILE      = BASE_DIR / "integrity_db.json"
REPORTS_DIR  = BASE_DIR / "reports"
REPORTS_DIR.mkdir(exist_ok=True)

# ─── In-memory state ─────────────────────────────────────────────────────────
monitoring_state = {
    "active":    False,
    "directory": None,
    "observer":  None,
}
alerts = []           # live alert log


# ═══════════════════════════════════════════════════════════════════════════════
# Hash utilities
# ═══════════════════════════════════════════════════════════════════════════════

def compute_hash(filepath: str, algorithm: str = "sha256") -> dict:
    """Compute multiple hashes for a file."""
    algorithms = {
        "md5":    hashlib.md5(),
        "sha1":   hashlib.sha1(),
        "sha256": hashlib.sha256(),
        "sha512": hashlib.sha512(),
    }
    for h in algorithms.values():
        pass  # init

    try:
        with open(filepath, "rb") as f:
            data = f.read()
        return {
            "md5":    hashlib.md5(data).hexdigest(),
            "sha1":   hashlib.sha1(data).hexdigest(),
            "sha256": hashlib.sha256(data).hexdigest(),
            "sha512": hashlib.sha512(data).hexdigest(),
            "size":   len(data),
            "error":  None,
        }
    except PermissionError:
        return {"error": "Permission denied"}
    except FileNotFoundError:
        return {"error": "File not found"}
    except Exception as e:
        return {"error": str(e)}


def get_file_meta(filepath: str) -> dict:
    """Return OS-level metadata for a file."""
    try:
        stat = os.stat(filepath)
        return {
            "size":     stat.st_size,
            "modified": datetime.datetime.fromtimestamp(stat.st_mtime).isoformat(),
            "created":  datetime.datetime.fromtimestamp(stat.st_ctime).isoformat(),
        }
    except Exception:
        return {}


# ═══════════════════════════════════════════════════════════════════════════════
# Database helpers
# ═══════════════════════════════════════════════════════════════════════════════

def load_db() -> dict:
    if DB_FILE.exists():
        try:
            with open(DB_FILE) as f:
                return json.load(f)
        except json.JSONDecodeError:
            pass
    return {}


def save_db(db: dict):
    with open(DB_FILE, "w") as f:
        json.dump(db, f, indent=2)


# ═══════════════════════════════════════════════════════════════════════════════
# Watchdog handler
# ═══════════════════════════════════════════════════════════════════════════════

class IntegrityHandler(FileSystemEventHandler):
    def __init__(self):
        self.db = load_db()

    def _alert(self, event_type: str, path: str, extra: dict = None):
        entry = {
            "timestamp": datetime.datetime.now().isoformat(),
            "event":     event_type,
            "path":      path,
            "severity":  self._severity(event_type),
            **(extra or {}),
        }
        alerts.append(entry)
        # keep only last 500
        if len(alerts) > 500:
            alerts.pop(0)

    def _severity(self, event_type: str) -> str:
        return {
            "MODIFIED":   "HIGH",
            "DELETED":    "CRITICAL",
            "CREATED":    "INFO",
            "MOVED":      "MEDIUM",
            "TAMPERED":   "CRITICAL",
        }.get(event_type, "LOW")

    def on_modified(self, event):
        if event.is_directory:
            return
        path = event.src_path
        hashes = compute_hash(path)
        if hashes.get("error"):
            return
        baseline = self.db.get(path, {}).get("sha256")
        if baseline and baseline != hashes["sha256"]:
            self._alert("TAMPERED", path, {
                "old_hash": baseline,
                "new_hash": hashes["sha256"],
            })
        elif not baseline:
            self._alert("MODIFIED", path)
        # update db
        self.db[path] = {"sha256": hashes["sha256"], "last_checked": datetime.datetime.now().isoformat()}
        save_db(self.db)

    def on_deleted(self, event):
        if event.is_directory:
            return
        self._alert("DELETED", event.src_path)

    def on_created(self, event):
        if event.is_directory:
            return
        path = event.src_path
        hashes = compute_hash(path)
        if not hashes.get("error"):
            self.db[path] = {"sha256": hashes["sha256"], "last_checked": datetime.datetime.now().isoformat()}
            save_db(self.db)
        self._alert("CREATED", path)

    def on_moved(self, event):
        self._alert("MOVED", event.src_path, {"destination": event.dest_path})


# ═══════════════════════════════════════════════════════════════════════════════
# API Routes
# ═══════════════════════════════════════════════════════════════════════════════

@app.route("/api/health")
def health():
    return jsonify({"status": "ok", "python": sys.version, "timestamp": datetime.datetime.now().isoformat()})


# ── Single file hash ──────────────────────────────────────────────────────────

@app.route("/api/hash", methods=["POST"])
def hash_file():
    """Compute all hashes for an uploaded file or a given path."""
    if "file" in request.files:
        f = request.files["file"]
        tmp_path = BASE_DIR / "uploads" / f.filename
        tmp_path.parent.mkdir(exist_ok=True)
        f.save(tmp_path)
        filepath = str(tmp_path)
        filename = f.filename
        source = "upload"
    else:
        data = request.get_json(silent=True) or {}
        filepath = data.get("path", "")
        filename = os.path.basename(filepath)
        source = "path"

    if not filepath or not os.path.isfile(filepath):
        return jsonify({"error": "File not found"}), 404

    hashes = compute_hash(filepath)
    meta   = get_file_meta(filepath)
    return jsonify({
        "filename":  filename,
        "filepath":  filepath,
        "source":    source,
        "hashes":    hashes,
        "metadata":  meta,
        "timestamp": datetime.datetime.now().isoformat(),
    })


# ── Baseline management ───────────────────────────────────────────────────────

@app.route("/api/baseline/create", methods=["POST"])
def create_baseline():
    """Scan a directory and build the hash baseline."""
    data = request.get_json(silent=True) or {}
    directory = data.get("directory", "")
    if not os.path.isdir(directory):
        return jsonify({"error": "Directory not found"}), 404

    db = {}
    scanned = 0
    errors  = 0
    for root, _, files in os.walk(directory):
        for fname in files:
            fpath = os.path.join(root, fname)
            h = compute_hash(fpath)
            if h.get("error"):
                errors += 1
                continue
            db[fpath] = {
                "sha256":       h["sha256"],
                "sha1":         h["sha1"],
                "md5":          h["md5"],
                "size":         h["size"],
                "baseline_at":  datetime.datetime.now().isoformat(),
                **get_file_meta(fpath),
            }
            scanned += 1

    save_db(db)
    return jsonify({
        "message":    "Baseline created",
        "directory":  directory,
        "scanned":    scanned,
        "errors":     errors,
        "timestamp":  datetime.datetime.now().isoformat(),
    })


@app.route("/api/baseline/status")
def baseline_status():
    db = load_db()
    return jsonify({"exists": bool(db), "total_files": len(db)})


@app.route("/api/baseline/list")
def baseline_list():
    db = load_db()
    return jsonify({"files": list(db.keys()), "total": len(db)})


# ── Integrity scan ────────────────────────────────────────────────────────────

@app.route("/api/scan", methods=["POST"])
def scan():
    """Compare current state against baseline."""
    data = request.get_json(silent=True) or {}
    directory = data.get("directory", "")
    db = load_db()

    if not db:
        return jsonify({"error": "No baseline found. Create one first."}), 400

    results = {
        "modified":   [],
        "deleted":    [],
        "new":        [],
        "unchanged":  [],
        "errors":     [],
    }

    # Check existing baseline files
    for fpath, baseline in db.items():
        if not os.path.exists(fpath):
            results["deleted"].append({"path": fpath, "baseline_hash": baseline["sha256"]})
            continue
        h = compute_hash(fpath)
        if h.get("error"):
            results["errors"].append({"path": fpath, "error": h["error"]})
            continue
        if h["sha256"] != baseline["sha256"]:
            results["modified"].append({
                "path":         fpath,
                "old_hash":     baseline["sha256"],
                "new_hash":     h["sha256"],
                "old_size":     baseline.get("size"),
                "new_size":     h["size"],
                "modified":     get_file_meta(fpath).get("modified"),
            })
        else:
            results["unchanged"].append(fpath)

    # Check for new files (if directory given)
    if directory and os.path.isdir(directory):
        for root, _, files in os.walk(directory):
            for fname in files:
                fpath = os.path.join(root, fname)
                if fpath not in db:
                    h = compute_hash(fpath)
                    results["new"].append({
                        "path": fpath,
                        "hash": h.get("sha256", ""),
                        "size": h.get("size", 0),
                    })

    summary = {
        "total_baseline": len(db),
        "modified_count": len(results["modified"]),
        "deleted_count":  len(results["deleted"]),
        "new_count":      len(results["new"]),
        "unchanged_count":len(results["unchanged"]),
        "error_count":    len(results["errors"]),
        "integrity":      len(results["modified"]) == 0 and len(results["deleted"]) == 0,
        "timestamp":      datetime.datetime.now().isoformat(),
    }

    return jsonify({"summary": summary, "results": results})


# ── Compare two files ─────────────────────────────────────────────────────────

@app.route("/api/compare", methods=["POST"])
def compare_files():
    if "file1" not in request.files or "file2" not in request.files:
        return jsonify({"error": "Two files required"}), 400

    upload_dir = BASE_DIR / "uploads"
    upload_dir.mkdir(exist_ok=True)

    f1 = request.files["file1"]
    f2 = request.files["file2"]
    p1 = upload_dir / ("f1_" + f1.filename)
    p2 = upload_dir / ("f2_" + f2.filename)
    f1.save(p1); f2.save(p2)

    h1 = compute_hash(str(p1))
    h2 = compute_hash(str(p2))

    match = h1.get("sha256") == h2.get("sha256")
    return jsonify({
        "file1":   {"name": f1.filename, "hashes": h1, "meta": get_file_meta(str(p1))},
        "file2":   {"name": f2.filename, "hashes": h2, "meta": get_file_meta(str(p2))},
        "match":   match,
        "verdict": "IDENTICAL" if match else "DIFFERENT",
    })


# ── Real-time monitoring ──────────────────────────────────────────────────────

@app.route("/api/monitor/start", methods=["POST"])
def start_monitor():
    global monitoring_state
    if monitoring_state["active"]:
        return jsonify({"error": "Already monitoring"}), 400

    data = request.get_json(silent=True) or {}
    directory = data.get("directory", "")
    if not os.path.isdir(directory):
        return jsonify({"error": "Directory not found"}), 404

    handler  = IntegrityHandler()
    observer = Observer()
    observer.schedule(handler, directory, recursive=True)
    observer.start()

    monitoring_state["active"]    = True
    monitoring_state["directory"] = directory
    monitoring_state["observer"]  = observer

    return jsonify({"message": f"Monitoring started for {directory}"})


@app.route("/api/monitor/stop", methods=["POST"])
def stop_monitor():
    global monitoring_state
    if not monitoring_state["active"]:
        return jsonify({"error": "Not monitoring"}), 400

    monitoring_state["observer"].stop()
    monitoring_state["observer"].join()
    monitoring_state["active"]    = False
    monitoring_state["directory"] = None
    monitoring_state["observer"]  = None

    return jsonify({"message": "Monitoring stopped"})


@app.route("/api/monitor/status")
def monitor_status():
    return jsonify({
        "active":    monitoring_state["active"],
        "directory": monitoring_state["directory"],
    })


@app.route("/api/monitor/alerts")
def get_alerts():
    limit  = int(request.args.get("limit", 100))
    return jsonify({"alerts": alerts[-limit:], "total": len(alerts)})


# ── Report generation ─────────────────────────────────────────────────────────

@app.route("/api/report", methods=["POST"])
def generate_report():
    data = request.get_json(silent=True) or {}
    report = {
        "generated_at": datetime.datetime.now().isoformat(),
        "baseline":     load_db(),
        "alerts":       alerts,
        "monitor":      {"active": monitoring_state["active"], "directory": monitoring_state["directory"]},
        **data,
    }
    ts   = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    path = REPORTS_DIR / f"report_{ts}.json"
    with open(path, "w") as f:
        json.dump(report, f, indent=2)
    return jsonify({"message": "Report saved", "path": str(path), "report": report})


# ─── Run ─────────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5050, debug=True)
