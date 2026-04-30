# File Integrity Checker
### Cybersecurity Tool — Full Stack

---

## Project Specifications

| Specification         | Value                          |
|-----------------------|--------------------------------|
| **Python Version**    | 3.12.3 (minimum: 3.10+)        |
| **Backend Framework** | Flask 3.x                      |
| **CORS Library**      | Flask-CORS 4.x                 |
| **FS Monitoring**     | Watchdog 4.x                   |
| **Frontend**          | Vanilla HTML5 / CSS3 / ES2022  |
| **Font CDN**          | Google Fonts (JetBrains Mono + Syne) |
| **Hash Algorithms**   | MD5, SHA-1, SHA-256, SHA-512   |
| **API Protocol**      | REST / JSON over HTTP          |
| **Platform**          | Linux / macOS / Windows        |
| **Default Port**      | 5050 (backend)                 |
| **Storage**           | JSON flat-file database        |

---

## Project Structure

```
file_integrity_checker/
├── backend/
│   └── app.py              ← Flask REST API
├── frontend/
│   └── index.html          ← Single-page application
├── uploads/                ← Temporary uploaded files
├── reports/                ← Generated JSON reports
├── integrity_db.json       ← Baseline hash database
├── requirements.txt        ← Python dependencies
└── README.md
```

---

## Features

### 1. Hash File
- Upload any file via drag-and-drop or browser dialog
- Computes MD5, SHA-1, SHA-256, SHA-512 simultaneously
- Displays file size and last-modified timestamp
- One-click copy for any hash

### 2. Compare Files
- Upload two files side by side
- Compares SHA-256 checksums
- Returns IDENTICAL / DIFFERENT verdict with full hash breakdown

### 3. Create Baseline
- Scans an entire directory tree recursively
- Stores SHA-256, SHA-1, MD5, file size, and timestamps for every file
- Persisted to `integrity_db.json`

### 4. Run Integrity Scan
- Compares current directory state against baseline
- Reports: Modified, Deleted, New, Unchanged, and Errors
- Detects hash mismatches down to a single byte change

### 5. Live Monitor (Real-time Watchdog)
- Watches a directory using OS file system events
- Detects: TAMPERED, MODIFIED, DELETED, CREATED, MOVED
- Events streamed to UI via 2-second polling
- Severity classification: CRITICAL / HIGH / MEDIUM / INFO

### 6. Alert Log
- Persistent in-memory alert log (last 500 events)
- Severity badge per event
- Hash diff display for tampered files

---

## API Reference

| Method | Endpoint                  | Description                    |
|--------|---------------------------|--------------------------------|
| GET    | `/api/health`             | Health check + Python version  |
| POST   | `/api/hash`               | Hash an uploaded file          |
| POST   | `/api/compare`            | Compare two uploaded files     |
| POST   | `/api/baseline/create`    | Create hash baseline for dir   |
| GET    | `/api/baseline/status`    | Check if baseline exists       |
| GET    | `/api/baseline/list`      | List all baselined files       |
| POST   | `/api/scan`               | Run integrity scan             |
| POST   | `/api/monitor/start`      | Start watchdog on directory    |
| POST   | `/api/monitor/stop`       | Stop watchdog                  |
| GET    | `/api/monitor/status`     | Monitoring status              |
| GET    | `/api/monitor/alerts`     | Fetch alert log                |
| POST   | `/api/report`             | Generate + save JSON report    |

---

## Installation & Run

```bash
# 1. Clone / unzip project
cd file_integrity_checker

# 2. Install dependencies
pip install -r requirements.txt

# 3. Start backend
python backend/app.py

# 4. Open frontend
# Simply open frontend/index.html in any modern browser
# Backend runs on http://localhost:5050
```

---

## Security Notes

- MD5 and SHA-1 are included for legacy compatibility only.
  **Use SHA-256 or SHA-512 for security-critical comparisons.**
- The backend accepts local file system paths — restrict access in production.
- For production deployment, add authentication middleware to the Flask app.
- Uploaded files are stored temporarily in `/uploads/` — clean periodically.

---

## Severity Classification

| Severity | Events                    | Meaning                            |
|----------|---------------------------|------------------------------------|
| CRITICAL | DELETED, TAMPERED         | File removed or hash changed       |
| HIGH     | MODIFIED                  | File write detected, not baselined |
| MEDIUM   | MOVED                     | File relocated                     |
| INFO     | CREATED                   | New file appeared                  |
