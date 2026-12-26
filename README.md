# Adaptive AI-Driven Behavioural Ransomware Detection and Automated Containment System

A local-first cybersecurity MVP that monitors sandboxed endpoint file-system activity, extracts behavioural time-window features, scores risk using a Random Forest model paired with transparent behavioural rules, and persists telemetry, detections, and alerts in SQLite.

---

## Project Overview

Traditional signature-based antivirus tools struggle against novel or polymorphic ransomware strains. This system addresses that gap by focusing on **behavioural telemetry**—such as rapid file modification bursts, unusual rename-to-modification ratios, and multi-extension activity—within a safe, local-first architecture.

### Key Features

#### Currently Implemented (Stages 1–4)
- **Endpoint Behavioural Monitoring (`Watchdog` + `psutil`):** Observes a dedicated sandbox directory (`data/samples/sandbox/`) for file creation, modification, renaming, and deletion events without reading or storing user file contents.
- **Controlled Telemetry Collection:** Queues, batches, and submits structured events to `POST /api/v1/events` with retry handling and path sanitization (rejecting path traversal and redacting user home prefixes).
- **Behavioural Feature Extraction:** Aggregates telemetry over configurable time windows (default `30s`, minimum `3` events) to compute 15 behavioural indicators (event frequencies, burst rate, rename/delete ratios, unique files/extensions, and size deltas).
- **AI/ML & Rule-Based Detection Engine:** Combines a `RandomForestClassifier` (`scikit-learn`) with transparent behavioural rules to classify windows as `Benign`, `Suspicious`, `High Risk`, or `Insufficient Data` with human-readable explanations and window deduplication.
- **SQLite Persistence (`SQLAlchemy`):** Stores `EndpointEvent`, `DetectionResult`, `Alert`, `Incident`, and `ModelMetadata` records.
- **React + Vite Console:** Displays live backend health, database record counts, monitoring state, and ML model training status from `/api/v1/health`.
- **Safe Behavioural Simulation:** Includes `scripts/simulate_behaviour.py` to generate disposable, self-cleaning file activity inside `data/samples/sandbox/`.

#### Planned (Future Stages)
- Adaptive policy-driven risk assessment tuning and analyst feedback loop.
- Safe automated containment workflow (simulation and administrator-approval modes).
- Expanded React dashboard views for live events, alerts, incidents, and model controls.
- Full end-to-end integration test suite across UI and containment workflows.

---

## Technology Stack

- **Backend:** Python `3.14+`, FastAPI, Uvicorn, SQLAlchemy, Pydantic, Pydantic Settings
- **Database:** SQLite
- **Machine Learning & Data:** Scikit-learn, Pandas, NumPy, Joblib
- **Endpoint Monitoring:** Watchdog, psutil, HTTPX
- **Frontend:** React 19, Vite 6
- **Testing:** Pytest

---

## Architecture

```text
Endpoint Monitoring (Watchdog + psutil)
        │
        ▼
Telemetry Collection (Batched POST /api/v1/events)
        │
        ▼
Feature Extraction (30s Time-Window Aggregation)
        │
        ▼
ML Detection (Random Forest) + Transparent Behavioural Rules
        │
        ▼
Risk Scoring & Alert Generation (SQLite: DetectionResult & Alert)
        │
        ▼
Incident Response (Planned) ──► React Dashboard (Status & Health)
```

---

## Installation and Execution (Windows)

### 1. Backend Setup

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
copy .env.example .env
uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```

- **Backend Health Check:** `http://127.0.0.1:8000/api/v1/health`
- **Interactive API Docs (Swagger UI):** `http://127.0.0.1:8000/docs`

### 2. Frontend Setup

```powershell
cd frontend
npm install
npm run dev
```

- **Frontend URL:** `http://127.0.0.1:5173`

### 3. Training the Baseline ML Model & Running Safe Simulation

```powershell
# Train the baseline Random Forest model on synthetic behavioural scenarios:
Invoke-RestMethod -Uri "http://127.0.0.1:8000/api/v1/detection/train" -Method Post

# Start sandbox monitoring:
Invoke-RestMethod -Uri "http://127.0.0.1:8000/api/v1/monitoring/start" -Method Post

# Run the harmless behavioural simulator inside data/samples/sandbox/:
.\backend\.venv\Scripts\python.exe scripts\simulate_behaviour.py
```

---

## Testing

Run the automated backend test suite (uses isolated temporary SQLite databases):

```powershell
cd backend
.\.venv\Scripts\pytest.exe -v
```

- **Verified Test Result:** `19 passed` covering database CRUD/relationships, event ingestion & retrieval, dashboard summary, alert acknowledgement, incident retrieval, system status, Watchdog monitoring lifecycle, feature extraction, synthetic model training/loading, detection classification, and deduplication.
- **Frontend Build:** `npm run build` in `frontend/` passes cleanly.

---

## ML Model Evaluation

The baseline `RandomForestClassifier` (`rf-behavioural-baseline` v`0.1.0`) is trained on a reproducible, clearly labelled synthetic behavioural dataset (`synthetic_behavioural_v1`, `360` samples across benign and suspicious scenarios) using a stratified `80/20` train/test split (`random_state=42`).

- **Synthetic Holdout Metrics:** `accuracy=1.0`, `precision=1.0`, `recall=1.0`, `f1_score=1.0`.
- **Important Disclaimer:** These metrics reflect synthetic behavioural scenarios used for proof-of-concept pipeline verification only. They do **not** represent real-world ransomware detection accuracy.
- Trained `.joblib` artifacts are excluded from Git via `.gitignore` and can be reproduced anytime via `POST /api/v1/detection/train`. If no trained model is present, the detection engine safely falls back to transparent rule-based assessment.

---

## Safety and Limitations

- **Sandbox-Only Monitoring:** Defaults strictly to `data/samples/sandbox/`. Personal directories (Desktop, Documents, Home) are never monitored by default.
- **No File Content Storage:** Only file metadata (path, extension, size, timestamps) is recorded; user file contents are never read or stored.
- **Simulation-Only Design:** No encryption payloads, process termination, or destructive file operations exist in this codebase.
- **Prototype Scope:** Intended as a local-first MVP and research prototype, not a production-grade EDR solution.
