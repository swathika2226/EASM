# SentinelScope — External Attack Surface Mapping and Risk Reporting for Small Businesses

An AI-assisted External Attack Surface Management (EASM) and Business Risk Intelligence platform built with **FastAPI**, **MongoDB**, **React**, **Tailwind CSS**, **ReportLab**, and authorized non-invasive discovery/assessment integrations (**OWASP Amass**, **Certificate Transparency (`crt.sh`)**, **dnspython**, **Nmap**, **Nuclei**, and **NIST NVD 2.0**).

---

## Key Features & Upgraded Modules

1. **Shadow Asset Detection Engine** (`/api/shadow-assets`, `/client/shadow-assets`)
   - Passive subdomain discovery combining **OWASP Amass** and **Certificate Transparency (`crt.sh`)** logs.
   - Compares discovered infrastructure against registered `asset_inventory` and validates domain ownership/scope.
   - Performs authorized, non-invasive DNS (`A`, `AAAA`, `CNAME`, `MX`, `TXT`, SPF/DMARC, dangling CNAME), SSL/TLS certificate expiry, HTTP security header, and IP/CNAME duplicate-overlap checks.
   - **0–100 Confidence Scoring** and 5 classifications: `Verified Asset`, `Potential Shadow Asset`, `Unverified Asset`, `Potentially Abandoned Asset`, and `Newly Discovered Asset`.
   - Displays IP addresses, discovery source, first discovered & last seen dates, evidence, confidence score, risk level, uncertainty indicator, and recommended action.

2. **Business Impact Simulator** (`/api/business-impact`, `/client/business-impact`)
   - Translates technical findings into operational, customer, reputational, and regulatory business consequences.
   - Interactive business inputs: estimated daily revenue, employee count, customer count, critical business services, and downtime tolerance (hours).
   - Models **Low Impact Scenario**, **Moderate Impact Scenario**, and **High Impact Scenario** with explicit assumptions, methodology notes, and an illustrative disclaimer (never presenting modeled scenarios as guaranteed financial losses).

3. **Security Fix Priority Advisor** (`/api/priority-advisor`, `/client/priority-advisor`)
   - Scores findings (0–100) across 8 factors: severity, CVSS score, internet exposure, known exploitation evidence, asset criticality, business impact, finding confidence, and remediation availability.
   - Generates 7-part plain-English guidance per finding (*What is wrong, Why it matters, Affected asset, What to fix first, How to fix, How to verify, Expected improvement*).
   - Includes **Quick Wins**, **Critical Issues**, **Overdue Fixes**, **Before-and-After Risk Comparison**, and a **7-day / 30-day / 90-day Improvement Roadmap**.

4. **AI Security Assistant** (`/api/ai-assistant`, `/client/ai-assistant`)
   - Grounded strictly in live MongoDB records (business profile, domains, inventory, shadow assets, findings, CVEs, posture snapshots, maturity, remediation tasks, and reports).
   - Supports **Gemini** or **Groq** via environment variables (`GEMINI_API_KEY` / `GROQ_API_KEY`) plus a deterministic **Offline Evidence-Grounded Fallback Mode** when external LLM APIs are unavailable.

5. **Attack Surface Change Detection** (`/api/exposure-monitoring/{id}/diff`, `/client/change-detection`)
   - Captures snapshots in `attack_surface_changes` and compares latest vs prior assessments for newly discovered/removed assets, newly exposed ports, new/resolved findings, DNS/SSL changes, and posture score deltas with a chronological timeline.

6. **Security Posture Score (0–100)** (`/api/security-posture/{id}`, `/client/security-posture`)
   - Transparent weighted score across 7 technical dimensions: Vulnerability Findings (25%), External Asset Exposure (15%), SSL/TLS Configuration (15%), Shadow Assets (15%), HTTP Security Headers (10%), Email Security SPF/DMARC (10%), and Remediation Status (10%). Includes historical trend tracking and an explicit non-certification disclaimer.

7. **Automated Executive Summary & ReportLab PDFs** (`/api/executive-summary/{id}`, `/api/reports`)
   - Management-friendly summaries and downloadable PDF reports (`executive`, `technical`, `remediation`, `asset_exposure`) containing posture scores, impact scenarios, shadow exposure, and prioritized roadmaps.

8. **Remediation Verification Center** (`/api/remediation-tasks`, `/client/remediation-tracking`)
   - Supports owner assignment, progress states, non-invasive automated verification re-checks (`/verify-check`) comparing live HTTP/TLS/DNS state against original evidence, outcomes (`Verified Fixed`, `Pending Verification`, `Still Vulnerable`), full remediation history, and evidence-backed posture score updates.

9. **Security Alert Notifications** (`/api/notifications`, `/client/notifications`)
   - Automated alerts for shadow assets, critical findings, expiring SSL certificates, exposed sensitive ports, posture drops, and high-CVSS/KEV vulnerabilities with status tracking (`unread`, `read`, `acknowledged`, `resolved`).

10. **Business Security Maturity Assessment** (`/api/security-maturity`, `/client/security-maturity`)
    - 8-domain governance questionnaire (`Beginner`, `Developing`, `Intermediate`, `Advanced`) clearly distinguished from technically verified scan findings.

11. **Attack Surface Map & Vulnerability Intelligence** (`/client/attack-surface-map`, `/client/vulnerability-intelligence`, `/client/scan-history`)
    - Interactive SVG relationship diagram connecting organization -> domains -> assets -> findings, plus NIST NVD 2.0 CVE lookup and scan audit history.

---

## Setup & Local Development

### Prerequisites
- **Python 3.12+**
- **Node.js 20+ / npm**
- **MongoDB** (local `mongod` on `localhost:27017` or MongoDB Atlas URI)
- Optional external scanners: `amass`, `nmap`, `nuclei`

### 1. Backend Setup
```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
Copy-Item .env.example .env
# Edit backend/.env with MONGODB_URI, JWT_SECRET_KEY, and optional GEMINI_API_KEY / GROQ_API_KEY
.\.venv\Scripts\python.exe -m uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
```

### 2. Frontend Setup
```powershell
cd frontend
npm.cmd install
npm.cmd run dev
```
Open `http://localhost:5173/`.

### 3. Generate Sample Synthetic Assessment & PDF Report
All sample/demonstration data produced by the script below is **clearly labeled synthetic data** (not real-world detection performance):
```powershell
cd backend
.\.venv\Scripts\python.exe scripts/generate_sample_assessment.py
```
Outputs a complete sample executive PDF to `backend/storage/reports/sample_synthetic_easm_report.pdf`.

---

## Testing & Verification

### Backend Tests (`pytest` + `mongomock`)
```powershell
cd backend
.\.venv\Scripts\python.exe -m pytest -v
```

### Frontend Tests (`Vitest` + Testing Library) & Production Build
```powershell
cd frontend
npm.cmd test
npm.cmd run build
```

---

## Deployment Notes

### Option A: Streamlit Community Cloud (Included)
The repository is ready for one-click deployment on **Streamlit Community Cloud**:
- **Main file path**: `streamlit_app.py` (reuses `backend/app/services/*` directly)
- **Dependencies**: root `requirements.txt` (includes `streamlit>=1.41.0` and all backend packages)
- **Theme & server config**: `.streamlit/config.toml`
- **Secrets template**: `.streamlit/secrets.toml.example`

Steps to deploy on Streamlit Community Cloud:
1. Push this repository to GitHub.
2. In Streamlit Community Cloud, click **New app**, select your repository/branch, and set **Main file path** to `streamlit_app.py`.
3. Under **Advanced settings -> Secrets**, paste the keys from `.streamlit/secrets.toml.example` (`MONGODB_URI` pointing to MongoDB Atlas, `DATABASE_NAME`, `JWT_SECRET_KEY`, and optional `GEMINI_API_KEY` / `GROQ_API_KEY` / `NVD_API_KEY`).
   *(If `MONGODB_URI` is left unset, the app provides an explicit, clearly labeled in-memory Synthetic Demonstration Mode for previewing all workflows.)*

### Option B: FastAPI + React Production Deployment
- Set strong random `JWT_SECRET_KEY`, `COOKIE_SECURE=true`, and restricted `CORS_ORIGINS` in `backend/.env`.
- Run FastAPI behind HTTPS (Nginx / Caddy / cloud load balancer) with `uvicorn app.main:app --host 0.0.0.0 --port 8000 --workers 2`.
- Serve the built frontend (`frontend/dist/` from `npm run build`) via Nginx or static CDN with `VITE_API_BASE_URL` pointing to your HTTPS backend `/api` URL.
- Only authorize discovery/assessments on verified domains owned by the target organization.
