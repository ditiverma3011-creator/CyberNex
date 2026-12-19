# NexShield — Detect. Explain. Protect.

**NexShield** is an integrated cybersecurity threat-analysis web platform combining a unified Flask backend (`NexShield_completebackend.py`) with a single-file responsive web frontend (`NexShield_completefrontend.html`), launched together through `run_nexshield.py`.

It provides **34 specialized security tools** covering SMS/WhatsApp/UPI scams, phishing links, fake jobs and student schemes, domain lookalikes, privacy pattern checks, QR payload inspection, post-fraud recovery guidance, a Cyber Safety Assistant, user authentication with activity tracking, and a role-protected Admin Supervision Dashboard.

> **Safety Notice:** Even a **LOW** risk result does **not** guarantee that a message, link, email, or offer is safe. Always verify senders, payment requests, and websites independently through official channels. Never submit real passwords, OTPs, PINs, CVVs, or full government ID numbers into web forms.

---

## Table of Contents

1. [Project Structure](#project-structure)
2. [Quick Start](#quick-start)
3. [System Architecture & End-to-End Flow](#system-architecture--end-to-end-flow)
4. [Frontend Design Details](#frontend-design-details)
5. [Backend Design Details](#backend-design-details)
6. [Authentication & Single-Admin Flow](#authentication--single-admin-flow)
7. [Complete Tool & API Reference](#complete-tool--api-reference)
8. [Database Schema](#database-schema)
9. [Environment Configuration (Optional AWS & Security)](#environment-configuration-optional-aws--security)
10. [Sample Tests to Verify the Project](#sample-tests-to-verify-the-project)
11. [Troubleshooting](#troubleshooting)

---

## Project Structure

```text
NexShield Backend/
├── run_nexshield.py                # Unified runner: checks dependencies, initializes DB, starts server & opens browser
├── NexShield_completebackend.py    # Unified Flask backend: 30+ API routes, auth, RBAC, admin panel, SQLite/AWS layer
├── NexShield_completefrontend.html # Integrated single-page frontend UI (landing, auth, 34 tools, user & admin dashboards)
├── nexshield.db                    # Auto-created local SQLite database (history, users, user_activity)
└── README.md                       # Project documentation, design flows, and sample tests
```

---

## Quick Start

### Prerequisites
- Python **3.10+** (tested on Python 3.15.3)
- Required Python packages:

```powershell
python -m pip install flask flask-cors itsdangerous werkzeug
```

*(Optional for AWS features: `boto3`, `apig-wsgi`.)*

### Run the Integrated Application

```powershell
python run_nexshield.py
```

`run_nexshield.py` will:
1. Verify `NexShield_completebackend.py`, `NexShield_completefrontend.html`, and required Python packages exist.
2. Initialize the database (`nexshield.db`) automatically.
3. Start Flask on `http://127.0.0.1:5000` and open it in your default browser.

### Runner CLI Options

| Command | Description |
| :--- | :--- |
| `python run_nexshield.py` | Start on `127.0.0.1:5000` and auto-open browser |
| `python run_nexshield.py --no-browser` | Start server without opening the browser |
| `python run_nexshield.py --port 8080` | Run on a custom port |
| `python run_nexshield.py --host 0.0.0.0 --port 5000` | Bind on all local network interfaces |
| `python run_nexshield.py --debug` | Enable Flask debug mode (local development only) |

### Key URLs When Running

| URL | Purpose |
| :--- | :--- |
| `http://127.0.0.1:5000/` (or `/app`) | Integrated NexShield Web App (Frontend UI) |
| `http://127.0.0.1:5000/admin` | Standalone built-in Admin Supervision Page (Flask template) |
| `http://127.0.0.1:5000/api` | JSON overview of backend features and route groups |
| `http://127.0.0.1:5000/api/health` | Health check endpoint (`{"status": "Online", "success": true}`) |

### Optional Direct Backend Commands

```powershell
# Run backend directly without browser launch
python NexShield_completebackend.py

# Dry-run SQLite-to-DynamoDB migration preview
python NexShield_completebackend.py --migrate-dynamodb

# Execute migration after creating a verified .db.bak backup
python NexShield_completebackend.py --migrate-dynamodb --execute
```

---

## System Architecture & End-to-End Flow

When started via `run_nexshield.py`, Flask serves **both** the frontend HTML and all REST JSON APIs from the **same origin** (`http://127.0.0.1:5000`). Same-origin serving avoids CORS issues and enables `HttpOnly` auth cookies alongside `Authorization: Bearer <token>` headers.

```mermaid
flowchart LR
    User["End User / Admin (Browser)"] -->|"GET / or /app"| Flask["Flask Server\n(NexShield_completebackend.py)"]
    Flask -->|"Serves HTML/CSS/JS"| UI["Single-Page UI\n(NexShield_completefrontend.html)"]
    UI -->|"fetch() /api/*\n(Cookie + Bearer Token)"| Flask

    subgraph Backend["Backend Processing Pipeline"]
        Flask --> Auth["Auth & RBAC Layer\n(itsdangerous + Werkzeug hash)"]
        Flask --> Detectors["Rule, URL, Domain & Helper\nAnalyzers (34 Tools)"]
        Flask --> Logger["Structured JSON Logger\n(PII Redaction)"]
    end

    Detectors -->|"Default Local Storage"| SQLite[("SQLite\nnexshield.db")]
    Detectors -.->|"Optional (STORAGE_BACKEND=dynamodb)"| Dynamo["Amazon DynamoDB"]
    Detectors -.->|"Optional (ENABLE_S3_REPORTS=true)"| S3["Amazon S3 (Private AES256)"]
    Logger -.->|"Optional"| CW["Amazon CloudWatch Logs"]
    Auth -.->|"Optional"| SM["AWS Secrets Manager"]
    Detectors -.->|"Optional (ENABLE_AWS_TEXTRACT=true)"| OCR["AWS Textract OCR"]
```

### Request-to-Result Analysis Flow

```mermaid
flowchart TD
    A["User selects tool in\nSecurity Tools Catalogue"] --> B["Enters input (or clicks\nLoad Sample Input)"]
    B --> C["Frontend maps tool ID via TOOL_API_MAP\n(qr-scanner smart-routes by prefix)"]
    C --> D["POST /api/<endpoint>\nwith JSON payload"]
    D --> E{"Input valid?\n(non-empty, <= 10,000 chars)"}
    E -- "No" --> F["400 JSON error\nshown inline + toast"]
    E -- "Yes" --> G["Analyzer scores keywords, URLs,\nlookalikes, UPI/OTP/domain cues"]
    G --> H["Score clamped 0-100\nLow (0-34) | Medium (35-69) | High (70-100)"]
    H --> I{"Tool stores history?"}
    I -- "Yes (risk detectors)" --> J["Save summary to analysis_history\n(no sensitive privacy text saved)"]
    I -- "No (privacy-check, assistant, recovery)" --> K["Skip history table"]
    J --> L["If logged in: log event in user_activity"]
    K --> L
    L --> M["Return structured JSON response"]
    M --> N["Frontend renders risk meter, badge,\nfindings, recommendation & safety notice"]
```

---

## Frontend Design Details

`NexShield_completefrontend.html` is a self-contained single-page application (HTML + CSS + vanilla JS) with a dark cybersecurity SaaS theme (emerald `#10C995` and cyan `#45E6D0` accents, responsive grids, mobile navigation drawers, toast notifications, and modal dialogs).

### Application Views & Navigation Flow

```mermaid
flowchart TD
    Landing["Landing View\n(Hero, Live Backend Status,\nFeatures, How It Works, Privacy)"]
    Landing -->|"Get Started / Register"| Reg["User Registration\n(USER role only)"]
    Landing -->|"Sign In"| Login["User Sign In"]
    Landing -->|"Quick Scan — No Account"| Guest["User Workspace\n(Guest Mode — no personal activity log)"]
    Login -->|"Forgot password?"| Forgot["Password Recovery Notice"]
    Login -->|"Admin Login"| AdminLogin["Designated Admin Portal\n(+ First-Time Setup if no admin exists)"]

    Reg -->|"201 Created"| UserWS["User Workspace"]
    Login -->|"200 OK"| UserWS
    AdminLogin -->|"200 OK & role=admin"| AdminWS["Admin Supervision Workspace"]

    subgraph UserWS["User Workspace Tabs"]
        U1["Dashboard (Live KPIs + Quick Tools)"]
        U2["Security Tools (34 Tools + Workbench)"]
        U3["Analysis History (Filterable /api/history)"]
        U4["My Activity (Live /api/my-activity)"]
        U5["AI Cyber Assistant (/api/cyber-assistant)"]
        U6["Settings (Session Display Preferences)"]
    end

    subgraph AdminWS["Admin Workspace Tabs"]
        A1["Admin Overview (Live KPIs + Activity Feed)"]
        A2["User Management (Search & Inspect Users)"]
        A3["Activity Monitoring (Filter Login & Scans)"]
        A4["Threat Analytics (4 Live SVG Charts)"]
        A5["Security Reports (Aggregated Summaries)"]
        A6["Platform Settings & Admin Profile"]
    end
```

### Key Frontend Implementation Details
- **Auto-detected API base URL:** Uses relative same-origin paths (`""`) when loaded over `http://` or `https://`, and falls back to `http://127.0.0.1:5000` if opened directly via `file://`.
- **Token + Cookie Auth:** Stores the signed token in `sessionStorage` (`nexshield_auth_token`) and sends both `Authorization: Bearer <token>` and `credentials: "include"` on every `apiFetch()` call.
- **Session Restoration:** On page load, automatically checks `GET /api/health` (updates the `Backend Live` / `Backend Offline` badge) and `GET /api/auth/me` (restores authenticated session if active).
- **Dynamic Input Modes:** Each tool declares a `mode` (`text`, `url`, `domain`, `email`, `email_sender`, `upi`, `offer`, `recruiter`, `certificate`, `privacy`, `qr`, `recovery`, `assistant_redirect`) so the workbench renders tailored form fields, local file/QR previews, and sample inputs.
- **Smart QR Routing:** Because QR payloads can be payment strings, URLs, or plain text, `qr-scanner` inspects the decoded input client-side and dispatches it to:
  - `upi://...` -> `POST /api/upi-fraud`
  - `http://...`, `https://...`, `www....` -> `POST /api/phishing-detection`
  - Anything else -> `POST /api/scam-detection`
- **Live Admin Charts (No external chart library):** Renders 4 custom inline SVG charts calculated directly from `/api/history`: Risk Distribution donut, 7-Day Analysis Trend area chart, Top Tool Usage bars, and Risk/User Breakdown vertical bars.
- **XSS-Safe Rendering:** All dynamic values rendered into HTML pass through `escapeHtml()`.

---

## Backend Design Details

`NexShield_completebackend.py` is organized into **15 logical sections**:

1. **Environment & AWS Configuration** — Loads optional `.env` values without overriding OS env vars; configures SQLite vs. DynamoDB, S3, CloudWatch, and Secrets Manager.
2. **CloudWatch Structured Logging** — JSON formatter (`JsonFormatter`) with automatic redaction (`SENSITIVE_KEY_PATTERN`) for keys containing `password`, `otp`, `pin`, `secret`, `token`, `aadhaar`, `pan`, `account`, `phone`, `email`, `api_key`, etc.
3. **Optional AWS Secrets Manager** — Fetches JSON key/value secrets on startup only when `ENABLE_SECRETS_MANAGER=true`.
4. **Flask App Initialization** — Sets `MAX_CONTENT_LENGTH` (1 MB payload cap), configures CORS for `/api/*`, and logs request completion metadata.
5. **Database Layer** — Unified SQLite (default) + optional DynamoDB adapter with automatic SQLite fallback (`SQLITE_FALLBACK_ON_AWS_ERROR=true`).
6. **Optional S3 Private Report Archival** — Uploads sanitized non-PII JSON reports with `AES256` server-side encryption when `ENABLE_S3_REPORTS=true` (privacy checks are never uploaded).
7. **User Auth & Activity Supervision Helpers** — Werkzeug password hashing (`generate_password_hash` / `check_password_hash`), `itsdangerous.URLSafeTimedSerializer` signed tokens, `HttpOnly` cookie + Bearer/X-Auth-Token extraction, and `user_activity` logging.
8. **Core Analysis Helpers & Phase 2/3/4 Rule Engines** — Keyword/phrase scoring, URL/TLD/IP/shortener inspection, homoglyph/lookalike domain detection, free webmail checks, optional AWS Textract OCR, recruiter & certificate checks, and smart scam recovery checklist builder.
9. **Auth & Activity API Routes** — `/api/auth/*`, `/api/my-activity`.
10. **Admin Supervision Dashboard** — `/api/admin/*` JSON endpoints plus built-in `/admin` live HTML console.
11. **Core NexShield API Endpoints** — Original 6 core tools (`/api/scam-detection`, `/api/phishing-detection`, `/api/job-scam-detection`, `/api/privacy-check`, `/api/email-analysis`, `/api/cyber-assistant`).
12. **Extended Phase 2, 3 & 4 Endpoints** — 17 rule-based text detectors, 5 domain detectors, plus `/api/email-scam`, `/api/offer-letter-scam`, `/api/recruiter-verification`, `/api/certificate-verification`, `/api/scam-recovery`, `/api/history`, `/api/health`, `/api`, `/` & `/app`.
13. **Error Handling** — Clean JSON responses for `404`, `405`, `413`, generic `HTTPException`, and unexpected `500` errors.
14. **SQLite-to-DynamoDB Migration Helper** — Dry-run by default; creates and verifies a timestamped `.db.bak` backup before writing to DynamoDB.
15. **AWS Lambda Handler & Startup** — Exposes `lambda_handler` (via `apig-wsgi` when installed) and CLI entrypoint for local serving or migration.

### Risk Scoring Thresholds

Implemented in `get_risk_level(score)` (scores are clamped to `0–100`):

| Score Range | Risk Level | Backend Recommendation |
| :--- | :--- | :--- |
| `0 – 34` | `Low` | Low warning signs detected; still verify independently before trusting. |
| `35 – 69` | `Medium` | Be careful. Verify the source and check the information before taking action. |
| `70 – 100` | `High` | Avoid clicking suspicious links, sharing personal information or making payments. Verify the source independently. |

---

## Authentication & Single-Admin Flow

NexShield enforces strict separation between standard public users (`role="user"`) and the single designated administrator (`role="admin"`):

```mermaid
sequenceDiagram
    participant U as Browser UI
    participant B as Flask Backend
    participant DB as SQLite / DynamoDB

    Note over U,DB: Public Registration (Always USER role)
    U->>B: POST /api/auth/register {username, email, password}
    B->>DB: Insert user with role="user" & hashed password
    B-->>U: 201 {token, user} + Set-Cookie: cr_auth_token (HttpOnly)

    Note over U,DB: First-Time Admin Setup (Only when 0 admins exist)
    U->>B: GET /api/auth/admin-status
    B-->>U: 200 {admin_exists: false}
    U->>B: POST /api/auth/bootstrap-admin {username, email, password}
    B->>DB: Insert single admin (role="admin")
    B-->>U: 201 {token, user}
    Note over B: Any later bootstrap call without ADMIN_BOOTSTRAP_KEY returns 403

    Note over U,DB: Role-Based Access Check
    U->>B: GET /api/admin/dashboard (regular user token)
    B-->>U: 403 {error: "Admin privileges required."}
    U->>B: GET /api/admin/dashboard (admin token or X-Admin-Key)
    B-->>U: 200 {summary, recent_logins, recent_activities, users}
```

- **Username rule:** `3–32` characters matching `^[A-Za-z0-9_.-]{3,32}$` (no spaces).
- **Password rule:** `8–128` characters (stored only as a salted Werkzeug hash).
- **Token TTL:** Configurable via `AUTH_TOKEN_TTL_SECONDS` (default: `86400` seconds / 24 hours).
- **Privacy guarantee:** `user_activity` records only action type, endpoint, category, score, level, IP, and safe summary—never raw submitted passwords, OTPs, or privacy-check text.

---

## Complete Tool & API Reference

### A. System, Auth & Admin Routes

| Method | Endpoint | Auth | Purpose |
| :--- | :--- | :--- | :--- |
| `GET` | `/`, `/app` | Public | Serves integrated frontend (`NexShield_completefrontend.html`) |
| `GET` | `/admin` | Public page (API gated) | Built-in standalone Admin Supervision page |
| `GET` | `/api` | Public | JSON overview of features and route groups |
| `GET` | `/api/health` | Public | Server online status check |
| `GET` | `/api/history` | Public | Retrieves up to 100 latest `analysis_history` rows |
| `POST` | `/api/auth/register` | Public | Registers a new `user` account |
| `POST` | `/api/auth/login` | Public | Signs in via `username`, `email`, or `identifier` |
| `POST` | `/api/auth/logout` | Optional | Logs logout event and clears auth cookie |
| `GET` | `/api/auth/me` | Authenticated | Returns current user profile + 20 recent activities |
| `GET` | `/api/auth/admin-status` | Public | Returns `{ "admin_exists": true/false }` |
| `POST` | `/api/auth/bootstrap-admin` | First-run or `bootstrap_key` | Initializes the single designated admin account |
| `GET` | `/api/my-activity` | Authenticated | Returns up to 50 personal activity records |
| `GET` | `/api/admin/dashboard` | Admin / `X-Admin-Key` | Summary KPIs, recent logins, activities, and users |
| `GET` | `/api/admin/users` | Admin / `X-Admin-Key` | Full user list with activity counts |
| `GET` | `/api/admin/activities` | Admin / `X-Admin-Key` | Filterable activity log (`?username=...&limit=100`) |

### B. All 34 Integrated Security Tools

| Category | Frontend Tool | Backend Endpoint (`POST`) | Primary JSON Field(s) |
| :--- | :--- | :--- | :--- |
| **Scam & Communication (15)** | Scam Detection | `/api/scam-detection` | `message` |
| | Phishing Detection | `/api/phishing-detection` | `url` |
| | Job Scam Detection | `/api/job-scam-detection` | `job_offer` |
| | Email Analysis | `/api/email-analysis` | `email` |
| | Email Scam Detection | `/api/email-scam` | `subject`, `body` |
| | Delivery Scam | `/api/delivery-scam` | `message` |
| | SMS Fraud | `/api/sms-fraud` | `message` |
| | WhatsApp Fraud | `/api/whatsapp-fraud` | `message` |
| | Lottery Scam | `/api/lottery-scam` | `message` |
| | OTP Scam | `/api/otp-scam` | `message` |
| | Customer Care Scam | `/api/customer-care-scam` | `message` |
| | Investment Scam | `/api/investment-scam` | `message` |
| | Loan Scam | `/api/loan-scam` | `message` |
| | Refund Scam | `/api/refund-scam` | `message` |
| | UPI Fraud | `/api/upi-fraud` | `message` |
| **Education & Employment (10)** | Internship Scam | `/api/internship-scam` | `message` |
| | Scholarship Scam | `/api/scholarship-scam` | `message` |
| | Admission Scam | `/api/admission-scam` | `message` |
| | Course Scam | `/api/course-scam` | `message` |
| | Training Institute Scam | `/api/training-institute-scam` | `message` |
| | Placement Scam | `/api/placement-scam` | `message` |
| | Freelancing Scam | `/api/freelancing-scam` | `message` |
| | Offer Letter Scam | `/api/offer-letter-scam` | `offer_letter` *(optional `image_base64`)* |
| | Recruiter Verification | `/api/recruiter-verification` | `email`, `company`, `message` *(optional `phone`)* |
| | Certificate Verification | `/api/certificate-verification` | `certificate_id`, `issuer`, `url` |
| **Website & Domain (5)** | Company Website Check | `/api/company-website` | `url` |
| | Website Trust Check | `/api/website-trust` | `url` |
| | Short URL Scan | `/api/short-url-scan` | `url` |
| | Fake Banking Website | `/api/fake-banking-website` | `url` |
| | Domain Lookalike | `/api/domain-lookalike` | `domain` |
| **Additional Tools (4)** | Privacy Check | `/api/privacy-check` | `text` |
| | QR Code Scanner | Smart-routes to `/api/upi-fraud`, `/api/phishing-detection`, or `/api/scam-detection` | Decoded string |
| | Cyber Assistant | `/api/cyber-assistant` | `question` |
| | Scam Recovery Guidance | `/api/scam-recovery` | `incident`, `amount` |

---

## Database Schema

Default local database: `nexshield.db` (SQLite). Three tables are automatically created on startup:

### `analysis_history`
| Column | Type | Notes |
| :--- | :--- | :--- |
| `id` | `INTEGER PRIMARY KEY AUTOINCREMENT` | Unique record ID |
| `category` | `TEXT NOT NULL` | Tool/detector category label |
| `risk_score` | `INTEGER NOT NULL` | `0–100` |
| `risk_level` | `TEXT NOT NULL` | `Low`, `Medium`, or `High` |
| `summary` | `TEXT NOT NULL` | Non-PII summary string |
| `created_at` | `TEXT NOT NULL` | UTC ISO-8601 timestamp |

### `users`
| Column | Type | Notes |
| :--- | :--- | :--- |
| `id` | `INTEGER PRIMARY KEY AUTOINCREMENT` | Unique user ID |
| `username` | `TEXT NOT NULL UNIQUE` | `3–32` chars (`[A-Za-z0-9_.-]`) |
| `email` | `TEXT NOT NULL UNIQUE` | Stored lowercase |
| `password_hash` | `TEXT NOT NULL` | Werkzeug salted password hash |
| `role` | `TEXT NOT NULL DEFAULT 'user'` | `user` or `admin` |
| `is_active` | `INTEGER NOT NULL DEFAULT 1` | `1` = active, `0` = deactivated |
| `created_at` | `TEXT NOT NULL` | UTC ISO-8601 timestamp |
| `last_login_at` | `TEXT` | Updated on each login |

### `user_activity`
| Column | Type | Notes |
| :--- | :--- | :--- |
| `id` | `INTEGER PRIMARY KEY AUTOINCREMENT` | Activity ID |
| `user_id` | `INTEGER` | Nullable for failed/anonymous logins |
| `username` | `TEXT NOT NULL` | Actor username or `anonymous` |
| `action_type` | `TEXT NOT NULL` | `REGISTER`, `LOGIN`, `LOGIN_FAILED`, `LOGOUT`, `ADMIN_BOOTSTRAP`, `ANALYSIS` |
| `endpoint` | `TEXT NOT NULL` | API route path |
| `category` | `TEXT` | Optional detector category |
| `risk_score` | `INTEGER` | Optional risk score |
| `risk_level` | `TEXT` | Optional risk level |
| `details` | `TEXT` | Truncated sanitized detail (max 300 chars) |
| `ip_address` | `TEXT` | Client IP address |
| `created_at` | `TEXT NOT NULL` | UTC ISO-8601 timestamp |

---

## Environment Configuration (Optional AWS & Security)

You can place any of these in a local `.env` file (or OS environment variables). None are required to run locally with SQLite.

| Variable | Default | Description |
| :--- | :--- | :--- |
| `HOST` | `127.0.0.1` | Bind host address |
| `PORT` | `5000` | Server port |
| `FLASK_DEBUG` | `false` | Enable Flask debug mode |
| `APP_ENV` | `local` | Environment label |
| `DATABASE_PATH` | `nexshield.db` | SQLite database file path (`/tmp/` in Lambda) |
| `APP_SECRET_KEY` | Random ephemeral hex | Token signing secret (**set a fixed secret in production**) |
| `AUTH_TOKEN_TTL_SECONDS` | `86400` | Signed token expiry (seconds) |
| `ALLOWED_ORIGINS` | `localhost/127.0.0.1` on ports `3000`, `5173`, `5000` | Comma-separated CORS origins for `/api/*` |
| `ADMIN_USERNAME` / `ADMIN_EMAIL` / `ADMIN_PASSWORD` | Unset | Optional automatic admin creation if no admin exists yet |
| `ADMIN_BOOTSTRAP_KEY` | Unset | Secret required to call `/api/auth/bootstrap-admin` after first admin exists |
| `ADMIN_API_KEY` | Unset | Optional header key (`X-Admin-Key`) for admin API automation |
| `STORAGE_BACKEND` | `sqlite` | `sqlite` or `dynamodb` |
| `AWS_REGION` / `AWS_DEFAULT_REGION` | `ap-south-1` | AWS region for optional cloud services |
| `DYNAMODB_TABLE_NAME` | `nexshield_analysis_history` | DynamoDB table name |
| `DYNAMODB_ENDPOINT_URL` | Unset | Optional local DynamoDB endpoint |
| `SQLITE_FALLBACK_ON_AWS_ERROR` | `true` | Fall back to SQLite if DynamoDB fails |
| `ENABLE_S3_REPORTS` | `false` | Archive sanitized non-PII JSON reports to S3 |
| `S3_REPORTS_BUCKET` | Unset | Target private S3 bucket name |
| `S3_REPORTS_PREFIX` | `reports/` | S3 object prefix |
| `ENABLE_CLOUDWATCH_LOGS` | `false` | Push structured JSON logs to CloudWatch |
| `CLOUDWATCH_LOG_GROUP` | `/nexshield/backend` | CloudWatch log group |
| `CLOUDWATCH_LOG_STREAM` | `flask-app` | CloudWatch log stream |
| `ENABLE_SECRETS_MANAGER` | `false` | Load JSON runtime secrets from AWS Secrets Manager |
| `AWS_SECRET_NAME` | Unset | Secrets Manager secret name |
| `ENABLE_AWS_TEXTRACT` | `false` | Enable AWS Textract OCR on `/api/offer-letter-scam` |

---

## Sample Tests to Verify the Project

Make sure the server is running (`python run_nexshield.py --no-browser`) before running the live PowerShell tests below.

### 1. Quick Health & Route Checks (PowerShell)

```powershell
# Health check
Invoke-RestMethod -Uri "http://127.0.0.1:5000/api/health"

# Check whether an admin account already exists
Invoke-RestMethod -Uri "http://127.0.0.1:5000/api/auth/admin-status"

# API overview
Invoke-RestMethod -Uri "http://127.0.0.1:5000/api"

# Verify frontend HTML is served at /
(Invoke-WebRequest -Uri "http://127.0.0.1:5000/" -UseBasicParsing).StatusCode
```

### 2. Sample Detector API Tests (PowerShell)

```powershell
# 2a. Scam Message Detection (expect risk_level + reasons)
Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:5000/api/scam-detection" `
  -ContentType "application/json" `
  -Body '{"message":"URGENT: Your bank KYC is suspended! Share OTP 482910 immediately at http://kyc-alert.xyz"}'

# 2b. Fake Banking Website (expect High risk)
Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:5000/api/fake-banking-website" `
  -ContentType "application/json" `
  -Body '{"url":"https://sb1-netbanking-kyc.xyz/login"}'

# 2c. Short URL Scan (expect High risk)
Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:5000/api/short-url-scan" `
  -ContentType "application/json" `
  -Body '{"url":"https://bit.ly/claim-bonus?redirect=http://evil-login.xyz"}'

# 2d. Delivery Scam (expect High risk)
Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:5000/api/delivery-scam" `
  -ContentType "application/json" `
  -Body '{"message":"Parcel held due to incomplete address. Pay Rs 25 redelivery fee at http://parcel-track.xyz"}'

# 2e. Recruiter Verification (free webmail + Telegram red flags)
Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:5000/api/recruiter-verification" `
  -ContentType "application/json" `
  -Body '{"email":"hr.tcs.careers@gmail.com","company":"Tata Consultancy","message":"Contact on Telegram and pay deposit"}'

# 2f. Privacy Check (detects email & phone; content is NOT saved to history)
Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:5000/api/privacy-check" `
  -ContentType "application/json" `
  -Body '{"text":"Demo sample: contact demo.user@example.com or 9876543210"}'

# 2g. Scam Recovery Guidance (returns recovery steps + official helplines)
Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:5000/api/scam-recovery" `
  -ContentType "application/json" `
  -Body '{"incident":"UPI fraud: paid Rs 2000 for fake job and shared OTP","amount":"2000"}'

# 2h. Cyber Safety Assistant
Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:5000/api/cyber-assistant" `
  -ContentType "application/json" `
  -Body '{"question":"How do I spot a phishing link?"}'

# 2i. Domain Lookalike Detection
Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:5000/api/domain-lookalike" `
  -ContentType "application/json" `
  -Body '{"domain":"g00gle-secure.com"}'

# 2j. Validation error check (expect HTTP 400)
Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:5000/api/scam-detection" `
  -ContentType "application/json" `
  -Body '{"message":""}'
```

*(On macOS/Linux/Git Bash, equivalent `curl` test:)*
```bash
curl -X POST http://127.0.0.1:5000/api/fake-banking-website \
  -H "Content-Type: application/json" \
  -d '{"url":"https://sb1-netbanking-kyc.xyz/login"}'
```

### 3. Automated Smoke Test Script (Isolated Temp DB — Keeps `nexshield.db` Clean)

Run this one-liner from the project folder to test **16 detector endpoints**, **user registration**, **activity tracking**, **admin RBAC (`403` vs `200`)**, and the **single-admin bootstrap lock** against a temporary SQLite database:

```powershell
python -c "
import os, tempfile, NexShield_completebackend as b

fd, tmp_db = tempfile.mkstemp(suffix='.db'); os.close(fd)
b.DATABASE = tmp_db; b.initialize_database()
c = b.app.test_client()

tests = [
    ('/api/scam-detection', {'message': 'URGENT KYC suspended share OTP 123456'}),
    ('/api/phishing-detection', {'url': 'http://paypa1-secure.xyz/login'}),
    ('/api/job-scam-detection', {'job_offer': 'Work from home pay Rs 999 registration fee'}),
    ('/api/email-analysis', {'email': 'Urgent account suspended click the link'}),
    ('/api/email-scam', {'subject': 'Account Suspended', 'body': 'support@gmail.com click link'}),
    ('/api/upi-fraud', {'message': 'UPI ID: prize@ybl | pay Rs 499 advance'}),
    ('/api/delivery-scam', {'message': 'Parcel held pay Rs 25 redelivery fee'}),
    ('/api/offer-letter-scam', {'offer_letter': 'Pay Rs 2500 laptop deposit'}),
    ('/api/recruiter-verification', {'email': 'hr@gmail.com', 'company': 'TCS', 'message': 'Telegram only'}),
    ('/api/certificate-verification', {'certificate_id': 'CERT-1234', 'issuer': 'Test Org', 'url': 'http://verify.xyz'}),
    ('/api/domain-lookalike', {'domain': 'g00gle-secure.com'}),
    ('/api/short-url-scan', {'url': 'https://bit.ly/claim?redirect=http://evil.xyz'}),
    ('/api/fake-banking-website', {'url': 'https://sb1-netbanking-kyc.xyz/login'}),
    ('/api/privacy-check', {'text': 'Contact demo@example.com or 9876543210'}),
    ('/api/scam-recovery', {'incident': 'UPI / Financial Fraud: paid Rs 2000', 'amount': '2000'}),
    ('/api/cyber-assistant', {'question': 'How do I spot phishing?'}),
]
for ep, payload in tests:
    r = c.post(ep, json=payload)
    assert r.status_code == 200 and r.get_json().get('success') is True, (ep, r.status_code)
    print('PASS:', ep, r.get_json().get('risk_level', 'OK'))

u = c.post('/api/auth/register', json={'username':'test_user','email':'t@example.com','password':'Password123!'})
assert u.status_code == 201; utok = u.get_json()['token']
assert c.get('/api/my-activity', headers={'Authorization':'Bearer '+utok}).status_code == 200
assert c.get('/api/admin/dashboard', headers={'Authorization':'Bearer '+utok}).status_code == 403

a = c.post('/api/auth/bootstrap-admin', json={'username':'test_admin','email':'adm@example.com','password':'AdminPassword123!'})
assert a.status_code == 201; atok = a.get_json()['token']
assert c.get('/api/admin/dashboard', headers={'Authorization':'Bearer '+atok}).status_code == 200
assert c.post('/api/auth/bootstrap-admin', json={'username':'second','email':'s@example.com','password':'Password123!'}).status_code == 403

os.remove(tmp_db)
print('ALL SMOKE TESTS PASSED')
"
```

### 4. Manual End-to-End UI Test Checklist

1. **Landing Page:** Open `http://127.0.0.1:5000/` and verify the hero status badge switches from `Checking Backend...` to **`Backend Live`**.
2. **Guest Quick Scan:** Click **Quick Scan — No Account** → open **Fake Banking Website Detection** → click **Load Sample Input** → click **Run Analysis** → confirm a `HIGH RISK` result renders with score meter, findings, and safety notice.
3. **QR Smart Routing:** Open **QR Code Scanner** → click **Load Sample Input** (`upi://pay?...`) → click **Run Analysis** → confirm the safety notice shows it routed to `/api/upi-fraud`.
4. **Privacy Check:** Open **Privacy Check** → submit dummy text (`demo.user@example.com 9876543210`) → verify findings list email & phone patterns, and confirm **Analysis History** does **not** store the text.
5. **User Auth & Activity:** Register a new account (username without spaces, e.g. `aarav_test`) → run any scan → open **My Activity** and verify both `REGISTER` and `ANALYSIS` events appear → refresh page and verify session stays signed in via `/api/auth/me`.
6. **Cyber Assistant:** Open **AI Cyber Assistant** → click the preset **"Phishing links?"** button → confirm a live response arrives from `/api/cyber-assistant`.
7. **Admin RBAC & Dashboard:**
   - Sign out → open **Admin Login Preview** → try signing in with the regular user account and verify access is **denied**.
   - On a fresh database, use **First-Time Setup** to initialize the single designated admin account.
   - Confirm **Admin Overview** KPIs, **User Management**, **User Activity Monitoring**, **Threat Analytics** (4 live SVG charts), and **Security Reports** populate with live backend data.
   - Optionally open `http://127.0.0.1:5000/admin` to view the standalone Flask-served admin console.

---

## Troubleshooting

- **Port `5000` already in use:** Run on another port (`python run_nexshield.py --port 5001`), or find and stop the existing listener in PowerShell:
  ```powershell
  Get-NetTCPConnection -LocalPort 5000 -State Listen | Select-Object OwningProcess
  Stop-Process -Id <PID> -Force
  ```
- **Missing Python package error:** Run `python -m pip install flask flask-cors itsdangerous werkzeug`.
- **Registration username rejected:** Usernames must be `3–32` characters containing only letters, digits, `_`, `.`, or `-` (no spaces).
- **Admin bootstrap returns `403 Admin account already exists`:** Only one designated admin can be initialized publicly. Sign in with the existing admin account, or supply a matching `bootstrap_key` when `ADMIN_BOOTSTRAP_KEY` is configured.
- **Sessions lost after server restart:** When `APP_SECRET_KEY` is not set, a new random signing key is generated on each restart. Set a fixed `APP_SECRET_KEY` in `.env` or environment variables to keep tokens valid across restarts.
