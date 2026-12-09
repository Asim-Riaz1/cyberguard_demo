# CyberGuard Demo (Flutter + FastAPI + PostgreSQL)

This is a runnable academic-demo starter based on the attached CyberGuard SRS v3.0. It implements the core demo path: Reporter registration/login, static URL analysis, incident persistence, QR text scanning, Reporter incident list/details, Analyst queue, status transitions, comments, audit entries, and Analyst dashboard counts.

## Important scope and safety notes
- The backend analyses URL strings only. It never requests, opens, crawls, or downloads submitted URLs.
- The SRS severity bands are Low 0–29, Medium 30–59, High 60–79, Critical 80–100.
- Scoring weights implemented from SRS: IP host +30; look-alike brand +35; punycode +25; `@` +20; suspicious keywords +10 each capped at +20; URL shortener +15; more than 3 subdomains +10. This demo also includes the SRS-listed no-HTTPS indicator at +10.
- The look-alike matching is a small heuristic over a short built-in brand list, not a production anti-phishing detector. It has not been evaluated against the SRS 100-URL test set. Do not claim NFR-35 accuracy has been demonstrated.
- Demo seed endpoint and credentials are for local classroom demonstrations only. Change/remove them before deployment. This is not a production security product.

## 1. Start backend + PostgreSQL
Install Docker Desktop, open a terminal in this folder, then run:

```bash
docker compose up --build
```

API health: `http://localhost:8000/api/v1/health`
Interactive API docs: `http://localhost:8000/docs`

Create the demo Analyst account once:

```bash
curl -X POST http://localhost:8000/api/v1/demo/seed-analyst
```

Default demo Analyst login:
- Username: `analyst`
- Password: `Analyst123!`

Create Reporter accounts from the app's Register screen.

## 2. Configure Flutter for your Android phone
1. Connect phone and laptop to the same Wi-Fi network.
2. Find your laptop's Wi-Fi IPv4 address using `ipconfig` on Windows.
3. Edit `flutter_app/lib/main.dart` and change `apiBaseUrl` to `http://YOUR_LAPTOP_IP:8000/api/v1`.
4. If Windows Firewall asks, allow Docker/port 8000 on your private network. Ensure inbound TCP 8000 is permitted on the private profile.
5. Create a Flutter project scaffold or use the supplied folder as a Flutter project. If platform folders are missing, from this folder run:

```bash
flutter create --platforms=android .
```

6. Apply the permissions and local-demo HTTP setting listed in `flutter_app/android_manifest_additions.txt` to `android/app/src/main/AndroidManifest.xml`.
7. From `flutter_app/` run:

```bash
flutter pub get
flutter run
```

Android 9+ blocks cleartext HTTP unless the app opts in. The manifest setting is for a trusted local demo network only. Use HTTPS outside the classroom LAN.

## 3. Suggested instructor demo
1. Register a Reporter and sign in.
2. Submit `http://paypal-login-verify.example.com/account` and show the score and factors.
3. Open My Reports and the incident detail/history.
4. Sign out; sign in as Analyst (`analyst` / `Analyst123!`).
5. Open Queue, select the incident, move it Submitted → Triaged → Under Investigation → Resolved → Closed.
6. Add a public analyst comment and show the updated timeline.
7. Demonstrate QR scanning using a QR code that contains a URL.

## API routes
- `POST /api/v1/auth/register`
- `POST /api/v1/auth/login`
- `GET /api/v1/auth/me`
- `POST /api/v1/incidents`
- `GET /api/v1/incidents`
- `GET /api/v1/incidents/{id}`
- `PATCH /api/v1/incidents/{id}/status` (Analyst/Admin)
- `POST /api/v1/incidents/{id}/comments`
- `GET /api/v1/analyst/dashboard` (Analyst/Admin)
- `GET /api/v1/health`

## Current limitations versus full SRS v3.0
This is the first runnable demo implementation, not every one of the 40 FRs. It does not yet implement administrator management screens, evidence image upload, domain allow/block list management, duplicate-normalised-URL matching, campaign grouping, community warning notifications, takedown report generation, analyst confirmation/reversion of provisional blocks, rule-weight feedback, password lockout/session revocation, or complete audit-log administration. PostgreSQL persists users/incidents/history/comments/audit entries. QR scan reads the QR payload; no link is opened.
