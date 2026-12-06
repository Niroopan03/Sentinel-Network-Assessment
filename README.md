# Sentinel — Network Assessment Dashboard

Sentinel is a learning-oriented Flask application that runs Nmap service/version scans, stores scan history in SQLite, applies transparent port-based risk heuristics, and generates PDF reports.

## Features
- User registration, login and logout with Werkzeug password hashing
- Single-IP input validation and explicit authorization confirmation
- Nmap fast scan with service/version detection (`-sV -F`)
- XML result parsing
- SQLite scan history and per-user record isolation
- Heuristic risk labels with explanatory text
- PDF assessment reports
- Responsive dark dashboard

## Requirements
- Python 3.10+
- Nmap installed and available in PATH
- Permission to assess the target system

## Setup (macOS)
```bash
cd Sentinel
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
```

Install Nmap if needed:
```bash
brew install nmap
nmap --version
```

Set a development secret and start:
```bash
export SECRET_KEY="$(python -c 'import secrets; print(secrets.token_hex(32))')"
python app.py
```
Open `http://127.0.0.1:5000`, register an account, then scan `127.0.0.1` first.

## Tests
```bash
pytest -q
```

## Important safety and accuracy notes
- Only scan systems you own or have explicit permission to assess.
- The app accepts one IP address, not arbitrary hostnames, CIDR ranges or command fragments.
- Nmap OS fingerprinting is not enabled by default because it often requires elevated privileges. The UI reports that OS fingerprinting was not run rather than guessing.
- Risk ratings are preliminary port-based heuristics. An open port alone is not proof of a vulnerability.
- This starter project does not yet implement NVD CVE correlation. Add it only with careful product/version/CPE matching and label matches as potential until manually verified.
- Before public deployment, add CSRF protection, rate limiting, HTTPS, secure cookie settings, robust audit logging and production WSGI deployment. Do not use Flask's development server in production.
