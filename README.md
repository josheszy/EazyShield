# Eazy Shield 🛡️

Eazy Shield is a beginner-friendly Python web application for **preliminary URL risk assessment**. Version 2.0 adds a lookalike-domain heuristic to help identify suspicious brand-impersonation patterns.

> **Important:** This is an educational project, not a guarantee that a website is safe or malicious. A Low Risk result is not a safety certification. Heuristic brand matching uses a small seed list and can produce false positives or miss threats. Use it only to assess URLs you are authorized to examine.

## Features

- URL format validation and rejection of localhost/private/reserved IP targets
- Heuristic indicators: HTTP vs HTTPS, URL length, suspicious terms, and known shorteners
- **Lookalike-domain detection** for close spelling variants of a small seed list of brands
- Domain registration age lookup using RDAP (when available)
- Optional VirusTotal URL reputation integration
- Risk score and explanation indicators
- Flask dashboard with scan statistics
- SQLite scan history (kept locally; database file is ignored by Git)
- Unit tests and automated test workflow

## Tech stack

Python 3, Flask, SQLite, HTML/CSS, and Python standard library.

## Setup

1. Clone:
   ```bash
   git clone https://github.com/josheszy/EazyShield.git
   cd EazyShield
   ```
2. Create and activate a virtual environment:
   ```bash
   python -m venv venv
   ```
   Windows PowerShell: `.\\venv\\Scripts\\Activate.ps1`
   macOS/Linux: `source venv/bin/activate`
3. Install: `pip install -r requirements.txt`
4. Run: `python app.py`
5. Open the local address printed by Flask (usually http://127.0.0.1:5000).

## Optional VirusTotal integration

Set `VT_API_KEY` to your own VirusTotal API key. Without it, VirusTotal reports not configured. Do not commit API keys, environment files, or the local SQLite database.

## Run tests

```bash
python -m unittest discover -v
```

Tests should not require external API access.

## Project structure

```text
EazyShield/
├── Scanner.py
├── app.py
├── requirements.txt
├── test_scanner.py
├── templates/
│   ├── index.html
│   └── history.html
└── .github/workflows/tests.yml
```

## Author

Josh Eazy
