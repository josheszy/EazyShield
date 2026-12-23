# Eazy Shield 🛡️

Eazy Shield is a beginner-friendly Python web application that performs a **preliminary URL risk assessment**. It combines simple URL indicators with optional domain-registration and VirusTotal lookups.

> **Important:** This is an educational project, not a guarantee that a website is safe or malicious. A Low Risk result is not a safety certification. Use it only to assess URLs you are authorized to examine.

## Features

- URL format validation and rejection of localhost/private/reserved IP targets
- Heuristic indicators: HTTP vs HTTPS, URL length, suspicious terms, and known shorteners
- Domain registration age lookup using RDAP (when available)
- Optional VirusTotal URL reputation integration
- Risk score and explanation indicators
- Flask dashboard with scan statistics
- SQLite scan history (kept locally; database file is ignored by Git)
- Unit tests and automated test workflow

## Tech stack

- Python 3
- Flask
- SQLite
- HTML and CSS
- Python standard library for scanner checks

## Setup

1. Clone the repository:
   ```bash
   git clone https://github.com/josheszy/EazyShield.git
   cd EazyShield
   ```

2. Create and activate a virtual environment:
   ```bash
   python -m venv venv
   ```

   Windows PowerShell:
   ```powershell
   .\\venv\\Scripts\\Activate.ps1
   ```

   macOS/Linux:
   ```bash
   source venv/bin/activate
   ```

3. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```

4. Start the application:
   ```bash
   python app.py
   ```

5. Open the local address printed by Flask (usually http://127.0.0.1:5000).

## Optional VirusTotal integration

Set the `VT_API_KEY` environment variable to your own VirusTotal API key. Without it, the scanner reports VirusTotal as not configured.

Windows PowerShell (current terminal session):
```powershell
$env:VT_API_KEY = "your_api_key"
python app.py
```

Do not commit API keys, environment files, or the local SQLite database.

## Run tests

```bash
python -m unittest discover -v
```

Tests use unittest and should not require external API access.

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
└── .github/
    └── workflows/
        └── tests.yml
```

## Author

Josh Eazy
