# 🛡️ Eazy Shield

**Eazy Shield** is a web-based cybersecurity tool built with Python and Flask to analyze URLs and identify potential security risks.

The project aims to improve cybersecurity awareness by helping users recognize suspicious links through URL analysis, risk scoring, and scan history.

## 🚀 Features

- URL security analysis
- URL validation
- Risk scoring system
- Low, Medium, and High risk classification
- Suspicious keyword detection
- URL shortener detection
- Domain registration age checking
- Optional VirusTotal threat intelligence integration
- Scan history storage using SQLite
- Dashboard statistics
- Automated unit testing
- Responsive web interface

## 🛠️ Technologies Used

- Python
- Flask
- SQLite
- HTML5
- CSS3
- unittest

## 📂 Project Structure

```text
EazyShield/
├── app.py
├── Scanner.py
├── test_scanner.py
├── eazyshield.db
├── README.md
├── venv/
└── templates/
    ├── index.html
    └── history.html
```

## ⚙️ Installation and Setup

### 1. Clone the repository

```bash
git clone https://github.com/josheazy/EazyShield.git
```

### 2. Navigate to the project directory

```bash
cd EazyShield
```

### 3. Create a virtual environment

```bash
python -m venv venv
```

### 4. Activate the virtual environment

Windows PowerShell:

```powershell
.\venv\Scripts\Activate.ps1
```

### 5. Install dependencies

```bash
pip install flask
```

### 6. Run the application

```bash
python app.py
```

Open your browser and visit:

http://127.0.0.1:5000

## 🧪 Run Tests

```bash
python -m unittest test_scanner.py -v
```

## 🔐 Security Disclaimer

Eazy Shield is an educational cybersecurity project.

Its analysis is based on heuristics and available threat intelligence. A Low Risk result does not guarantee that a URL is safe, and a High Risk result does not independently prove malicious intent.

Use Eazy Shield as an additional security awareness tool.

## 📈 Project Status

Currently under active development.

## 👨‍💻 Author

**Josh Eazy**

GitHub: [@josheazy](https://github.com/josheazy)

LinkedIn: [Josh Eazy](https://www.linkedin.com/in/josh-eazy-640015415/)

X: [@JoshE16994](https://x.com/JoshE16994)

## 📜 License

This project is intended for educational and cybersecurity learning purposes.