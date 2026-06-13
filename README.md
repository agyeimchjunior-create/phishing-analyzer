Phishing Awareness Analyzer
===========================

A desktop SOC-style phishing analysis dashboard built with Python and CustomTkinter.

Features
- Message Analysis panel (paste email/SMS/message)
- Rule-based phishing detection engine
- Radial risk score gauge and threat level
- Red flags, indicators, recommendations, safety tips
- Export analysis to TXT or PDF (PDF requires reportlab)
- Tracks simple analysis statistics in stats.json

Requirements
- Python 3.8+
- customtkinter
- reportlab (optional, for PDF export)

Quick setup (PowerShell)

Install dependencies:

```powershell
python -m pip install --upgrade pip; pip install -r requirements.txt
```

Run the app:

```powershell
python .\phishing-analyzer.py
```

Notes
- If CustomTkinter is not installed, the app will print a helpful message and exit.
- stats.json will be created in the same folder to persist simple usage stats.

License
- MIT-style for personal/portfolio use.
