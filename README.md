# ShieldAI — Hybrid Phishing & Malicious URL Detector

A lightweight, two-stage cybersecurity web application that detects phishing emails, scam SMS/WhatsApp forwards, and obfuscated URLs by combining **deterministic Python lexical heuristics** with **Gemini structured threat intelligence**.

## Architecture

1. **Stage 1 — Deterministic Heuristic Scanner (`backend/app/heuristics.py`)**
   - Extracts and parses URLs in `<5 ms` using `urllib.parse` and `tldextract` before calling any LLM.
   - Detects raw IP-address hosts, `@` authority redirect obfuscation, Punycode (`xn--`) homograph domains, URL shorteners (`bit.ly`, `tinyurl.com`), high-risk TLDs (`.xyz`, `.tk`, `.top`), brand-in-subdomain spoofing, and social-engineering urgency keywords.
2. **Stage 2 — Structured Gemini Analyzer (`backend/app/analyzer.py`)**
   - Feeds both the raw text and Stage 1 heuristic signals into `gemini-4-hydrogen` with strict Pydantic `response_schema` JSON enforcement (`risk_score`, `verdict`, `red_flags`, `explanation`, `recommended_action`).
   - Isolates user input as untrusted data to resist prompt-injection attempts embedded inside phishing payloads.
3. **Frontend Dashboard (`frontend/`)**
   - Zero-dependency HTML5, CSS3, and Vanilla JavaScript interface featuring quick test payloads, color-coded threat banners, side-by-side Stage 1/Stage 2 diagnostics, and `localStorage` scan history.

## Local Setup (Windows 11)

```bash
# 1. Start Backend (Terminal 1)
cd backend
python -m venv venv
.\venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
# Add GEMINI_API_KEY=your_key inside backend/.env
python -m uvicorn app.main:app --reload

# 2. Start Frontend (Terminal 2)
python -m http.server 5500 --directory frontend