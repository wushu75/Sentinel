# 🛡️ Sentinel — AI Cyber Defence Platform

Multi-market cyber defence platform protecting defence supply chains and critical infrastructure across the UK, US and Gulf states.

**UK** → AI-powered · **US** → Superintelligent AI · **Gulf** → AI-powered with data sovereignty

---

## Markets

### 🇬🇧 Sentinel UK
AI-powered cyber defence for the UK defence supply chain and government departments. Built to Def Stan 05-138, Cyber Essentials, UK GDPR, NIS2 and NCSC CAF standards.

- **Demo:** [sentinelcyber.uk](https://sentinelcyber.uk)
- **Seed raise:** £500K
- **Government tools:** JusticeGuard (MoJ), BlueShield (Home Office), CareShield (NHS)

### 🇺🇸 Sentinel US
Superintelligent AI cyber defence for the US Defense Industrial Base. CMMC 2.0, NIST 800-171 and ITAR compliant. Aligned with the DoD Super Intelligence Office (SIO) and $600M Cybertron contract.

- **Demo:** [sentinelcyber.uk/US/](https://sentinelcyber.uk/US/)
- **Seed raise:** $500K
- **Infrastructure:** AWS GovCloud

### 🇸🇦🇦🇪🇶🇦🇧🇭 Sentinel Gulf
AI-powered cyber defence with native Gulf compliance and data sovereignty. Maps to NCA ECC-2:2024, NCNICC-1:2025, SAMA CSF, Saudi PDPL, UAE IA Standard and ISO 27001.

- **Demo:** [sentinelcyber.uk/gulf/](https://sentinelcyber.uk/gulf/)
- **Pre-seed raise:** $1M–$2M (up to $2M–$3M with 2027 governance features)

---

## 2027 Threat Landscape Features

Built from the latest threat intelligence (Jeff Crume / IBM, 2027 research). Each market has tailored capabilities:

| Feature | UK | US | Gulf |
|---|---|---|---|
| Agentic Offensive Framework detection | Agentic Threat Detection | AOF Fingerprinting | Agentic Attack Detection |
| AI agent security | AI Monitoring AI | SI Agent Shield + SI Zero Trust for Agents | AI Agent Governance |
| Non-human identity management | NHI Scoring | SI Zero Trust for Agents | Third-Party AI Risk Rating |
| Post-quantum cryptography | Crypto-Agility Audit | CNSA 2.0 Quantum Scanner | Sovereign Crypto Shield + PQC Dashboard |
| Zero-day discovery | AI Zero-Day Detection | AI Zero-Day Discovery | — |
| Passkey adoption | Passkey Tracker | Passkey Enforcement | — |
| Arabic AI phishing | — | — | Arabic AI Phishing Detection |

---

## Quick Start (UK API)

```bash
# 1. Install dependencies
pip install -r requirements.txt

# 2. Copy env file and add your API keys (optional — free APIs work without keys)
cp .env.example .env

# 3. Run the server
python run.py
```

Open [http://localhost:8000/docs](http://localhost:8000/docs) for the interactive API docs.

---

## API Endpoints

| Endpoint | Method | Description |
|---|---|---|
| `/api/v1/health` | GET | Service health check |
| `/api/v1/scan/ip` | POST | Full IP threat analysis (AbuseIPDB + Shodan) |
| `/api/v1/scan/ip/{ip}` | GET | Quick IP scan |
| `/api/v1/scan/url` | POST | URL malware/phishing check (URLhaus + ThreatFox) |
| `/api/v1/scan/hash` | POST | File hash lookup (MalwareBazaar) |
| `/api/v1/scan/dependency` | POST | Software vulnerability check (Google OSV) |
| `/api/v1/feed/recent` | GET | Live threat intelligence feed (ThreatFox) |

---

## Free APIs Used

- **AbuseIPDB** — IP reputation (1,000 checks/day free)
- **Shodan InternetDB** — open ports + CVEs (unlimited, no key)
- **URLhaus** — malware distribution URLs (unlimited, no key)
- **ThreatFox** — indicators of compromise (unlimited, no key)
- **MalwareBazaar** — malware sample lookups (unlimited, no key)
- **OSV.dev** — open-source vulnerability database (unlimited, no key)

---

## Project Structure

```
sentinel/
├── app/
│   ├── api/              # API route handlers
│   │   ├── routes.py     # Threat scanning endpoints
│   │   └── demo.py       # Demo dashboard routes
│   ├── core/             # Config and shared utilities
│   │   └── config.py     # Environment settings
│   ├── models/           # Pydantic data models
│   └── services/         # Threat intelligence integrations
│       └── threat_intel.py
├── tests/
├── scripts/
├── .env.example
├── requirements.txt
├── run.py
└── README.md
```

---

## Tech Stack

- **Backend:** Python 3.11+, FastAPI, httpx
- **Frontend:** Vanilla HTML/CSS/JS (Outfit + JetBrains Mono fonts)
- **Design system:** `--midnight:#060C18` · `--teal:#00E4B8` · `--amber:#FFB83D` · `--blue:#4D8EFF`
- **Hosting:** GitHub Pages (demos), Render / AWS GovCloud (API)

---

## Compliance Standards

| Market | Standards |
|---|---|
| UK | Def Stan 05-138, Cyber Essentials, UK GDPR, NIS2, NCSC CAF |
| US | CMMC 2.0, NIST 800-171, ITAR |
| Gulf | NCA ECC-2:2024, NCNICC-1:2025, SAMA CSF, Saudi PDPL, UAE IA Standard, UAE Central Bank, Qatar NIA Policy, Bahrain PDPL, ISO 27001 |

---

## Market Validation

- **SYN Ventures** confirmed they invested in a direct competitor
- **Paladin Capital** led $9M (then $31M total) in Radicl
- **Rilian** raised $17.5M seed round
- **IntelliGRC** raised $3.5M seed round
- **Cyber startups** raised $10.6B in H1 2026 — record funding
- **US core defence spending** topped $1 trillion in 2026

---

## Founder

**Tony Momoh** — AI generalist, senior UX researcher, product designer with 10+ years experience. Previously AI UX Researcher & Product Lead at CodeCatalyst, Founder of ConceptNet, Senior UX Consultant at STCPay (Saudi fintech). MA Hypermedia Studies, University of Westminster.

- **Website:** [tonymomoh.co.uk](https://tonymomoh.co.uk/)
- **Contact:** tonymomoh@icloud.com

---

## License

Proprietary — All rights reserved.

Built with 🖤 from London by [tonymomoh.co.uk](https://tonymomoh.co.uk/)
