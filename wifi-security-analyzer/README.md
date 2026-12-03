# Wi-Fi Security Configuration Analyzer

> This project evaluates fictional Wi-Fi configurations for educational purposes. It does not scan, attack, or modify real wireless networks.

## Objective
Create fictional Wi-Fi configurations using Open, WPA2 and WPA3 security, analyze the risks of each, recommend improvements, and rank them from least to most secure (Syllabus topic: Wireless Network Security).

## Features
- Input form for a fictional configuration (SSID, security mode, password strength, WPS, firmware, guest network)
- Rule-based security score (0–100), risk level, detected risks, recommendations and a score explanation
- 5 predefined fictional configurations that can be loaded and analyzed
- Comparison table ranking all predefined configurations using the same scoring function
- "Security Principles Used" section

## Technologies Used
- Python 3
- Streamlit

## Installation
```bash
pip install -r requirements.txt
```

## How to Run
```bash
streamlit run app.py
```
Then open the URL shown in the terminal (usually http://localhost:8501).

## How the Scoring Works
All rules live in `analyzer.py`. The security mode matters most.

| Rule | Effect |
|---|---|
| Base score by mode | Open 10, WPA2-Personal 80, WPA3-Personal 95 |
| Password strength (WPA2/WPA3 only) | Strong 0, Medium −10, Weak −20 |
| WPS enabled | −10 |
| Firmware outdated | −15 |
| Guest network enabled | +5 |
| Limits | Score kept between 0 and 95 (no network is perfectly secure) |

Open networks are always treated as "No Password". WPA2/WPA3-Personal always require a password.

| Score | Risk Level |
|---|---|
| 0–39 | Critical |
| 40–59 | High |
| 60–79 | Medium |
| 80–89 | Low |
| 90–100 | Very Low |

## Example Configurations

| Rank | Network | Mode | Password | WPS | Firmware | Guest | Score | Risk |
|---|---|---|---|---|---|---|---|---|
| 1 | Modern Home Wi-Fi | WPA3 | Strong | Disabled | Updated | Enabled | 95 | Very Low |
| 2 | Standard Home Wi-Fi | WPA2 | Strong | Disabled | Updated | Disabled | 80 | Low |
| 3 | Office Guest Wi-Fi | WPA2 | Medium | Disabled | Updated | Enabled | 75 | Medium |
| 4 | Old Home Router | WPA2 | Weak | Enabled | Outdated | Disabled | 35 | Critical |
| 5 | Public Cafe Wi-Fi | Open | None | Enabled | Outdated | Disabled | 0 | Critical |

## Security Principles
- Open Wi-Fi provides no Wi-Fi link-layer authentication/encryption for users.
- WPA2 provides substantially better protection than an Open network when configured correctly.
- WPA3 provides newer security protections and should generally be preferred when supported.
- Strong, unique passwords improve WPA2/WPA3-Personal security.
- WPS should generally be disabled when it is unnecessary.
- Router firmware should be kept updated.
- A guest network keeps visitors' devices separate from the main network.

These principles should be independently checked against authoritative documentation such as the Wi-Fi Alliance, CISA, NIST, or router/vendor security documentation before being presented as verified findings.

## Limitations
- Works only on fictional, user-entered settings; it does not inspect real routers or networks.
- Scoring weights are simplified teaching values, not an industry standard.
- Password strength is a user-selected category, not measured from an actual password.
- Does not consider WPA2/WPA3-Enterprise, transition mode, MAC filtering, router admin passwords, client isolation, or implementation-specific vulnerabilities.
- A high score does not mean a network is completely secure.
