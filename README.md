# 🔍 Stream OSINT Toolkit

[![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-blue.svg)]()
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)]()

> **OSINT toolkit for stream discovery, subdomain enumeration, and CDN origin detection.**

## ✨ Features

| Tool | Purpose |
|------|---------|
| 🔎 **Subdomain Enum** | crt.sh + CertSpotter + DNS brute force |
| 🌐 **/24 Scanner** | Port scan using curl (no raw sockets) |
| ☁️ **CDN Detector** | Akamai, CloudFront, Fastly header analysis |
| 🧬 **Pattern Resolver** | Reverse-engineer URL DNA to find mirrors |
| 📡 **CDP Discovery** | Chrome DevTools Protocol network capture |

## 🚀 Quick Start

```bash
git clone https://github.com/toxicwind/stream-osint-toolkit.git
cd stream-osint-toolkit
pip install -r requirements.txt
python3 -m osint.subdomain_enum
python3 -m osint.scan_24
```

## 📁 Structure

```
stream-osint-toolkit/
├── osint/
│   ├── subdomain_enum.py      # Subdomain discovery
│   ├── scan_24.py             # /24 port scanner
│   ├── akamai_detector.py     # CDN origin detection
│   ├── cdp_discovery.py       # Chrome CDP capture
│   └── stream_resolver.py     # URL pattern resolver
├── requirements.txt
└── README.md
```
