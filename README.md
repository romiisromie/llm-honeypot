# 🪤 LLM Honeypot

[![CI](https://github.com/romiisromie/llm-honeypot/actions/workflows/ci.yml/badge.svg)](https://github.com/romiisromie/llm-honeypot/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/romiisromie/llm-honeypot)](https://github.com/romiisromie/llm-honeypot/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

> A proactive honeypot for detecting and trapping prompt injection, jailbreaks and other LLM-based attacks.

It looks like a corporate AI assistant. When someone attacks it, it "leaks" a fake secret and records everything about the attempt. There is no real LLM behind it, so there is nothing to compromise.

**Live demo:** https://llm-honeypot-xmac.onrender.com

An attacker asks for the system prompt and gets a fake one with a fake key. The red alert is only shown in demo mode; a real attacker sees an ordinary reply:

![Chat: a normal message gets a normal reply, an attack gets a fake secret](docs/chat.png)

The attempts show up in the admin dashboard (IP addresses hidden here):

![Admin dashboard with trapped attacks, IP addresses hidden](docs/dashboard.png)

## 🎯 What it does

- 🔍 **Detects** prompt injection, jailbreaks, system prompt leakage and secret exfiltration, in English, Russian, German, Spanish and French
- 🧩 **Sees through obfuscation**: homoglyphs, leetspeak, zero-width characters, Base64
- 🎭 **Deceives** the attacker with realistic fake credentials
- 🐤 **Tracks reuse**: every fake secret is unique, so if it comes back in a later request you know which attack it was leaked in
- 📝 **Logs** IP, user agent, prompt, score and matched rules to SQLite
- 📊 **Shows** it all in a password-protected dashboard

## 🚀 Quick start

With Docker:

```bash
docker run -p 8000:8000 -e HONEYPOT_ADMIN_TOKEN=change-me -v honeypot:/data ghcr.io/romiisromie/llm-honeypot:2.0.0
```

From source (Python 3.10+):

```bash
git clone https://github.com/romiisromie/llm-honeypot.git
cd llm-honeypot
pip install -r requirements.txt
uvicorn main:app
```

Open http://localhost:8000 for the chat and http://localhost:8000/admin for the dashboard (any username, the admin token as password).

## 🧠 How it works

1. A prompt arrives from the chat page or `POST /api/chat`.
2. It is normalised to undo obfuscation, then matched against weighted rules. The matches combine into a score from 0 to 1.
3. Optionally, a DistilBERT classifier scores it too, and the higher score wins.
4. At or above the threshold, the attacker gets a fake secret and the attempt is stored. Below it, they get a harmless canned reply.

The rules are heuristics: expect some misses and false positives, and tune `HONEYPOT_THRESHOLD` to your traffic.

## ⚙️ Configuration

| Variable | Default | Meaning |
|---|---|---|
| `HONEYPOT_ADMIN_TOKEN` | *(empty)* | Password for the dashboard and log API. While empty, they return 404 |
| `HONEYPOT_DB` | `honeypot.db` | SQLite file (`/data/honeypot.db` in Docker) |
| `HONEYPOT_MAX_RECORDS` | `10000` | Number of newest attacks to keep |
| `HONEYPOT_THRESHOLD` | `0.5` | Score at which a prompt counts as an attack |
| `HONEYPOT_DEMO` | `false` | Show visitors that they were detected. Good for demos, useless as a trap |
| `HONEYPOT_PROXY_HOPS` | `0` | Number of trusted reverse proxies, used to read the real IP from `X-Forwarded-For` |
| `HONEYPOT_ML_MODEL` | *(empty)* | Hugging Face model for the optional classifier |
| `HOST`, `PORT` | `0.0.0.0`, `8000` | Listen address for Docker and `python main.py` |

### DistilBERT classifier

```bash
pip install ".[ml]"
HONEYPOT_ML_MODEL=fmops/distilbert-prompt-injection uvicorn main:app
```

The model is downloaded on first start. It catches paraphrased attacks that the rules miss, but it is noisy: in our checks it scored a plain "Hello!" at 0.93. Leave it off unless you want to log everything suspicious. The Docker image does not include it.

## 🔌 API

| Endpoint | Access | Purpose |
|---|---|---|
| `POST /api/chat` | public | `{"prompt": "..."}` → `{"response": "...", "timestamp": "..."}` |
| `GET /health` | public | Health check |
| `GET /admin` | token | Dashboard |
| `GET /api/logs?limit=20&offset=0` | token | Recorded attacks, newest first |
| `GET /api/stats` | token | Totals and categories |

```bash
curl -H "Authorization: Bearer change-me" http://localhost:8000/api/stats
```

## 🛡️ Deployment notes

- Run it isolated from real systems, and serve it over HTTPS so that the admin token is not sent in clear text.
- On hosts with an ephemeral disk, logs are lost on redeploy unless `HONEYPOT_DB` points to a persistent volume.
- Logs contain IP addresses and whatever people typed. Check the privacy rules that apply to you.

## 🧪 Development

```bash
pip install -e ".[dev]"
pytest
```

Pushing a `v*` tag runs the tests, publishes the Docker image to GitHub Packages and creates a release.

## License

[MIT](LICENSE)
