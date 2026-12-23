# 🍯 HoneyGrid Sentinel

**Plant fake secrets. Find out when someone touches them.**

[![Tests](https://github.com/Zine007MHIDRA/HoneyGrid/actions/workflows/tests.yml/badge.svg?branch=main)](https://github.com/Zine007MHIDRA/HoneyGrid/actions/workflows/tests.yml)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)
[![FastAPI](https://img.shields.io/badge/FastAPI-009688.svg)](https://fastapi.tiangolo.com)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

HoneyGrid creates decoys such as links, credentials, repositories and documents that nobody has a legitimate reason to use. When one is touched, it records who did it, scores the risk, alerts you on Discord and shows the incident on a dashboard.

**[Try the live demo](https://honeygrid.vercel.app/demo)** with sample data, no account needed. Live site: [honeygrid.vercel.app](https://honeygrid.vercel.app)

[![The console with sample incidents](docs/demo.png)](https://honeygrid.vercel.app/demo)

> This is a portfolio project, not a hardened commercial product. See [Limitations](#limitations) before relying on it.

## Features

- **Seven decoy types**, created from the dashboard or the command line.
- **Incident details:** IP address, location, network, client tool and request. Visitors using a browser also reveal their GPU, screen, CPU cores and timezone.
- **Risk score** from 0 to 100, based on the type of network the visitor came from.
- **Dashboard** with an attack map, a timeline for each IP address, search and a printable incident report.
- **Containment:** block an IP address with a Windows Firewall rule, from the dashboard or the command line.
- **Separate operator accounts:** each operator sees only their own decoys and incidents. An admin sees everything.

## Decoys

| Decoy | What trips it |
| :--- | :--- |
| **Web link** | Someone opens or requests the URL. |
| **Git repository** | Someone runs `git fetch` or `git pull` inside it. |
| **KeePass vault** | Someone opens, copies, changes, moves or deletes it. See the note below. |
| **Honeyfile** | The same, for any file you choose. Command line only. |
| **PDF** | Someone clicks the link inside. Some desktop readers may also call out on opening; browser viewers don't. |
| **`.env` file** | Someone requests the sync URL inside. Using the other fake keys does not alert you. |
| **AWS credentials** | Someone visits the URL in the file's comment. Using the key with AWS does not alert you. |

The server also treats requests to `/.env` and `/api/v1/auth/*` as scanner activity.

**KeePass vaults and honeyfiles** are watched on the machine where they sit. They trip only at their registered path, while `python cli.py listen` is running there. Windows needs no administrator rights for this.

## How it works

```mermaid
flowchart LR
    A[Intruder] -->|opens a link, runs git fetch| L[Listener]
    A -->|opens or copies a file| W[File watcher]
    L --> E[Location and risk score]
    E --> DB[(SQLite or Postgres)]
    W --> DB
    E --> D[Discord alert]
    W --> D
    DB --> S[Dashboard]
    S -->|isolate| F[Windows Firewall]
```

The intruder only sees a plain "401 Unauthorized" response.

| Connection | Score |
| :--- | :---: |
| Tor exit node | 95 |
| Known VPN or proxy | 65 |
| Cloud or hosting provider | 50 |
| Any other public address | 15 |
| Private or local address | 5 |
| Address on your safe list | 0 |

Incidents are tagged with the MITRE ATT&CK technique they suggest: `T1552` (Unsecured Credentials) for decoys that call the server and `T1083` (File and Directory Discovery) for watched files.

## Quick start

You need Python 3.10 or newer. These commands are for Windows PowerShell.

```powershell
git clone https://github.com/Zine007MHIDRA/HoneyGrid.git
cd HoneyGrid
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
copy .env.example .env
python cli.py dashboard
```

On Linux or macOS, use `source venv/bin/activate` and `cp` instead.

Your browser opens the sign-in page at `http://localhost:8000`. Create an operator account there, then generate your first decoy. If the page doesn't load straight away, refresh it once the server has started.

### Set up an admin (optional)

Registering always creates a regular operator. To create an admin:

1. Run `python cli.py hash-password`.
2. Copy the `ADMIN_EMAIL` and `ADMIN_PASSWORD_HASH` lines it prints into `.env`, with your own email address.
3. Restart the server.

## Configuration

Settings are read from `.env` or from environment variables. All of them are optional when running locally.

| Variable | Purpose |
| :--- | :--- |
| `HONEYGRID_BASE_URL` | Address placed inside decoys. Intruders must be able to reach it. Default: `http://localhost:8000` |
| `HONEYGRID_SECRET_KEY` | Signs sign-in challenges. **Required in production**, where sign-in is disabled without it. |
| `ADMIN_EMAIL`, `ADMIN_PASSWORD_HASH` | Creates the admin account at startup. |
| `DISCORD_WEBHOOK_URL` | Incident alerts. |
| `DISCORD_SIGNUP_WEBHOOK_URL` | New-account notifications. Uses the incident webhook if empty. |
| `DATABASE_URL` | Postgres connection string. SQLite is used if empty. |
| `HONEYGRID_DB_PATH` | Location of the SQLite file. |
| `HONEYGRID_HOST`, `HONEYGRID_PORT` | Listening address for `cli.py`. Default: `0.0.0.0:8000` |
| `HONEYGRID_PUBLIC_URL` | Address used in password-reset emails and link previews. |
| `HONEYGRID_ENABLE_DOCS` | Set to `true` to publish the API reference at `/docs`. Off by default because it lists the decoy routes. |
| `RESEND_API_KEY`, `EMAIL_FROM` | Sends password-reset emails through [Resend](https://resend.com). |
| `ENABLE_GEOIP_LOOKUP` | Looks up visitor locations using external services. Default: `true` |
| `OPERATOR_SAFE_IPS` | Comma-separated addresses that score 0 and can't be isolated. |
| `TRUSTED_PROXIES` | Comma-separated reverse proxies whose `X-Forwarded-For` header is believed. |

Generate a secret key with:

```powershell
python -c "import secrets; print(secrets.token_hex(32))"
```

## Command line

```powershell
# Run the server and file watcher ("dashboard" also opens your browser)
python cli.py listen
python cli.py dashboard

# Create decoys
python cli.py generate --type web --label "Wiki bookmark"
python cli.py generate --type git --label "deploy-scripts"
python cli.py generate --type keepass --filename "passwords.kdbx"
python cli.py generate --type pdf --filename "Salaries.pdf"
python cli.py generate --type aws
python cli.py generate --type env
python cli.py generate --type file --path "C:\Shared\secrets.txt"

# Review
python cli.py list-tokens
python cli.py list-incidents
python cli.py test-alert

# Block or unblock a public IP address (needs an administrator terminal)
python cli.py isolate-ip --ip <address> --dry-run
python cli.py isolate-ip --ip <address>
python cli.py unblock-ip --ip <address>
```

Generated files are saved in `traps/`. For `--type file`, the file must already exist. Decoys created from the command line have no owner, so only an admin sees them in the dashboard.

## Deploy to Vercel

The entry point is already set in `pyproject.toml`.

1. Import the repository at [vercel.com](https://vercel.com).
2. Set `HONEYGRID_SECRET_KEY`, `HONEYGRID_BASE_URL` (your public address) and `DATABASE_URL`.
3. Add the admin, Discord and email settings you want, then deploy.

**Set `DATABASE_URL`.** Without it, data is kept in temporary storage and disappears. Any Postgres database works, including Supabase.

Vercel can't watch files or change a firewall. For those, run `python cli.py listen` on the Windows machine you want to protect. Give it the same `DATABASE_URL` to see its incidents in the same dashboard.

## Security

- Passwords are salted and hashed. Session tokens are stored only as hashes.
- Sign-in uses single-use challenges, with rate limits per IP address and per account.
- State-changing requests from other sites are refused, and operator pages use a strict Content Security Policy.
- Cookies and credentials sent to a decoy are redacted before the incident is stored.
- Sign-ins, containment and other sensitive actions are written to an audit log.
- Only public addresses that aren't on a safe list can be isolated. Regular operators can isolate only addresses that tripped their own decoys.

## Tests

```powershell
pip install -r requirements-dev.txt
python -m unittest discover -s tests -t .
```

GitHub runs them on Windows and Linux for every pull request and every change to `main`.

The tests use a temporary database and never send Discord alerts. The decoy tests trip decoys for real, including running `git fetch` against a local server and copying a watched file.

To see sample incidents, run `python cli.py listen` in one terminal and `python simulate_adversary.py` in another. One request claims to come from `198.51.100.77`, a reserved example address; the others show your local address. All of them score 5 because none is a real public address.

## Limitations

- **The decoy domain can give it away.** The app serves its public homepage on the same address as its decoy links, so a careful intruder can identify it.
- **AWS keys and `.env` files are weak decoys.** They alert only when the URL inside is visited, not when the fake keys are used.
- **Risk scores are simple.** They reflect the network type, not the visitor's behavior.
- **File decoys can raise false alarms** when antivirus, backup or indexing software opens them. Alerts don't identify the process responsible.
- **Isolation covers one machine.** It blocks inbound traffic on the Windows computer running HoneyGrid, not your whole network.

Use HoneyGrid only on systems you own or have permission to monitor. It collects visitor data, so check the privacy rules that apply to you.

## Author

Built by [Zine](https://github.com/Zine007MHIDRA) as a security engineering project.

Released under the [MIT License](LICENSE).
