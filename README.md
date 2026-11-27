# SentinelAI

An application security copilot. It scans a project for risky code, leaked secrets and
vulnerable dependencies, then explains each finding and suggests a fix.

It works without any AI key. You can connect OpenAI or Azure OpenAI for model written
explanations.

## Features

* Python analysis based on the syntax tree, including import aliases and SQL strings built in a
  variable before they run
* Line based checks for JavaScript and TypeScript
* Secret detection with masking
* Dependency checks against the [OSV database](https://osv.dev) for `requirements.txt`,
  `package.json` and `package-lock.json`
* Findings mapped to CWE and OWASP Top 10 2025, with a score and grade
* A copilot that explains findings and answers questions about a scan
* Web dashboard, REST API and command line
* Markdown, SARIF and JSON reports

## How it fits together

```
paste / zip / folder
        |
   file loader  (size limits)
        |
   scanners: Python, JavaScript, secrets, dependencies (OSV)
        |
   findings + score ---> SQLite history ---> reports
        |
   copilot: offline guidance, or OpenAI / Azure OpenAI
```

## Quick start

Python 3.10 or newer.

```bash
git clone https://github.com/yashikaakumari/SentinelAI.git
cd SentinelAI
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python -m sentinelai serve
```

Open http://127.0.0.1:8000 and paste some code, or zip `examples/vulnerable_app` and upload it.

## Command line

```bash
python -m sentinelai scan examples/vulnerable_app
python -m sentinelai scan . --format sarif --output reports/scan.sarif --fail-on high
python -m sentinelai scan . --no-deps
```

Exit codes: `0` finished, `1` findings at or above `--fail-on`, `2` the scan could not run.

## Turning on a language model

| Provider | Environment variables |
| --- | --- |
| OpenAI | `SENTINEL_LLM=openai`, `OPENAI_API_KEY`, `OPENAI_MODEL` |
| Azure OpenAI | `SENTINEL_LLM=azure`, `AZURE_OPENAI_ENDPOINT`, `AZURE_OPENAI_API_KEY`, `AZURE_OPENAI_DEPLOYMENT` |

The app reads these from the environment. If a model request fails, the offline guidance is shown.

## Other settings

| Variable | Default | Meaning |
| --- | --- | --- |
| `SENTINEL_API_KEY` | empty | Require this key in the `X-API-Key` header |
| `SENTINEL_ALLOWED_HOSTS` | `localhost,127.0.0.1` | Host names the server answers to |
| `SENTINEL_DB` | `sentinelai.db` | Scan history file |
| `SENTINEL_CHECK_DEPENDENCIES` | `1` | Set to `0` to skip the OSV lookup |

## Docker

```bash
export SENTINEL_API_KEY="choose-a-long-random-value"
docker compose up --build
```

## API

| Method and path | Purpose |
| --- | --- |
| `POST /api/scans/code` | Scan pasted code: `{"filename": "app.py", "code": "..."}` |
| `POST /api/scans/upload` | Scan a zip or source file (multipart field `file`) |
| `GET /api/scans` | Recent scans |
| `GET /api/scans/{id}` | One scan |
| `DELETE /api/scans/{id}` | Delete a scan |
| `GET /api/scans/{id}/report?format=md` | Report as `md`, `sarif` or `json` |
| `POST /api/scans/{id}/findings/{finding_id}/explain` | Explain one finding |
| `POST /api/scans/{id}/ask` | Ask about a scan: `{"question": "..."}` |
| `GET /health` | Status and copilot mode |

## Development

```bash
pip install -r requirements-dev.txt
pytest
ruff check .
```

The tests replace OSV, OpenAI and Azure OpenAI with fake responses, so they run without a
network or keys.

## Limitations

* Data flow tracking is limited to string variables inside one Python scope. It cannot tell
  whether a value really comes from a user, so expect some false positives.
* The JavaScript checks read one line at a time and miss code split across lines.
* Only pinned versions in requirements files and exact versions in `package.json` are checked.
  Lock file versions 2 and 3 are supported.
* Offline question answering is keyword matching.
* It does not find access control or business logic flaws, and it does not replace a manual
  review.

Security design and data sharing are described in [SECURITY.md](SECURITY.md). Only scan code you
own or have permission to review.
