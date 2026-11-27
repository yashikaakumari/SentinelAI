# Security design

SentinelAI reads code that may be hostile, so the tool itself is treated as a target.

| Risk | Protection |
| --- | --- |
| Running scanned code | Code is only parsed and matched. It is never imported or executed. |
| Zip slip | Archives are read in memory and nothing is extracted to disk. |
| Zip bombs and huge uploads | Limits on request size, file size, file count and total size. |
| Reading server files | The web app only scans uploaded or pasted content, never a server path. |
| Leaking secrets | Detected secrets are masked before storage, reports and model prompts. |
| Prompt injection | Scan data is encoded and marked as untrusted. The model has no tools. |
| Cross-site scripting | The dashboard uses textContent and a strict Content Security Policy. |
| Cross-site requests and DNS rebinding | Origin check on writes and a list of allowed hosts. |
| SQL injection | All database queries are parameterised. |
| Open network access | The server refuses a network address unless an API key is set. |

## What is not covered

* Secret detection is pattern based, so an unusual secret can be missed and then stored or sent
  to the configured model as part of a code line.
* Prompt injection can still change what a model says. Check suggested fixes before using them.
* There are no user accounts, roles or rate limits. The API key is shared.
* The server does not provide TLS. Put it behind a reverse proxy before sharing it, and add the
  public host name to `SENTINEL_ALLOWED_HOSTS`.

## What leaves your machine

* Dependency check: package names and versions are sent to https://osv.dev. Turn it off with
  `SENTINEL_CHECK_DEPENDENCIES=0` or `--no-deps`.
* OpenAI or Azure OpenAI, only when configured: finding details, file paths, short code lines and
  your question.

## Reporting a problem

Open a GitHub issue without including real secrets or private code.
