# Configuration

PhishLens runs with no configuration. Local checks stay on the machine, links are not opened, and submissions are not saved.

Secrets belong in the environment or in a gitignored `.env` file. `.env.example` lists the variable names with empty secrets. PhishLens loads `.env` from the repository root and does not override variables that are already set. Do not commit `.env`.

## Server

| Variable | Default | Purpose |
| --- | --- | --- |
| `PHISHLENS_HOST` | `127.0.0.1` | Address to bind |
| `PHISHLENS_PORT` | `8000` | Port to bind |

Binding to `127.0.0.1` keeps the app on your own computer. If you change the host, anyone who can reach that address can submit text, and can use any optional service you configured.

`docker compose up` sets `PHISHLENS_HOST` to `0.0.0.0` inside the container and publishes the port as `127.0.0.1:8000` on your machine. The container can receive the forwarded connection, and other computers on your network still cannot open the page.

## Network files

There is no setting for packet capture. PhishLens does not listen on a network interface. On the check page you can attach a pcap or pcapng, or use the built-in fictional capture. The file is limited to 8 MB, read in memory, and discarded. It is never written to `data/`.

## Storage

Storage is off unless both of these are true:

1. `PHISHLENS_ALLOW_STORAGE` is `true`, `1`, `yes`, or `on`.
2. The person running that analysis checks **Save this submission on the server** (`remember: true` in the API).

Saved rows are appended to `PHISHLENS_STORAGE_PATH`, which defaults to `data/analyses.jsonl`. Each row contains the time, the verdict, the score, and the full pasted text. The `data/` directory is gitignored.

If storage is off, the checkbox is disabled and a request that asks to save still analyzes the text without writing it.

## Local blocklist

Set `PHISHLENS_BLOCKLIST_PATH` or create `data/blocklist.txt`. One domain per line. Blank lines and `#` comments are ignored. `examples/blocklist.txt` is a template and is not loaded automatically.

A listed domain is reported as a clue from the "Local blocklist" source.

## Optional AI review

| Variable | Default | Purpose |
| --- | --- | --- |
| `PHISHLENS_AI_API_KEY` | empty | Turns the review on |
| `PHISHLENS_AI_BASE_URL` | `https://api.openai.com/v1` | OpenAI-compatible base URL |
| `PHISHLENS_AI_MODEL` | `gpt-4o-mini` | Model name |

When the key is set, the full pasted text is sent to `POST {PHISHLENS_AI_BASE_URL}/chat/completions`. The interface says that a model is configured. The meta endpoint reports `ai_configured` and the model name. It does not return the key or the base URL.

Saved labels are a separate switch. Set `PHISHLENS_ALLOW_TRAINING` to `true` and, if you want a different file, `PHISHLENS_TRAINING_PATH` (default `data/training.jsonl`). On a result you can save the pasted text as `phishing` or `ordinary`. Those lines stay in `data/`, which is gitignored. They are added to the model request only when training is on and an API key is set. They are not a new score, and they cannot lower the local checks. With training off, `POST /api/train` is refused and any existing file is not sent.

The model is instructed to return JSON only:

```json
{"concern": "low", "explanation": "One or two defensive sentences."}
```

`concern` is `low`, `medium`, or `high`. The explanation is shown as a model comment. It can raise the score and cannot lower it. If the call fails, the source is marked "Did not finish" and the local checks remain.

Do not enable HTTP client debug logs while a key is set. Those logs can print the `Authorization` header. PhishLens turns `httpx` logging down to warnings.

## Registration and list

| Variable | Default in the running app | Purpose |
| --- | --- | --- |
| `PHISHLENS_ALLOW_LOOKUPS` | on | Send up to three domain names to the public registration service |
| `PHISHLENS_URLHAUS_AUTH_KEY` | empty | Optional free key from [auth.abuse.ch](https://auth.abuse.ch/) |
| `PHISHLENS_SAFE_BROWSING_KEY` | empty | Optional Google Safe Browsing key. Sends the link text to Google, and does not open the page |
| `PHISHLENS_RATE_LIMIT` | 30 | Checks allowed from one address in a minute. `0` turns the limit off |

The registration request uses the domain name only, for example `example.com`. The path and the rest of the message stay on this machine, and the link is not opened. A domain registered within 30 days adds a strong clue. An older registration is shown as a note and cannot lower the score. Set `PHISHLENS_ALLOW_LOOKUPS` to `false` to keep the check local.

The list is queried only when the URLhaus key is set. A hit adds a serious clue. A miss adds nothing.

## Reputation service

| Variable | Purpose |
| --- | --- |
| `PHISHLENS_THREAT_INTEL_URL` | Endpoint that receives extracted links |
| `PHISHLENS_THREAT_INTEL_API_KEY` | Bearer token for that endpoint |

Both must be set. PhishLens then `POST`s up to five `http` or `https` links:

```http
POST /check HTTP/1.1
Authorization: Bearer <key>
Content-Type: application/json

{"url": "https://example.test/path"}
```

A hit looks like:

```json
{"threat": true, "detail": "Listed as phishing."}
```

Any other object with `"threat": false`, or without a true `threat` field, adds no clue. The service's detail text is shown to the user, so the service should return a short defensive phrase. Connection errors leave the local result in place.

This call goes to the URL you configured. It does not open the submitted link.

## What the meta endpoint exposes

`GET /api/meta` returns whether storage, AI, threat intelligence, and the blocklist are configured, plus the analyzer names and the score bands. It does not return secrets or pasted text.
