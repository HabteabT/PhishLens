# PhishLens

PhishLens is an open-source decision-support tool for suspicious links, emails, and messages. Paste something you are unsure about. It lists the clues it can see, then gives a separate assessment: **Low risk**, **Suspicious**, or **Likely phishing**.

A low-risk result does not mean a message is safe. A high score is not proof of an attack. Confirm anything important through a channel you already trust.

Local checks run on the machine where PhishLens is running. They do not open the link. Nothing is saved unless an operator turns storage on and you opt in for that analysis. Optional AI and reputation checks stay off until an API key is configured.

## What you can do

- Paste a URL, an email, or a message.
- Read the verdict, the score, and the clues behind them.
- See which checks ran, which did not apply, and which are turned off.
- Get practical next steps, such as contacting the sender through a known channel.
- Add another check, a local blocklist, or an optional model or reputation service.

## Quick start

Python 3.10 or newer is required.

Windows:

```powershell
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt -r requirements-dev.txt
.\.venv\Scripts\python.exe -m phishlens
```

macOS or Linux:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt -r requirements-dev.txt
.venv/bin/python -m phishlens
```

Open [http://127.0.0.1:8000](http://127.0.0.1:8000). The API is at `/api/analyze` and `/api/meta`.

Run the tests from the repository root:

```bash
python -m pytest
```

## How a result is organized

1. **Observed clues** are specific findings, such as urgent language, a lookalike domain, a misleading link, or a request for a password or payment. Each clue names its source.
2. **Assessment** is the score and the verdict. Those are an interpretation of the clues.
3. **Sources** list every registered check and whether it ran.

Score bands:

| Score | Verdict |
| --- | --- |
| 0-20 | Low risk |
| 21-55 | Suspicious |
| 56-100 | Likely phishing |

A serious clue is worth 56 points, so one of them reaches Likely phishing. A strong clue is 24 and lands in Suspicious. A mild clue is 10 and stays Low risk on its own. The numbers live in `phishlens/scoring.py`.

## Project layout

```text
phishlens/analyzers/   Checks. Add a new one here and register it.
phishlens/scoring.py   Weights, verdict bands, assessment text.
phishlens/pipeline.py  Runs the checks and keeps clues separate from the verdict.
phishlens/web/         The browser interface.
docs/                  Analysis, limitations, and configuration.
```

## Configuration

Copy `.env.example` to `.env` only when you want an optional integration. Keys stay in the environment. Do not commit them.

See [docs/configuration.md](docs/configuration.md) for storage, the optional model, the reputation service, and the local blocklist. See [docs/analysis.md](docs/analysis.md) for how the checks work, and [docs/limitations.md](docs/limitations.md) for what they miss.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). New checks should report observations and a source. They should not silently change someone else's score downward.

## License

MIT. See [LICENSE](LICENSE).
