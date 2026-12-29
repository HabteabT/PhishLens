# PhishLens

PhishLens helps you pause before you click. Paste a link, an email, or a message. It shows the clues it can see, then a score: **Low risk**, **Suspicious**, or **Likely phishing**.

Try it here: [https://phishlens-livid.vercel.app](https://phishlens-livid.vercel.app)

A low score does not mean the message is safe. A high score is not proof of an attack. If something matters, check it through a channel you already trust.

## What you can do

- Paste a URL, an email, or a message, or choose a screenshot so a QR code can be read in the browser.
- Read the verdict, the score, and the clues behind them.
- See which checks ran, which did not apply, and which are turned off.
- Get practical next steps, such as contacting the sender through a known channel.
- Add another check, a local blocklist, or an optional model or reputation service.
- Read a pcap or pcapng from a controlled lab and see which names also appear in the message.

## Quick start

Docker is the simplest way to run PhishLens. From the project folder:

```powershell
.\start.ps1
```

The script starts PhishLens in the background and prints the address, usually [http://127.0.0.1:8011](http://127.0.0.1:8011). If that port is already taken, it uses the next free port and prints that address instead. Closing the window does not stop the app. Run `docker compose down` when you want it to stop.

The page is published only on your own computer. Inside the container the app listens on all interfaces so Docker can forward that port.

### Without Docker

Python 3.10 or newer is required. `pip install .` uses `pyproject.toml`, which includes the same packages as `requirements.txt`.

Windows:

```powershell
.\run.bat
```

macOS or Linux:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt -r requirements-dev.txt
.venv/bin/python -m phishlens
```

Open [http://127.0.0.1:8011](http://127.0.0.1:8011). The message check is `/api/analyze`. A capture is `/api/capture`. `/api/meta` says what is turned on, and it does not include secrets.

Run the tests from the repository root:

```bash
python -m pytest
python -m phishlens.evaluate
```

## What it processes and stores

PhishLens reads the URL, email, or message you paste. A screenshot can be chosen so a QR code is read in the browser. A capture file is a second input, and only when you attach one or use the fictional capture.

- Local checks run on the machine where the app is running. They do not open the link, and they do not contact the site in the message. When public lookup is on, the domain name is sent to the registration service and to public certificate logs. Google Safe Browsing is asked only when a key is set. Those answers can raise the score and cannot lower it.
- By default the paste is kept only for that request. It is not written to disk, and the page does not save it in browser storage.
- A submission is stored only when storage is turned on and you opt in for that analysis. The saved row is the full text plus the time, verdict, and score, in `data/analyses.jsonl` on that server. That folder is gitignored.
- An optional AI review sends the pasted text to the configured model only when an API key is set.
- An optional reputation check sends extracted links to the configured service only when that service is set. It does not send the rest of the message, and it does not open the links.
- A network file is read only when you attach a pcap or pcapng on the same page, or when you use the built-in fictional capture. PhishLens does not listen to your network. The file is not saved. DNS names, TCP endpoints, HTTP Host headers, and TLS server names are the fields it keeps. Passwords and encrypted page contents are not. The capture appears in the same result as the message, and it does not change the score.

Details are in [docs/configuration.md](docs/configuration.md) and [docs/network.md](docs/network.md).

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
phishlens/network.py   Reads a capture and lines its names up with the message. It does not change the score.
phishlens/web/         The browser interface. The message and an optional capture share one page.
docs/                  Analysis, limitations, network files, and configuration.
```

## Configuration

Copy `.env.example` to `.env` only when you want an optional integration. Keys stay in the environment. Do not commit them.

See [docs/configuration.md](docs/configuration.md) for storage, the optional model, the reputation service, and the local blocklist. See [docs/analysis.md](docs/analysis.md) for how the checks work, and [docs/limitations.md](docs/limitations.md) for what they miss.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). New checks should report observations and a source. They should not silently change someone else's score downward.

## License

PhishLens is released under the MIT License, so other people can use, change, and share it. See [LICENSE](LICENSE). The copyright holder is Habteab Teame.
