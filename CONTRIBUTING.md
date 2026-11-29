# Contributing to PhishLens

PhishLens is a decision-support tool. Changes should help someone decide whether to trust a message. They should not turn the project into a way to write phishing messages, evade filters, or attack a mailbox.

## Setup

Use Python 3.10 or newer. From the repository root:

```bash
python -m venv .venv
```

Activate the virtual environment, then:

```bash
python -m pip install -r requirements.txt -r requirements-dev.txt
python -m pytest
python -m phishlens
```

On Windows, `.\.venv\Scripts\python.exe` works without activating the environment.

## Adding an analysis method

1. Create a module in `phishlens/analyzers/`.
2. Subclass `BaseAnalyzer`.
3. Set `id`, `label`, and `source_kind` (`heuristic`, `threat_intel`, `ai`, or `blocklist`).
4. Implement `execute(self, submission)`. Return a source report and a list of observations.
5. Register the class in `build_analyzers` in `phishlens/analyzers/__init__.py`.
6. Add tests that cover a hit, a miss, and a case where your check does not apply.
7. Describe the check in `docs/analysis.md`, including false positives you already know about.

A check should name what it saw. The pipeline turns severities into the score. Do not write the verdict yourself.

```python
from phishlens.analyzers.base import BaseAnalyzer

class ExampleWordAnalyzer(BaseAnalyzer):
    id = "example_word"
    label = "Example word"
    source_kind = "heuristic"

    def execute(self, submission):
        if "invoice attached" not in submission.content.lower():
            return self.report("used", "The example phrase was not in the text."), []
        return self.report("used", "Looked for one example phrase."), [
            self.clue(
                observation_id="example-word",
                title="Mentions an attached invoice",
                detail="This is a mild wording clue. It is not proof of fraud.",
                evidence="invoice attached",
                severity="low",
            )
        ]
```

Severities are `info` (0), `low` (10), `medium` (24), and `high` (56). Use `high` only for a clue that is strong on its own. Use `kind="model"` for a model comment so the interface can keep it out of the observed-clue list.

If a check needs the network, make it opt-in with an environment variable, skip it when that variable is empty, and say so in the source report. Do not fetch the URL the user pasted. Requesting a suspicious link can notify the sender.

## Adding an input type

Detection lives in `phishlens/extract.py` (`detect_kind` and `resolve_kind`). The API accepts `auto`, `url`, `email`, and `message`. A new type also needs a button in `phishlens/web/index.html` and a label in `phishlens/scoring.py`.

## Optional integrations

Do not put API keys, tokens, or real submissions in source, tests, or docs. Use placeholders such as `test-key`. Document new variables in `.env.example` and `docs/configuration.md`.

Storage must stay off unless `PHISHLENS_ALLOW_STORAGE` is true and the request sets `remember` to true.

## Tests and interface

Run `python -m pytest` before opening a pull request.

If you change the page, try it in a browser at phone width and desktop width. Analyze one likely-phishing sample, one suspicious link, and one ordinary note. Confirm the disclaimer is visible and that clues and the assessment are separate.

## Reports

If you find a false positive or a missed pattern, a short example and the result you expected are enough. Use fictional domains such as `.example`. Do not include a live phishing kit or a working credential-harvest page.
