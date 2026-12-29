# How PhishLens analyzes a submission

PhishLens is a decision-support tool. It does not decide that a message is safe, and it does not prove that a message is an attack.

Each analysis does three different jobs:

1. Checks report **observations**. An observation is a clue, with a title, an explanation, a short piece of evidence, a severity, and the name of the check.
2. The scorer turns those severities into a **score** and a **verdict**. That text is the assessment. It is stored separately from the observations.
3. Every registered check returns a **source report**, including checks that were skipped or turned off.

The browser shows those three pieces in separate sections. It also shows a reading: the host, whether a short link was expanded, and whether mail authentication was queried. The reading does not add or remove points.

## Score

The weights live in `phishlens/scoring.py`.

| Severity | Points | Typical meaning |
| --- | --- | --- |
| info | 0 | Context that should not raise the score |
| low | 10 | A mild clue |
| medium | 24 | A strong clue |
| high | 56 | A serious clue |

| Score | Verdict |
| --- | --- |
| 0-20 | Low risk |
| 21-55 | Suspicious |
| 56-100 | Likely phishing |

The score stops at 100. Points only add. A later check cannot erase an earlier clue. The same type of clue is counted once, so three short links do not add three times. The optional model is weighted below its own words: a model "high" concern adds 24 points, a "medium" concern adds 10, and a "low" concern adds 0. A model comment alone cannot reach Likely phishing.

## What is submitted

The pasted text is classified as a link, an email, or a message.

- A single web address is a link.
- Text that starts with a `From:` header containing an email address is an email.
- Anything else is a message.
- The user can override that choice.

Links are taken from plain URLs, HTML `href` values, and Markdown links. Up to 40 links are checked. If a paste has more, a later lookalike is kept and the result says that some links were left out. Email headers are read from a header block, including one that starts after a short intro. Common encoded bodies are decoded locally. PhishLens does not open attachments.

## Checks

### Link and domain checks (`url_signals`)

Local only. The link is not opened and DNS is not queried.

- `javascript:`, `data:`, and `vbscript:` addresses are a serious clue.
- A user name before `@` in the address is a serious clue, because the host after `@` is the destination.
- A raw IP address is a strong clue.
- A familiar organization name on the wrong registered domain is a serious clue. So is a one-character typo of a longer brand name, `rn` written in place of `m`, a brand glued into a longer host, or a brand name beside words such as `login` or `secure`.
- Only a domain listed for that organization counts as official. `google.no` is listed. `google.example` is not.
- Mixed writing systems in the host are a serious clue.
- Punycode that does not match the brand list is a mild clue.
- A known shortener is a strong clue. Short links are not expanded, because requesting them can tell the sender that the message was checked.
- A sign-in style path on a domain that is not in the local organization list is a mild clue.
- A domain on the built-in organization list, or on a shared-hosting list, adds a note worth zero points. The note says that the list is not proof the page is genuine.

The brand and organization lists are in `phishlens/brands.py`. Official domains are there so the real organization's own host is not flagged. A match is lexical. It does not identify the operator of the site. The reading names the site a person would actually visit, such as the registered domain behind a longer host. That reading does not add points.

### Message language (`text_signals`)

Looks for phrases about passwords and security codes, payment or gift cards, account threats, parcel and toll notices, impersonation, secrecy, and urgency. English, Norwegian, Swedish, Danish, German, French, and Spanish phrases are included. A delivered verification code is not treated as a request for that code. A request to send a code is checked in those languages, including "sende koden". A mention of a gift card is not treated as a request to buy one. A phrase is ignored when it is directly negated, as in "do not verify your password". A phrase is matched as its own word, so "urgent" does not match inside "insurgent".

Urgency alone is mild. Three urgency phrases together become a strong clue. A reminder to reset or update a password is mild. A fee or refund is serious only when the message asks to pay, click, or confirm. A direct password or payment request is serious. Account threats and secrecy are strong.

### Link text comparison (`link_mismatch`)

Compares visible text with the destination in HTML, Markdown, and `visible <https://destination>` pairs. A serious clue is reported when the visible text looks like a different domain, or names an organization while the destination is not that organization's domain.

### Email header checks (`email_structure`)

If the paste starts with a `From:` header:

- A sender domain that imitates a known organization is a serious clue.
- A display name that names an organization while the address domain does not is a serious clue. Two-word names such as Wells Fargo are read as well.
- A `Reply-To` domain that differs from the `From` domain is a strong clue. Mailing lists do this too.
- A pasted `Authentication-Results` or `Received-SPF` line that says SPF, DKIM, or DMARC failed is a strong clue. PhishLens does not query those records itself.

### Local blocklist (`blocklist`)

Off until `data/blocklist.txt` or `PHISHLENS_BLOCKLIST_PATH` contains at least one domain. A listed host is a serious clue. This is the operator's list, not a global feed.

### Registration and list (`public_lookup`)

On when the app is started normally. Tests and a `Settings` object leave it off unless `allow_lookups` is set. The check sends up to three registrable domain names to the public RDAP service. It does not send the path, and it does not open the link. A domain registered within 30 days is a strong clue. An older date is a note and adds no points. A name missing from the registration data is a mild clue. Documentation names such as `.example` are not queried.

If `PHISHLENS_URLHAUS_AUTH_KEY` is set, the same domain names are also sent to URLhaus. A listing is a serious clue. Not being listed adds nothing and is not a clearance.

### Public sources (`public_intel`)

When registration lookup is on, the same domain names are also checked in public Certificate Transparency logs. The first log is Cert Spotter. If that log does not answer, crt.sh is asked. A certificate first seen within 14 days is a strong clue. An older certificate is a note and adds no points. If `PHISHLENS_SAFE_BROWSING_KEY` is set, up to five links are sent to Google Safe Browsing. A hit is a serious clue. A miss adds nothing. The page itself is not opened.

### Reputation service (`threat_intel`)

Off until both `PHISHLENS_THREAT_INTEL_URL` and `PHISHLENS_THREAT_INTEL_API_KEY` are set. The check sends up to five `http` or `https` links to that service. It does not request the link itself. A `{ "threat": true }` response is a serious clue. See [configuration.md](configuration.md).

### Optional AI review (`optional_ai`)

Off until `PHISHLENS_AI_API_KEY` is set. The pasted text is sent to an OpenAI-compatible chat endpoint. The model is asked for a concern level and a short defensive explanation, and nothing else. The comment is labeled as a model comment, not as an observed clue. If the call fails, the local checks still stand.

## Adding a check

Register it in `phishlens/analyzers/__init__.py`. The pipeline will include it in `sources` for every analysis. See [CONTRIBUTING.md](../CONTRIBUTING.md).

## Pictures and QR codes

A screenshot or QR picture can be chosen on the check page. The browser reads the QR code locally. The picture is not uploaded and not saved. If a QR code holds a link or message, that text is checked. The link is still not opened. If no QR code is found, the page asks for the words from the picture.

## A larger test set

`phishlens/corpus.py` holds fictional ordinary, suspicious, and phishing-style messages, including ordinary sentences that should stay low and lookalikes that should not. `python -m phishlens.evaluate` prints misses and false alarms. The domains are reserved example names, so the set can be run without opening a live site.

## Network files are not a check

A pcap or pcapng is read on the same page as the message, under a separate heading. It is not part of the scoring pipeline, so it cannot raise or lower the message score. See [network.md](network.md).
