# Limitations

PhishLens helps a person slow down before clicking or replying. It is not a mail gateway, a browser filter, or a finding that a message is safe.

## A quiet result is not safety

Checks look for a fixed set of clues. A message can be hostile without any of them. The assessment says this on every low-risk result, and the disclaimer says it on every result.

## What the checks cannot see

- Attachments and password-protected files are not opened. A screenshot can be chosen so the browser can read a QR code. Picture text that is not in a QR code still needs to be pasted. The picture is not uploaded and not saved.
- Short links are not followed, on purpose. The destination stays hidden, and the result says so.
- Pages are not loaded, and DNS is not resolved. When registration lookup is on, the domain name is sent to the public registration service and to a certificate log. Google Safe Browsing is asked only when a key is set, and it receives the link text, not a visit to the page. Those answers can raise the score and cannot lower it. A miss is not proof the message is safe. A convincing host with no lexical clue can still score low.
- The header parser reads a header block, including one that starts after a short intro, and common encoded bodies. It is still not a full mail client.
- Phrase lists cover English, Norwegian, Swedish, Danish, German, French, and Spanish scam phrases. Other languages still need more phrases.
- A write-up about phishing can contain the same phrases and score higher because of that.
- A casual sentence such as "please verify your password" can still score as high as a fraud request. A reminder to reset a password is mild. A fee or refund mention is ignored unless the message asks to pay, click, or confirm. A mention of a gift card is not treated as a request to buy one. A phrase is ignored when it is directly negated, as in "do not verify your password".
- The brand list is short. Real organizations that are missing from it will not get a lookalike warning. Names that are also ordinary words, such as a host that is exactly `chase.example`, can be flagged.
- A one-character typo is only checked for brand names of six letters or more, so shorter names produce fewer accidental hits and also miss some lookalikes.
- International domains written in punycode get a mild clue even when they are legitimate. Mixed-script hosts are treated as serious.
- Shared hosting such as `github.io` is only a note, unless another brand name appears in front of it.
- The optional model can be wrong, vague, or unavailable. It cannot lower the local score, and it is not a substitute for the local checks.
- A reputation service reports whatever the operator connected. A "not listed" answer is not evidence that a link is safe.
- Storage, when both the operator and the user turn it on, is a local JSONL file. It is not access-controlled beyond the machine and the process.

## Network files

The check page can also read a pcap or pcapng you attach. That reading stays separate from the message score.

- It does not listen to your network, run Wireshark, or open the link.
- It lists DNS question names, TCP endpoints, unencrypted HTTP Host headers, and TLS server names. It does not decrypt traffic, and it does not keep passwords or page bodies from the file.
- A name that appears in both the message and the capture is a lead. It is not proof the message caused that traffic, and a missing name is not proof the message is safe.
- The file is discarded after the request. PhishLens does not save captures. A QR picture chosen on the check page is read in the browser and is not saved.
- DNS over TCP, and packet types other than the ones listed above, can be skipped. The report says how many packets were skipped.

See [network.md](network.md).

## What PhishLens will not do

It does not send email, click links, log into accounts, or generate phishing content. Optional network calls go to the model, a reputation endpoint the operator configured, the public registration service, a certificate log, Google Safe Browsing when a key is set, or URLhaus when a key is set. They do not go to the site in the message.
