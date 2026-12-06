# Network files

The check page can also read a pcap or pcapng. That reading does not replace the message checks, and it does not change their score.

## What you do in the lab

1. On the message page, paste the URL, email, or message.
2. Leave the suspicious link closed on your everyday computer.
3. If you need packet evidence, capture traffic in a controlled lab with Wireshark or another capture tool.
4. Export a pcap or pcapng file.
5. On the same page, attach that file, or use the fictional capture, and paste the same message. One result lists the message score and, beneath it, which names appear in both places.

The fictional capture button builds a small sample on the server so you can see the report without a file from your machine. It uses documentation names and a TEST-NET address. It is not your traffic.

## What the file reader keeps

- DNS question names from UDP port 53.
- TCP source and destination, plus whether a packet started a connection.
- The Host header of an unencrypted HTTP request.
- The server name in a TLS client handshake.

## What it leaves out

- Packet bodies beyond those fields, including passwords and files.
- Decrypted TLS contents. PhishLens does not have the keys and does not try to obtain them.
- DNS over TCP.
- A verdict that the traffic is phishing. The message verdict, when you paste a message, still comes only from the text checks.

A shared name means the capture mentioned a name that was also in the message. It does not prove the message caused the packets. A missing name does not mean the message is safe.

The upload is limited to 8 MB. PhishLens reads it in memory and discards it. Captures are not written to `data/`, and the page does not store them in the browser.
