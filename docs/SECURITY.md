# Threat model

## What this is
A teaching honeypot and mini SOC dashboard. It observes and classifies requests. It is not a WAF: it does not block anything and always answers 200.

## In scope
- Attack strings in requests sent to it, including encoded variants.
- An attacker trying to stay unseen: encoding, or hiding a critical request behind a brute-force alert.
- A client trying to freeze it (silent connection) or fill its memory (`recent_events` is capped; `ip_history` keeps one entry per IP, fine on loopback).
- Text from the network shown in the operator's terminal: treat it as hostile (Rich markup, control characters).

## Out of scope
- Exposure to the internet. It binds to 127.0.0.1 and must stay there by default.
- TLS, authentication, persistence, distributed attacks.

## Working on this repo
Attack strings here are test data for a local detector. Send them only to 127.0.0.1.
