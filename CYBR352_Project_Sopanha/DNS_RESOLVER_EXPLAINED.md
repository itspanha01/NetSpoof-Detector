# What Is a DNS Resolver? (And Why Module 3 Compares Two of Them)

This is a plain-language explainer for the DNS Cross-Check module
(`dns_crosscheck`, menu option 3), written so you can confidently explain
it to your professor without needing to reference the code.

---

## 1. What a Resolver Actually Is

Computers route traffic by **IP address**, not by name. But humans type
`example.com`, not `93.184.216.34`. Something has to bridge that gap every
single time you visit a website, and that something is a **DNS resolver**
— a server whose entire job is to answer the question:

> "What IP address does this domain name point to, right now?"

Every device has a resolver configured (usually automatically, via your
router or ISP), and every time you open a browser, run `ping`, or run
`curl`, your device silently asks its configured resolver this question
before it can connect to anything.

---

## 2. Why This Matters for Security

Here's the part that makes DNS a security-relevant topic, not just
plumbing: **most devices blindly trust whatever resolver they're told to
use.** That resolver is usually assigned automatically — by your home
router, your workplace network, or your ISP — and your device has no
built-in way to verify the resolver itself is honest.

If an attacker can control or influence which resolver you use — by
compromising your router, sending a malicious DHCP response, or infecting
your machine with malware that edits your DNS settings — they can make
your resolver lie to you. You ask for `yourbank.com`, and instead of the
real IP, you get the attacker's IP. Your browser has no way to know the
difference; it just connects to whatever address it was told. This is
**DNS spoofing / DNS hijacking**.

---

## 3. The Two Resolvers Module 3 Compares

| | System Resolver | Trusted Resolver |
|---|---|---|
| **What it is** | Whatever DNS server your machine is currently configured to use | A fixed, well-known public DNS server: `1.1.1.1` (Cloudflare) |
| **Where it comes from** | Usually assigned automatically (router/DHCP/ISP) | Hardcoded in the script, always the same, regardless of network |
| **Can it be attacker-controlled?** | Yes — this is exactly the weak point an attacker would target | Assumed trustworthy, since it's a fixed, reputable, independently-operated public service |

The detector's logic is simple: **ask both the same question, and see if
they agree.** A healthy, untampered network should get the same real-world
answer from any honest resolver. If they disagree, something is telling
you a different story than reality — and that's the signal worth
investigating.

---

## 4. Example Scenario 1 — Healthy Network (No Attack)

You run:
```
Domain to check (e.g. example.com): example.com
```
Both resolvers are honest, so they agree:
```
[INFO]  System resolver  -> 93.184.216.34,
[INFO]  Trusted resolver -> 93.184.216.34,
[INFO]  No mismatch. 'example.com' resolves consistently.
```
**Explanation for your professor:** this is the expected, normal case —
proof the tool correctly does nothing when nothing is wrong. A detector
that always alerts, or alerts randomly, wouldn't be trustworthy;
demonstrating a clean "no alert" case is just as important as
demonstrating a real one.

---

## 5. Example Scenario 2 — Simulated DNS Hijacking (Real Test Performed)

To prove the detector actually catches tampering, a real (but
self-contained, harmless) attack was simulated: a rogue local DNS server
(`dnsmasq`) was configured to lie specifically about `example.com`,
returning a bogus IP (`6.6.6.6`) instead of the real one. The system's own
resolver was then pointed at this rogue server — simulating exactly what
happens when a router or DHCP config is compromised in the real world.

```
[INFO]  System resolver  -> 6.6.6.6,
[INFO]  Trusted resolver -> 104.20.23.154,172.66.147.243,
[ALERT] DNS MISMATCH for 'example.com': system resolver disagrees with trusted resolver.
```

**Explanation for your professor:** `6.6.6.6` is the forged answer from
the compromised local resolver; `104.20.23.154`/`172.66.147.243` are the
real, correct IPs for `example.com` according to Cloudflare's public
resolver. The mismatch is genuine evidence that the local resolver has
been tampered with — this is exactly the signature a hijacked DNS
configuration would produce in the real world, deliberately reproduced
in a controlled, self-contained way (no other machine or victim needed).

---

## 6. Example Scenario 3 — A Known False Positive (Important Limitation)

```
Domain to check (e.g. example.com): google.com
```
```
[INFO]  System resolver  -> 142.250.198.142,
[INFO]  Trusted resolver -> 142.250.199.78,
[ALERT] DNS MISMATCH for 'google.com': system resolver disagrees with trusted resolver.
```

**This looks like an attack, but it isn't.** Both IPs are real,
legitimate Google servers. Large websites like Google, Cloudflare, and
Amazon use **CDN (Content Delivery Network) load-balancing** — they
intentionally hand out different, equally valid IP addresses to different
resolvers, often based on geographic routing, to spread traffic across
many servers worldwide.

**Explanation for your professor:** this is an honestly-documented
limitation, not a bug that was missed. The technique works reliably
against domains with a single, stable IP address (like `example.com`,
which is deliberately reserved by IANA for documentation/testing and
never load-balanced), but produces false positives against any
CDN-backed domain. A production-grade version of this tool would need a
smarter comparison — e.g., checking whether the two answer *sets* overlap
at all, rather than requiring an exact match — to handle domains that
legitimately return multiple different IPs.

---

## 7. One-Sentence Summary You Can Say Out Loud

> "A resolver is just the server that turns a domain name into an IP
> address; my tool asks two different resolvers the same question and
> flags it when they disagree, because a compromised or lied-to resolver
> is a real, common attack vector — but I also found and documented a
> real limitation, where legitimate CDN load-balancing on sites like
> Google can trigger a false alarm, since those sites intentionally give
> different (but equally correct) answers depending on who's asking."
