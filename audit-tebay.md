# Tebay Services — Web & Security Audit

**Domain:** tebayservices.com  
**Date:** 2026-04-14  
**Scope:** DNS configuration, email security, infrastructure, web presence

---

## Summary

Tebay Services (operated by Westmorland Family Ltd, IT managed by Waterstons) is a UK motorway service operator on the M6 in Cumbria. The website is protected by Cloudflare and email is hosted on Microsoft Exchange Online. Three actionable security findings were identified: DMARC non-enforcement, SPF softfail policy, and missing CAA records.

---

## Infrastructure

| Component | Details |
|---|---|
| CDN / Proxy | Cloudflare |
| IPv4 | 104.21.35.109, 172.67.218.192 |
| IPv6 | 2606:4700:3037::6815:236d, 2606:4700:3032::ac43:dac0 |
| Nameservers | newt.ns.cloudflare.com, mary.ns.cloudflare.com |
| Email | Microsoft Exchange Online (mail.protection.outlook.com) |
| IT Provider | Waterstons |
| Recruitment system | Eploy ATS (_spf.eploy.net authorised sender) |

**Positive:** Cloudflare provides WAF, DDoS mitigation, and TLS termination. IPv6 is fully supported. Email is on a reputable enterprise platform.

---

## Findings

### F1 — DMARC not enforced (High)

**Record:**
```
v=DMARC1; p=none; rua=mailto:westmorlandltd@dmarc.waterstons.com
```

**Risk:** `p=none` means DMARC failures are only reported, never acted on. Spoofed emails purporting to come from `@tebayservices.com` will be delivered to recipients' inboxes without any automated rejection or quarantine.

**Recommendation:** Review DMARC aggregate reports (already flowing to Waterstons), confirm all legitimate senders are covered by SPF/DKIM, then progress the policy:

1. `p=quarantine; pct=10` — quarantine 10% of failures as a canary
2. `p=quarantine; pct=100` — full quarantine
3. `p=reject` — full rejection

---

### F2 — SPF uses softfail (~all) (Medium)

**Record:**
```
v=spf1 a mx ip4:212.67.106.84 include:_spf.eploy.net include:spf.protection.outlook.com ~all
```

**Risk:** `~all` (softfail) instructs receiving mail servers to accept but mark messages from unauthorised senders; many mail servers deliver them anyway. `-all` (hardfail) signals that unauthenticated email should be rejected outright.

**Included senders:**
- `ip4:212.67.106.84` — hardcoded IP (verify this is still a required sending host)
- `include:_spf.eploy.net` — Eploy ATS (recruitment emails)
- `include:spf.protection.outlook.com` — Microsoft Exchange Online

**Recommendation:** After confirming all authorised senders are listed, change `~all` to `-all`. Also periodically review the hardcoded IP `212.67.106.84` to ensure it is still valid and necessary.

---

### F3 — No CAA records (Low)

**Finding:** No Certification Authority Authorisation (CAA) DNS records are present.

**Risk:** Without CAA records, any Certificate Authority trusted by browsers can issue an SSL/TLS certificate for `tebayservices.com`. This increases the blast radius if a rogue certificate were issued.

**Recommendation:** Add CAA records restricting issuance to the CA(s) in active use (e.g. Cloudflare's CA or Let's Encrypt):

```
tebayservices.com.  CAA  0 issue "letsencrypt.org"
tebayservices.com.  CAA  0 issue "cloudflare.com"
tebayservices.com.  CAA  0 issuewild ";"
```

---

## DKIM

DKIM was not directly verifiable without access to the live site headers. Microsoft Exchange Online supports DKIM natively; confirm it is enabled in the Microsoft 365 admin centre under **Email Authentication Settings** for the `tebayservices.com` domain.

---

## Site Availability

The website returned HTTP 503 responses during this audit (consistent with Cloudflare bot-protection or scheduled maintenance). No direct page content, response headers, or CMS fingerprinting was possible as a result. Recommend re-running a full header and content audit when the site is accessible.

---

## Prioritised Recommendations

| Priority | Action |
|---|---|
| High | Progress DMARC policy from `p=none` to `p=quarantine` → `p=reject` |
| Medium | Harden SPF from `~all` to `-all` |
| Medium | Verify hardcoded SPF IP `212.67.106.84` is still required |
| Low | Add CAA records to restrict certificate issuance |
| Low | Confirm DKIM is enabled in Microsoft 365 admin for this domain |
