# CipherIntake — Next-Level User Stories & 10-Year Product Roadmap

**Goal:** become the default way regulated firms collect, hold, prove and eventually destroy sensitive client documents, and stay the category leader through 2036.
**Positioning:** *"The only intake platform that cannot read your clients' documents, and can prove it."*

---

## 1. Why this wins for 10 years

| Durable tailwind | What it means for CipherIntake |
| :--- | :--- |
| Quantum threat to RSA/ECC (NIST PQC migration deadlines 2030–2035) | Already hybrid ML-KEM + X25519, ML-DSA + Ed25519. Competitors must retrofit; we are crypto-agile by design. |
| Rising breach liability and regulation (GDPR, HIPAA, GLBA/FTC Safeguards, DORA, NIS2, SEC, state privacy laws) | Server-blind storage turns a breach from "disclose and pay" into "ciphertext only". |
| AI everywhere, plaintext nowhere | Privacy-preserving AI (on-device classification and extraction) is the next moat. |
| Clients expect consumer-grade UX | Zero-account upload, Google-grade simplicity, mobile first. |
| Auditors want evidence, not promises | Signed receipts, hash-chained audit logs, a public verifier. |

**Moats to protect:** (1) zero-knowledge by construction, (2) verifiable receipts anyone can check, (3) crypto-agility, (4) the best client-side UX, (5) an open, auditable core.

---

## 2. Personas

| ID | Persona | Core need |
| :--- | :--- | :--- |
| P1 | **Firm Owner / Admin** (CPA, law partner, wealth advisor) | Protect the firm, prove compliance, control cost |
| P2 | **Staff Reviewer** | Clear a queue fast, never chase a client |
| P3 | **External Client** | Upload in two minutes on a phone, no account, feel safe |
| P4 | **Auditor / Regulator** | Verify without trusting the vendor |
| P5 | **Compliance / Security Officer** | Policy, key governance, evidence packs |
| P6 | **Integrator / Developer** | API, webhooks, embeds into practice software |
| P7 | **Enterprise IT Admin** | SSO, SCIM, data residency, BYOK |

---

## 3. Epics and user stories

Priority: **P0** ship next, **P1** within 6 months, **P2** within 18 months, **P3** strategic (2–10 years).
Each story follows *As a … I want … so that …*, with acceptance criteria (AC).

### Epic A — Delight and trust UX (Google-grade simplicity)

| ID | Story | Pri |
| :--- | :--- | :--- |
| A1 | As a **client**, I want to upload by drag-drop, camera scan or paste from my phone, so that I finish in under two minutes without an account. **AC:** mobile camera capture with auto-crop and edge detection, multi-page scan to a single PDF, all processed on-device. | P0 |
| A2 | As a **client**, I want a progress checklist with plain-language status ("Needs 1 more document"), so that I know exactly what is left. **AC:** zero crypto jargon by default; a "How is this protected?" drawer for the curious. | P0 |
| A3 | As a **staff reviewer**, I want a global command bar (Ctrl+K) to jump to any request, client or action, so that I work at keyboard speed. | P1 |
| A4 | As a **user**, I want light, dark and high-contrast themes that follow my system setting, so that the app is comfortable and accessible. **AC:** WCAG 2.2 AA verified in CI. | P0 |
| A5 | As a **non-English client**, I want the portal in my language with right-to-left support, so that I am not blocked. **AC:** launch with 12 languages, firm-customisable wording. | P1 |
| A6 | As a **client with a disability**, I want full screen-reader and keyboard support, so that I can submit independently. | P0 |
| A7 | As a **firm**, I want white-label portals (logo, colours, custom domain), so that clients see my brand. | P1 |
| A8 | As a **client**, I want to resume an interrupted upload on a poor connection, so that I never restart a 200 MB file. **AC:** chunked, resumable, background-retry uploads. | P0 |

### Epic B — Smart intake (privacy-preserving AI)

| ID | Story | Pri |
| :--- | :--- | :--- |
| B1 | As a **client**, I want the portal to tell me instantly that a photo is blurry, cropped or the wrong document type, so that I fix it before submitting. **AC:** on-device model only; no file content leaves the browser. | P1 |
| B2 | As a **reviewer**, I want key fields (name, dates, totals, IDs) extracted locally and shown beside the document, so that review takes seconds. **AC:** extraction runs in the reviewer's unlocked browser; results are never sent in plaintext. | P2 |
| B3 | As a **firm**, I want an AI assistant that drafts the document checklist from a one-line description ("2025 individual tax return, rental income"), so that request creation takes under 30 seconds. | P1 |
| B4 | As a **reviewer**, I want duplicate, tampered or expired-ID detection with explainable flags, so that fraud is caught early. | P2 |
| B5 | As a **compliance officer**, I want an opt-in confidential-compute or fully local model option, so that AI never weakens the zero-knowledge promise. | P3 |

### Epic C — Workflow and productivity

| ID | Story | Pri |
| :--- | :--- | :--- |
| C1 | As a **firm**, I want recurring requests (annual tax season, quarterly KYC refresh) created automatically, so that nothing is forgotten. | P1 |
| C2 | As a **reviewer**, I want bulk approve, reject and remind with keyboard shortcuts, so that I clear 100 items in minutes. | P0 |
| C3 | As a **firm owner**, I want a pipeline board (Requested → In progress → In review → Complete) with SLA timers, so that I see bottlenecks. | P1 |
| C4 | As a **client**, I want reminders by email, SMS and WhatsApp with smart timing, so that I respond sooner. **AC:** reminders contain no document or client PII; opt-in dispatch address only. | P1 |
| C5 | As a **reviewer**, I want encrypted comments and @mentions on items, so that the team collaborates without exposing data. | P1 |
| C6 | As a **firm**, I want e-signature and form-fill (engagement letters, W-9, consent forms) in the same portal, with PQC-signed results. | P2 |
| C7 | As a **firm**, I want a reusable template marketplace by industry and jurisdiction (tax, legal, KYC/AML, mortgage, healthcare), so that setup takes minutes. | P1 |
| C8 | As a **client**, I want one portal for all my requests across firms, so that I do not juggle links. **AC:** optional passkey-based client wallet; still no password. | P2 |

### Epic D — Security, identity and key management

| ID | Story | Pri |
| :--- | :--- | :--- |
| D1 | As an **admin**, I want passkeys (WebAuthn) and TOTP MFA required for staff, so that credential theft is not enough. | P0 |
| D2 | As an **admin**, I want to unlock the vault with a passkey PRF or hardware key instead of a passphrase, so that unlocking is phishing-resistant and fast. | P1 |
| D3 | As an **admin**, I want M-of-N Shamir recovery split across trustees, so that losing one person or paper kit never loses data. | P1 |
| D4 | As an **enterprise IT admin**, I want SSO (SAML/OIDC), SCIM provisioning and just-in-time access, so that staff lifecycle is automated. | P1 |
| D5 | As an **enterprise**, I want BYOK / HYOK and customer-controlled storage (own S3/Azure/GCS), so that keys and data stay in my tenancy. | P2 |
| D6 | As a **security officer**, I want crypto-agility: algorithm suites versioned, with one-click background re-wrap to new suites (e.g. ML-KEM-1024, SLH-DSA, HQC), so that we survive any cryptanalytic surprise. | P1 |
| D7 | As a **security officer**, I want continuous posture scoring, anomaly alerts and SIEM export (Splunk, Datadog, Sentinel), so that the SOC sees everything. | P1 |
| D8 | As an **auditor**, I want independent third-party audits, a public bug bounty and reproducible builds with signed releases, so that trust is verifiable. | P1 |
| D9 | As a **client**, I want malware scanning that preserves zero-knowledge (client-side WASM scan before encrypt), so that firms are protected without server plaintext. | P2 |
| D10 | As an **admin**, I want legal hold and break-glass dual-control (two approvers) for exceptional access, so that regulated edge cases are covered. | P2 |

### Epic E — Compliance and evidence

| ID | Story | Pri |
| :--- | :--- | :--- |
| E1 | As a **compliance officer**, I want one-click evidence packs (SOC 2, ISO 27001, HIPAA, GDPR, DORA) generated from live controls, so that audits take hours, not weeks. | P1 |
| E2 | As a **firm**, I want retention policies per document type with automatic cryptographic purge and signed destruction certificates, so that deletion is provable. | P0 |
| E3 | As an **auditor**, I want receipts anchored to an independent transparency log and public timestamp authority (RFC 3161 / blockchain-optional), so that proof outlives the vendor. | P1 |
| E4 | As an **auditor**, I want a standalone offline verifier (CLI, WASM and mobile) that works with no CipherIntake server, so that receipts are valid in 30 years. | P0 |
| E5 | As a **DPO**, I want data subject access and erasure workflows, residency regions (US, EU, UK, IN, AU, CA) and a live sub-processor list, so that privacy requests are handled in-product. | P1 |
| E6 | As a **regulated firm**, I want eIDAS-qualified and AATL-compatible signatures as an option alongside PQC signatures, so that receipts hold up in court today and tomorrow. | P2 |
| E7 | As a **CBOM consumer**, I want a live Cryptographic Bill of Materials export (CycloneDX), so that my own regulators can inventory quantum risk. | P1 |

### Epic F — Platform, ecosystem and scale

| ID | Story | Pri |
| :--- | :--- | :--- |
| F1 | As a **developer**, I want a public REST/GraphQL API, SDKs (TS, Python, Go, Java, .NET) and signed webhooks, so that I can integrate in a day. | P1 |
| F2 | As a **firm**, I want native integrations (Microsoft 365, Google Workspace, QuickBooks, Xero, Drake, CCH, Clio, Salesforce, Zapier/Make), so that approved documents flow to where work happens, re-encrypted to my chosen target. | P1 |
| F3 | As an **ISV**, I want an embeddable upload widget and white-label SDK, so that my product gets zero-knowledge intake. | P2 |
| F4 | As an **ops lead**, I want 99.99% availability with multi-region active-active, status page and per-tenant SLOs, so that tax-day peaks never fail. | P1 |
| F5 | As a **self-hoster**, I want a hardened open-source edition (Docker/Helm), so that sovereign and air-gapped customers can adopt. | P2 |
| F6 | As a **partner**, I want a reseller and MSP console with multi-tenant billing, so that I can serve many firms. | P2 |
| F7 | As a **finance lead**, I want transparent usage-based plans, self-serve billing and a free tier for sole practitioners, so that adoption starts bottom-up. | P0 |

### Epic G — Long-horizon bets (2030–2036)

| ID | Story | Pri |
| :--- | :--- | :--- |
| G1 | As a **customer**, I want fully homomorphic or MPC-based search and analytics over encrypted archives, so that I can query without decrypting. | P3 |
| G2 | As a **citizen**, I want to carry verifiable credentials (W3C VC, EU Digital Identity Wallet, mDL) and share only the needed attributes, so that I upload proofs instead of full documents. | P2 |
| G3 | As a **firm**, I want selective-disclosure and zero-knowledge proofs ("income > X", "over 18") instead of raw documents, so that we collect less data by design. | P3 |
| G4 | As a **security officer**, I want quantum-key-distribution-ready and hardware-enclave key custody options, so that we meet future national-security profiles. | P3 |
| G5 | As an **industry body**, I want an open receipt and envelope standard (CipherIntake Receipt Format) with other vendors implementing it, so that the format becomes the category standard. | P3 |

### Epic H — Plans, storage and payments (implemented in v1.1)

| ID | Story | Status |
| :--- | :--- | :--- |
| H1 | As a **new firm**, I want 1 GB of free encrypted storage with no card, so that I can try the product risk-free. | Done |
| H2 | As a **firm owner**, I want to see my storage used and remaining on the dashboard, so that I am never surprised. | Done |
| H3 | As a **firm owner**, I want to upgrade to Pro ($20/mo, 100 GB) by paying with Google Pay and submitting the UPI transaction ID, so that I can pay in India without a card. | Done (manual confirmation) |
| H4 | As the **platform operator**, I want a secret-protected approval page to confirm payments and activate Pro for 30 days, so that upgrades stay safe. | Done |
| H5 | As a **client**, I want a clear message if the firm's storage is full, so that I know the failure is not on my side. | Done |
| H6 | As a **firm owner**, I want automatic payment confirmation (Razorpay / Stripe webhooks), renewal reminders, invoices and GST receipts, so that billing needs no manual work. | P1 |
| H7 | As a **firm owner**, I want extra storage add-ons (500 GB, 1 TB) and annual discounts, so that I can scale cheaply. | P1 |
| H8 | As a **firm**, I want a storage cleanup assistant (large and expired files, purge suggestions), so that I can stay within my plan. | P1 |

---

## 4. Roadmap

| Horizon | Theme | Key deliverables |
| :--- | :--- | :--- |
| **0–3 months** | Polish and trust | Google-style UI (done in this change), WCAG AA, passkeys + MFA, resumable uploads, camera scan, bulk review, offline verifier, retention + destruction certificates, free tier and billing |
| **3–9 months** | Workflow and compliance | SSO/SCIM, API + webhooks, M365/Google/QuickBooks integrations, recurring requests, pipeline board, i18n, white-label, evidence packs, SOC 2 Type II, external pen test, bug bounty |
| **9–24 months** | Intelligence and enterprise | On-device AI extraction, e-sign, BYOK, data residency, transparency-log anchoring, SIEM export, open-source self-host edition, crypto-agility re-wrap |
| **2–5 years** | Ecosystem | Client wallet, verifiable-credential intake, marketplace, ISV embeds, eIDAS options, FedRAMP / sovereign clouds |
| **5–10 years** | Category standard | ZK selective disclosure, encrypted search/MPC, open receipt standard, quantum-era key custody |

## 5. Success metrics (North Star and guardrails)

- **North Star:** documents collected and verified per week with zero plaintext exposure.
- Client time-to-complete upload: **< 2 minutes** median; completion rate **> 95%**.
- Firm time-to-first-request: **< 5 minutes** from signup.
- Reviewer throughput: **3x** items cleared per hour versus email.
- Availability **99.99%**; security incidents exposing plaintext: **0** (by design).
- NPS **> 60** for clients, **> 50** for firms; WCAG 2.2 AA: **100%** of critical flows.

## 6. Definition of done for every story

1. Zero-knowledge review: no new plaintext PII reaches the server (threat-model note attached).
2. Accessibility (keyboard, screen reader, contrast) verified.
3. Unit, integration and Playwright e2e tests added; crypto changes need test vectors.
4. Audit-log events and CBOM entries updated.
5. Documentation and in-product help updated.
