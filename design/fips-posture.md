# Snook / Tokenization Platform — FIPS Posture

**Org:** xogtatech.com  •  **Status:** Draft v0.1  •  **Date:** 2026‑08‑12
**Scope:** the whole platform, not the FPE component alone. This note spans
`secure-ingestion-design.md`, `ui-integration-design.md`, and the tokenization
vault's own `tokenization-design.md`; where it contradicts them, it is flagging a
gap rather than settling it.

---

## 0. Decision

> **FIPS 140‑3 is a platform requirement, not an FPE footnote.** It is required
> primarily for data integrity across the pipeline, and secondarily for the
> confidentiality claims. The requirement therefore applies to every cryptographic
> operation the platform performs — hashing, the evidence chain, transport,
> data‑at‑rest encryption — and not only to format‑preserving encryption.
>
> **CAVP validation status is stated loudly wherever a claim is made.** No
> component asserts "FIPS" without saying what is validated, under which
> certificate, and on which operational environment.
>
> **FPE stays free; validation costs.** The FF1 implementation ships in the OSS
> core. A validated build, its certificate, its supported operational
> environments, and the documentation an assessor needs are a paid deliverable.

---

## 1. AES‑GCM‑SIV → AES‑GCM — **fixed 2026‑08‑12**

This was the largest gap, and it was not in the FPE work.

`tokenization-design.md` recorded as **decided**: *"PAN at rest is AES‑GCM‑SIV,
never raw, never FPE"*, while `secure-ingestion-design.md` §3 and §8 describe the
vault as running on **RHEL in FIPS 140‑3 mode**. Those two could not both stand.

**AES‑GCM‑SIV (RFC 8452) is not on the FIPS approved algorithm list.** Submitted
to NIST in 2019 as a proposed mode, still unapproved, and absent from OpenSSL's
FIPS provider for that reason. The underlying AES is approved and GCM
(SP 800‑38D) is approved; the SIV variant is not. Running on a FIPS‑mode RHEL
host does not fix that — the host being in FIPS mode and the algorithm being
approved are different questions.

**Resolved: `pan_ct` now uses AES‑GCM**, in `core/panaead`, via the standard
library — which places the operation inside the Go Cryptographic Module
(CMVP #5247) when built with `GOFIPS140=v1.0.0`. GCM‑SIV could never have that
property, because there is nothing to validate it against.

**Why GCM is safe here despite not tolerating nonce reuse.** Repeating a
`(key, nonce)` pair across two *different* plaintexts leaks the GHASH subkey and
enables forgery, which is precisely what GCM‑SIV was chosen to survive. Giving
that up is only acceptable if reuse is structurally impossible rather than
merely unlikely — and here it is, for three reasons that hold together:

1. The nonce is the token, unique by `PRIMARY KEY (token)` — enforced at insert,
   not assumed from a 64‑bit random draw.
2. The token‑to‑PAN binding is immutable for life, so a nonce is never presented
   with a second, different plaintext. Re‑encrypting a row reproduces an
   identical ciphertext: deterministic, not leaky.
3. DEK rotation changes the key and not the token, so the same nonce under a new
   version is a different pair.

**What it cost.** `PRIMARY KEY (token)` changed status. Under GCM‑SIV a repeated
token was survivable; under GCM it is the control preventing catastrophe.
Anything weakening it — a generator skipping the insert check, a bulk load
disabling constraints, a restore merging two vaults — is now a *cryptographic*
failure rather than a data‑integrity one, and should be reviewed in that light.

**What it did not cost.** A 12‑byte nonce and a 16‑byte tag, identical to
GCM‑SIV, so `pan_ct` kept its stored width and the schema did not move.

**Migration.** Ciphertexts written under GCM‑SIV cannot be read by GCM. The
existing online DEK rotation is exactly the mechanism — rotate to a new version
and the resumable re‑encrypt carries the corpus across, with mixed versions
readable throughout. `core/gcmsiv` is retained for that window, marked
migration‑only, and should be deleted once the last legacy row is re‑encrypted
rather than left as an unapproved mode within reach.

**Documents reconciled 2026‑08‑12.** `secure-ingestion-design.md` §3 previously
described the vault as *"random UUID surrogate ↔ deterministic ciphertext xref
(AES‑KWP primary)"* — three separate divergences from the implementation, not
just the cipher name. It now describes what is built, with the corrections
recorded rather than silently applied. `tokenization-design.md` gains §3.1,
`docs/deviations.md` §4 and security audit finding 3 both close, and the README
and implementation guide follow.

---

## 2. FF1's FIPS story is better than first assessed

An earlier note in `core/fpe` warned that a hand‑rolled FF1 could not be called
FIPS‑approved without its own CAVP certificate. That was too pessimistic, and the
correction matters commercially.

**FF1 is an approved mode.** SP 800‑38G specifies FF1 and FF3; FF3 was broken by
the Durak–Vaudenay attack and revised to FF3‑1, and the draft SP 800‑38G Rev 1
carries FF1 forward. Choosing FF1 over FF3 was the right call and should be
stated as a deliberate one.

**Dedicated CAVP testing for FPE has historically not been available.** The
established pathway is instead:

1. CAVP‑validate the **underlying AES** implementation, and
2. **vendor‑affirm** compliance to SP 800‑38G, with the documentation FIPS
   Implementation Guidance requires for the FF1/FF3 schemes.

That is a materially cheaper and faster route than a dedicated algorithm
certificate, and it is available to an implementation written from scratch — the
affirmation is about conformance to the specification, which is exactly what the
NIST known‑answer vectors in `core/fpe/ff1_test.go` evidence.

**Verify current ACVP status before quoting this.** The position above reflects
the historical state; NIST adds algorithms to ACVP over time, and if FF1 testing
has since become available, the pathway changes and dedicated validation may be
both possible and expected. This is a check to perform, not an assumption to
carry into a customer conversation.

---

### 2.1 If AES comes from validated Go, what is left pending?

**Short answer: FF1 itself — and it is pending at two levels that differ by roughly
two orders of magnitude in cost.**

The Go Cryptographic Module v1.0.0 holds **CMVP certificate #5247** and CAVP
certificate **A6650**, and ships in Go 1.24 and later. Building with
`GOFIPS140=v1.0.0` compiles against the exact snapshot that was submitted for
validation and turns FIPS mode on.

> **Pin v1.0.0 deliberately.** The v1.26.0 module — the one matching the `go 1.26`
> in `go.work` — is currently on the *Modules In Process* list, which means it is
> **not yet validated**. Building on the newest toolchain without pinning gets a
> module whose certificate does not exist yet.

**The rule that decides everything here:**

> You inherit validation for primitives you **call**. You do not inherit it for
> modes you **construct**.

| Operation | Covered by Go's module? | Why |
|---|---|---|
| AES block encryption | **Yes** | A direct call into the validated module. |
| SHA-256 (tweak derivation) | **Yes** | Same — a direct call. |
| **FF1** | **No** | FF1 is a *mode* assembled in our code from AES calls — a CBC-MAC PRF and a ten-round Feistel network. The validated module performed AES; nothing validated performed FF1. |

This is verifiable rather than theoretical. `core/fpe` reports the two facts
separately, and building both ways shows the gap directly:

```
$ GOFIPS140=v1.0.0 go test ./fpe/ -run TestReportStatus -v
  ModuleEnabled (Go Cryptographic Module, CMVP #5247) = true
  FIPSValidated (this FF1 inside a validated boundary)  = false
    AES      FIPS 197          approved=true  validated=true
    SHA-256  FIPS 180-4        approved=true  validated=true
    FF1      NIST SP 800-38G   approved=true  validated=false   <-- the gap
```

**So what is pending, precisely:**

1. **Algorithm level — cheap.** FF1 needs either a CAVP/ACVP algorithm
   certificate, if FPE testing is now available, or vendor affirmation to
   SP 800-38G if it is not (§2). This asserts that our FF1 conforms to the
   specification, which the NIST known-answer vectors already evidence.
2. **Module level — expensive.** For an FF1 *operation* to count as performed by
   a validated module, the module boundary has to contain our FF1 code. Today the
   boundary is Go's and FF1 sits outside it.

**The crux, and the thing most likely to be got wrong in a customer
conversation:** item 1 without item 2 does not produce "FIPS-validated FF1". It
produces a conformant algorithm implementation inside an unvalidated module.
There is no composing your way to validation by calling validated primitives from
unvalidated code.

**The lightest credible path** is therefore a deliberately tiny module boundary —
`core/fpe` alone, a Level 1 software module, relying on the Go module as a bound
module for AES rather than re-validating AES. Level 1 software is the cheapest
tier and is what CMVP has been expediting. It is still a real campaign, but a
small-scoped one, and scoping it small is the single biggest cost decision
available.

**Already done, because it is required on every path:** `core/fpe` performs a
power-on known-answer self-test in both directions at initialisation and refuses
to construct a cipher if it fails — a module that fails self-test must enter an
error state and stop offering services. Doing it now costs nothing and is
prerequisite work whichever route is taken.

---

## 3. Does open‑source crypto get FIPS validated?

Yes, routinely. The belief that OSS crypto is inherently unvalidatable is a
common and expensive misconception, and it is worth being precise about where the
real risk sits, because the real risk is genuine.

**Validated open‑source modules in wide production use:**

| Module | Licence |
|---|---|
| OpenSSL 3.x FIPS provider | Apache 2.0 |
| Bouncy Castle FIPS (BC‑FJA) | Open source, separate FIPS distribution |
| Go Cryptographic Module (Go 1.24+ FIPS 140‑3 mode) | BSD |
| Mozilla NSS | MPL |
| Linux kernel crypto API as shipped in RHEL | GPL |

**Where the risk actually lives.** A FIPS certificate attaches to **a specific
module build running in a specific operational environment** — not to source
code. That single fact explains every version of "OSS can't be FIPS":

- Compile it yourself and you are outside the validated boundary. The source is
  the same; the certificate does not follow it.
- Modify it and the validation is void.
- Run it on an OE the certificate does not name and you are relying on porting
  and vendor‑affirmation provisions, with their own conditions.

This is equally true of commercial crypto — but it *feels* like an OSS problem
because OSS users habitually build from source, which is precisely the act that
steps outside the boundary. So the instinct that it is "always a risk" is half
right: the risk is not that open source cannot be validated, it is that **source
freedom is not a certificate**.

---

## 4. Why this makes the commercial model work

Section 3 is not a caveat to manage — it is the reason the licensing split in
`secure-ingestion-design.md` §8.1 extends cleanly to validation.

If a certificate attached to source code, giving away the FF1 source would give
away the validation with it. Because it attaches to a **build plus an operational
environment**, the two separate naturally:

| Free (OSS core) | Paid |
|---|---|
| FF1 source, NIST known‑answer vectors, the ability to build and run it anywhere | The **validated build**, its certificate, the named supported operational environments, vendor‑affirmation documentation, and the assessor‑facing evidence pack |

This is precisely the model OpenSSL, Bouncy Castle and Red Hat already operate,
which makes it easy to explain and hard to argue with: the customer who wants to
run FPE runs it for nothing, and the customer who needs to *prove* it to a
regulator buys the proof. The price attaches to real, recurring work — lab fees,
re‑validation on new versions, OE coverage, keeping documentation current — and
not to an artificial gate. It is the same honesty argument §8.1 already makes
about the vault.

**Note the asymmetry with the vault add‑on.** The vault is paid because it is
operationally expensive to run. Validation is paid because it is expensive to
*obtain and maintain*. Both are real costs; neither is rent on withheld code.

### 4.1 Certification is not free, and the licence has nothing to do with it

Worth stating plainly because it is the question everyone asks: **an open‑source
module pays exactly what a proprietary one pays.** CMVP has no OSS discount, no
OSS exemption, and no OSS pathway. The fee structure is indifferent to the
licence.

**What is actually paid for:**

| Cost | Notes |
|---|---|
| **NVLAP‑accredited CST lab** | The lab does the testing and writes the report. This is the largest line and it is commercially negotiated, so public figures are unreliable — get quotes. |
| **NIST cost recovery fee** | Paid by the lab before a module moves from *Review Pending* to *In Review*. NIST's own review is not free either, which surprises people who assume the government side is funded. |
| **Your engineering time** | Security policy, design documentation, algorithm inventory, self‑tests, the module boundary definition. Usually underestimated by a wide margin. |
| **Re‑validation** | The one that matters commercially — see below. |

**Timeline.** FIPS 140‑3 validation has historically run two or more years
end to end. CMVP has been automating review and targeted a six‑month queue by
end of 2025 and no queue by mid‑2026 — dates that have now passed, so **check
where that actually landed** before quoting a lead time to any customer. It is the kind of
number a bank will hold you to.

**Re‑validation is why the fee recurs.** A certificate names a module version and
its operational environments. Ship a materially changed module and you are back
in the process; add a platform and you are adding an OE. That is an ongoing cost,
which is the honest justification for an ongoing licence fee rather than a
one‑time charge — the customer is buying maintenance of a live certificate, not a
PDF.

**How open‑source projects actually pay for it.** Every validated OSS module has
a payer behind it, and the arrangements are instructive:

- **OpenSSL** — SafeLogic sponsored the FIPS validation effort, with OpenSSL
  retaining full ownership and control of the module and the validation; Oracle
  pledged funding when that sponsorship ran into difficulty, and Linux Foundation
  CII support featured too.
- **Bouncy Castle** — the Legion of the Bouncy Castle registered as an Australian
  charity in 2013 *specifically* so it could accept donations to fund
  certifications such as FIPS. Its commercial wing, Crypto Workshop, was later
  acquired by Keyfactor, which now sponsors the project.

Neither got it free. Both found someone to pay, and in both cases that someone
monetises support or distribution around the free code — which is the model §4
proposes, already proven twice.

### 4.2 The cost lever: do not validate your own module if you can avoid it

The cheapest certificate is the one you do not buy. Before budgeting a CMVP
campaign, test whether the platform can stand on someone else's validated module:

- **Go 1.24+ ships a FIPS 140‑3 mode** backed by a validated Go Cryptographic
  Module. `go.work` is already on `go 1.26`. If the AES underneath FF1 comes from
  there, the AES half may be covered without any campaign of our own.
- **Rebranding and OEM arrangements exist.** OpenSSL, for one, sells a FIPS 140
  rebranding service. Whether an equivalent fits a pure‑Go stack is worth asking.

**The question this turns on, and it is a lab question rather than a guess:** if
FF1 is implemented in our code calling AES from a separately validated module,
where does the module boundary sit, and can FF1 be vendor‑affirmed from outside
it? The answer determines whether this is a documentation exercise or a full
validation, and the difference is roughly two orders of magnitude in cost. **Ask
a CST lab before assuming either.** Do not carry an assumption about this into a
customer conversation.

---

## 5. Requirements

1. **Every cryptographic operation on the approved list, or explicitly excepted.**
   Inventory what the platform performs — the evidence chain's SHA‑256, HMAC for
   `pan_hmac`, transport TLS, data‑at‑rest, FF1 — and record each one's approval
   status. §1 shows what happens when this is not written down.
2. **No bare "FIPS" claims.** Every claim names the certificate, the module
   version, and the operational environment. A claim that cannot name those three
   is not a claim.
3. **Loud on CAVP status in the software itself**, not only in the documentation:
   the package doc, the startup banner, and the run manifest should each be
   capable of stating whether the running build is a validated one. An operator
   should never have to guess.
4. **The evidence pack states the posture per run.** Parent §6.3 already commits
   to emitting proof on every run; approval status of the algorithms actually used
   belongs in it.
5. **Data integrity first.** The hash chain and manifest digests are where FIPS
   matters most for this platform's specific claims — the tamper‑evident trail is
   the product. An unapproved hash there would undermine the evidence argument
   more thoroughly than an unapproved cipher undermines confidentiality.

---

## 6. Open questions

1. ~~**Resolve AES‑GCM‑SIV (§1).**~~ **Done 2026‑08‑12 — `pan_ct` is AES‑GCM**, and all
   four documents reconciled against the implementation. The follow‑on naming decisions
   are also settled: the mode is `vault-token` (not `vault-uuid` — UUID is a type, not a
   name), and the vault's components are `gateway`, `tokenizesvc` and `vaultsvc` (not
   "Entry Server" / "Entry Gaia"). Both landed before the contract schema is frozen in U0,
   so nothing downstream has to migrate.
2. **Current ACVP status for FF1 (§2).** Vendor affirmation, or dedicated
   validation now available?
3. **Which operational environments does the paid validation cover?** RHEL is
   named for the vault; the extract side targets linux/amd64, linux/arm64 and
   aix‑ppc64. AIX is unlikely to be economically validatable and probably needs an
   explicit carve‑out rather than silence.
4. **Go's FIPS 140‑3 mode as the base.** Go 1.24+ ships a FIPS mode with a
   validated cryptographic module. If the platform builds against it, the AES
   underneath FF1 may already be covered, which would leave only the vendor
   affirmation. Worth checking against the Go version in `go.work` (currently
   `go 1.26`). See §4.2 — this is the largest single cost lever available.
5. **Where does the module boundary sit?** (§4.2) The difference between
   "FF1 is vendor‑affirmed on top of a validated AES module" and "FF1 needs its
   own validated module" is roughly two orders of magnitude in cost. A CST lab
   answers this; we should not.
6. **Current CMVP queue length.** (§4.1) The published targets — six‑month queue
   by end 2025, no queue by mid‑2026 — have now passed. Confirm actual lead time
   before committing to one in front of a customer.

---

*Draft for review. Raises a gap in the parent documents rather than amending them.*
