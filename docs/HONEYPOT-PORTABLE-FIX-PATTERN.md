# Honeypot Detector v2.6.1 — portable fix pattern for keystore2 interceptors

**Status in this repo:** Honeypot Detector v2.6.1 reports **CLEAN (T1 = 0)** across
Hardware Attestation, Runtime and Mount domains on the reference device
(Android 14 / API 34, KeyMint TEE, no StrongBox, unlocked bootloader, KSUN root),
boot class **NATIVE_GREEN**. The fixes that produced that result are documented in
[`../HONEYPOT-A7-A10.md`](../HONEYPOT-A7-A10.md); this file is the *codebase-agnostic*
pattern extracted from them.

**Who this is for:** an engineer or agent re-implementing the same class of fixes in
another open-source keystore interceptor (TEESimulator, a TrickyStore fork, a custom
`keystore2` binder proxy) starting from nothing but a Honeypot report and this
document.

> This document intentionally contains **no keys, keyboxes, certificates or
> secrets**. It describes mechanisms and invariants only.

---

## 1. Goal and non-goals

### Goal

Make Honeypot Detector's Domain A (hardware attestation) T1 probes clean while a
user-supplied keybox is used to re-sign attestation certificates:

| Probe | Id | Target |
| --- | --- | --- |
| Attest-key split | `att_attest_key_split` (A1) | CLEAN |
| Sentinel immutability | `att_sentinel_immutability` (A7) | CLEAN |
| Characteristics / wrapped-import diff | `att_char_wrap_diff` (A10) | CLEAN |

and keep Duck Detector's **attested vs non-attested timing ratio ≤ ~1.1x** ("Not
positive"), i.e. the fix must not make the attested path measurably slower than the
unattested one.

Secondary goal: the boot class may legitimately be a *spoofed* green
(`SPOOFED_GREEN`/`eGreen`) while `NATIVE_GREEN` is only reachable when the whole
policy (RootOfTrust, vbmeta digest, patch levels, characteristics) is coherent. Chase
NATIVE_GREEN only if it does not cost A1/A7.

### Non-goals

* StrongBox / TEE-vs-SB parity probes (no StrongBox hardware on the reference device).
* SOTER / `SoterProtocolProbes` — a different protocol stack.
* Kernel, root-stack (KSUN/Magisk), SELinux or sepolicy work. The module is a
  userspace binder interceptor only.
* **Generate mode as the default.** Software-generated keys reintroduce
  wrapped-import (`-33 INVALID_KEY_BLOB`) and usage-count differentials and are what
  A10 H3a/H4a punish. Leaf-hack (re-sign the TEE leaf) is the default.
* Faking hardware enforcement that the TA does not implement (see §2.2, H4a).

---

## 2. Probe → failure mode → root cause → fix

Notation: `K_norm` = a plain attested key; `K_child` = a key generated with
`setAttestKeyAlias(K_attest)`; `K_attest` = an app-owned `PURPOSE_ATTEST_KEY` key; tags
are KeyMint `Tag` numbers (`705` osVersion, `706` osPatchlevel, `718`
vendorPatchlevel, `719` bootPatchlevel, `704` rootOfTrust, `701` creationDateTime,
`724` moduleHash, `405` usageCountLimit, `7` purpose = ATTEST_KEY).

### 2.1 A7 `att_sentinel_immutability`

**What it measures.** The probe creates/keeps a persistent sentinel key (alias
`hb_sentinel_v2`, fixed challenge), stores `leafSha256`, `interSha256` and
`pubSha256` in `sentinel_anchor.json`, then on later runs re-reads the chain and
compares hashes *while* live-signing with the key.

**Typical failing `rawEvidence`.**

```json
{"samePubKey":true,"certMutated":true,"keyReplaced":false,"sentinelSignOk":true,
 "prevLeaf":"cd69a384…","currLeaf":"0847458b…",
 "prevInter":"22e9a3d8…","currInter":"498b3ee8…"}
```

* `samePubKey=true` → the key identity never changed; only the DER did.
* `certMutated=true` → `prevLeaf != currLeaf` (and/or `prevInter != currInter`).
* `keyReplaced=false` → not a rotation the probe can justify.
* `sentinelSignOk=true` → the private key still matches the leaf, so the module
  *re-signed* rather than replaced the key.

**Root cause in a leaf-hack architecture.** Two independent mechanisms:

1. **Random ECDSA nonce.** A `JcaContentSignerBuilder("SHA256withECDSA")` (or any
   provider-backed ECDSA) picks a fresh random `k` per signature. Re-signing the same
   real TEE leaf with the same keybox therefore produces *different DER every time*.
   Any cache miss, process restart or reboot mutates the leaf hash.
2. **Un-cached read paths.** A cache keyed by `(uid, alias, …)` is bypassed whenever
   the caller uses a `KEY_ID` descriptor (`nspace` + `domain`, `alias == null`), or
   whenever a second hook re-processes an already-processed chain. Rebuilding also
   rebuilds the *intermediate*, which is why `prevInter != currInter`.

**Fix approach.**

* **Deterministic signing (RFC 6979)** for every EC keybox key. Sign with
  `ECDSASigner(HMacDSAKCalculator(SHA-xxx))`, key material obtained from the keybox
  private key (`PrivateKeyInfo` → `PrivateKeyFactory.createKey(...)` →
  `ECPrivateKeyParameters`), emitting `DER SEQUENCE{r,s}` under the matching
  `ecdsa-with-SHA*` `AlgorithmIdentifier`. RSA keyboxes are already deterministic
  (PKCS#1 v1.5) — never switch them to PSS (randomised).
* **Persistent chain cache** (§3.1) keyed by `uid + alias + SHA-256(real leaf
  public key)`, with `KEY_ID` → alias resolution before lookup.
* **Idempotence:** re-hacking an already-hacked chain must yield the same bytes —
  patching the extension twice with the same levels must be a fixed point.

**Invariants after the fix.**

* For a persistent key, `getKeyEntry`/`getCertificateChain` returns byte-identical
  `chain[0]` and `chain[1]` until the key is deleted/replaced or the config
  fingerprint changes.
* `certMutated=false`, `samePubKey=true`, `keyReplaced=false`, `sentinelSignOk=true`
  and identical `prev/curr` hashes **across a reboot**.
* A cache **miss** must still produce the same bytes (deterministic signing is the
  safety net; the cache is the optimisation).

### 2.2 A10 `att_char_wrap_diff`

**What it measures.** Four sub-probes:

* **H1** — certificate `teeEnforced` tags `705/706/718/719` vs the TEE-level
  `Authorization` entries in the same `KeyEntryResponse` (`h1Mismatches`).
* **H1b** — same four tags compared between an **EC** attested key and a plain
  **AES** key (`h1bMismatches`).
* **H3a** — `WrappedKeyEntry` import control vs experiment
  (`h3aCtrlOk`, `h3aExpOk`); a mismatch shows up as
  `-33 KM_ERROR_INVALID_KEY_BLOB` / `-38`.
* **H4a** — `setMaxUsageCount(1)` (`tag 405`) differential: is `405` in
  `teeEnforced` for the direct key (`direct Tee/Sw`) and for the
  app-attest-key-attested key (`ak Tee/Sw`).

**Typical failing `rawEvidence`.**

```json
{"h1Mismatches":"","h3aExpOk":true,
 "h1bMismatches":"tag706(ec=202612!=aes=202407);tag718(ec=20261205!=aes=20240701);tag719(ec=20261205!=aes=20240701)",
 "h4aDirectTee":-1,"h4aDirectSw":1,"h4aAkTee":-1,"h4aAkSw":1}
```

**Root cause.**

* *H1/H1b*: the level patch is applied to the certificate extension only, or only on
  the branch that has a certificate chain. AES/HMAC keys have **no** `certificate` /
  `certificateChain`, so a patch nested inside `if (chain != null)` silently skips
  them and their `KeyCharacteristics` stay at the truthful TEE values while EC keys
  report the spoofed ones. Two different `AttestationLevels` sources (e.g. cert from
  the probe certificate, characteristics from `Build.VERSION`) produce the same
  split on a single key.
* *H3a*: the experiment key (wrap key generated with `setAttestKeyAlias(app attest
  key)`) is forced into a software TA while the control key stays in the TEE; the
  wrapping blob produced by software is not importable by the TEE →
  `-33 INVALID_KEY_BLOB` (or `-38` when `tag 405` is not propagated).
* *H4a*: consequence of the same forcing: a software backend puts `405` in
  `swEnforced` instead of `teeEnforced`, so the control and experiment disagree.

**Fix approach.**

* One `AttestationLevels` value per UID (or per effective calling identity) as the
  single source of truth (§3.2), applied to **both**:
  * the attestation extension (`teeEnforced` tags `705/706/718/719`), and
  * `KeyEntryResponse.metadata.authorizations` (same tags, same `securityLevel`).
* Apply the characteristics patch **unconditionally**, on every successful
  `generateKey` and `getKeyEntry`, independent of whether a chain exists.
* Add missing tags when the certificate carries one the authorization list omitted,
  so the two views cannot diverge.
* Prefer a **truthful source for `osVersion`**: read `Tag.OS_VERSION` from the TEE's
  own authorization during a startup probe, not from a probe certificate that
  another module may have spoofed (a spoofed `160000` on an A14 device trips a
  separate A7 hard issue).
* Keep keys created with a **hardware** designated attestation key on the real TEE
  backend (forward the keygen instead of forging it) — that is what closes H3a and
  keeps H4a symmetric.
* **H4a may remain `Tee=-1 Sw=1`** on a TA that does not enforce `tag 405` in
  hardware: if the control and the experiment are *equal*, the module is coherent and
  the probe reports symmetry. Do **not** spoof `405` into `teeEnforced` — that is a
  new, detectable lie (and would break the control/experiment equality in the other
  direction).

**Invariants after the fix.**

* `h1Mismatches=""` and `h1bMismatches=""`: for every algorithm, cert tags ==
  characteristics tags == the configured levels.
* `h3aExpOk == h3aCtrlOk` (both `true` on the reference device).
* H4a symmetric: `direct Tee == ak Tee` and `direct Sw == ak Sw`.

### 2.3 A1 `att_attest_key_split`

**What it measures.** The probe generates `K_attest` (`PURPOSE_ATTEST_KEY`, P-256,
challenge), then `K_child` with `setAttestKeyAlias(K_attest)` and checks:

* `attLeafHasCa` — `K_attest` leaf `basicConstraints >= 0`;
* `attLeafHasKeyCertSign` — `keyUsage[5]`;
* `attHasPurpose7` — `teeEnforced.purposes` contains `7`;
* `childVerifyOk` — `K_child` verifies against the **returned** `K_attest`
  public key;
* **`K_norm` vs `K_child` "split-brain"** — `attestationVersion`/`keymasterVersion`/
  `attestationSecurityLevel`, `rootOfTrust` (`deviceLocked`, `verifiedBootState`,
  `verifiedBootKey`, `verifiedBootHash`), `tag 724` module hash, `tag 701` layer;
* negative tests: mixed `ATTEST_KEY|SIGN` must be rejected, cross-level
  (TEE attest key → StrongBox child) must be rejected.

`oemX509Quirk` forgives a missing `CA`/`keyCertSign` **only** when
`childVerifyOk && attHasPurpose7` (some OEM TAs omit the extension); it never
forgives `childVerifyOk=false` or a RootOfTrust split.

**Failure shape 1 — "Patch Mode resign break" (signature loss).**

```
Cert(K_child).verify(K_attest.pub) FAILED (Patch Mode resign break!)
attest=true(p7=true,ca=false,kcs=true) child=true verify=false
```

Root cause: the interceptor rewrites **both** leaves independently — the `K_attest`
leaf is rebuilt and signed by the keybox key while keeping the TEE public key, and
the `K_child` leaf is rebuilt and signed by the *keybox* key too. The child is then
signed by the wrong key, so verification against `K_attest.publicKey` fails.

**Failure shape 2 — RootOfTrust split (signature OK, state incoherent).**

```
attest=true(p7=true,ca=false,kcs=true) child=true verify=true
oemX509Quirk=true | note=OEM_X509_CA_OMITTED
ERR=K_norm vs K_child RootOfTrust split (locked=true/false, state=0/2)!
```

Root cause: the opposite over-correction — `K_attest`/`K_child` are passed through
from the TEE untouched (their TBS is signed by the TEE attest key, whose private key
the module does not have, so they cannot be edited). Their extension therefore
carries the **real** RootOfTrust (`deviceLocked=false`, `verifiedBootState=2` on an
unlocked bootloader), while every leaf-hacked `K_norm` carries the **spoofed** one
(`deviceLocked=true`, `verifiedBootState=0`). Passthrough alone can never be clean
once the RoT is spoofed anywhere.

**Fix approach — CA virtualisation.** Make the attest key a CA the module can
actually sign with, so both leaves are re-signed by the same key and can carry one
patched RootOfTrust:

1. When a key is generated with `PURPOSE_ATTEST_KEY` (detect in the keygen
   parameters, or in the reply's authorizations), rebuild **its** leaf as:
   * same subject / serial / validity as the TEE leaf,
   * `subjectPublicKeyInfo` = the **keybox public key** (the key that signs),
   * honest `basicConstraints cA=TRUE` + `keyUsage keyCertSign|digitalSignature`,
   * the attestation extension rebuilt from the TEE extension by the same
     patch pipeline as every other leaf (so purpose `7`, versions and RoT are the
     spoofed, coherent values).
2. Any key generated with `setAttestKeyAlias(<that key>)` is then a **normal**
   leaf-hack: it is re-signed by the keybox key that now appears in the attest key's
   certificate, so `K_child.verify(K_attest.publicKey)` succeeds **and** its
   RootOfTrust equals `K_norm`'s.
3. Persist the "this alias is an attest key" flag across restarts (§3.3) and cache
   the CA variant under a distinct cache identity so a plain chain can never be
   served after virtualisation.

If instead you choose **not** to spoof the RoT at all (all-mirror policy, see §3.4),
passthrough becomes viable and you must keep it for *both* `K_attest` and `K_child` —
the invariant is coherence between the two paths, not any particular pair of values.

**Invariants after the fix.**

* `childVerifyOk=true` — the child is signed by the key advertised in the parent
  certificate.
* `attHasPurpose7=true`, and either `attLeafHasCa && attLeafHasKeyCertSign` or a
  verified child with purpose 7 (`oemX509Quirk` path).
* `K_norm` and `K_child` report identical `deviceLocked`, `verifiedBootState`,
  `verifiedBootKey`, `verifiedBootHash`, `attestationVersion`, `keymasterVersion`,
  `attestationSecurityLevel`, `tag 724` presence/value and `tag 701` layer.
* Normal app keys keep the same chain shape they had before (same builder, same
  intermediate/root), so nothing that verified on stock stops verifying.

---

## 3. Portable architecture patterns

### 3.1 Persistent attestation chain cache

**Purpose:** turn "re-sign on every read" into "re-sign once per (key, config)", which
is what makes A7 stable and keeps the attested path cheap (Duck).

**Keying.**

```
cacheKey = (uid, alias, SHA-256(real leaf public key DER))
```

* `uid` = the *key owner* (presentation uid), not the caller — a granted read must
  land on the same entry.
* `alias` = resolved **before** lookup. `getKeyEntry` is often called with a `KEY_ID`
  descriptor (`nspace` + `domain`, no alias); maintain a `nspace → alias` map (also
  usable from the reply metadata) so `KEY_ID` and alias reads share one entry.
* Include the attest-key CA variant in the key (e.g. alias suffix `#ak`) so a plain
  chain is never served for an alias that must be virtualised (§3.3).
* `SHA-256(real leaf public key)` — never the hacked leaf's — detects key rotation
  without having to touch the entry.

**Storage.** A module-data directory that survives daemon restarts and reboots, e.g.
`/data/adb/tricky_store/attest_cache/` (0600, root-only):

```
<sha256(uid:alias)>.chain     # TSOSS1 header, pubkey hash, config fingerprint, cert count, base64 certs
attest_key_aliases.txt        # uid \t base64(alias) — aliases virtualised as attest CAs
```

Write atomically (tmp file + rename). Keep a memory map as a fast path; the disk copy
is what survives a daemon restart.

**Invalidation rules.**

| Event | Action |
| --- | --- |
| `deleteKey` | drop entry (+ CA variant) |
| `importKey` overwrite / `updateSubcomponent` | drop entry |
| real leaf public key changed | `resolve()` detects hash mismatch → drop and rebuild |
| config fingerprint changed (keybox certs, patch-level config, OS version, boot key) | drop and rebuild once |
| unrelated config reload | recompute fingerprint **without** discarding entries |

The fingerprint must cover every input that can change the output DER: keybox
certificate set, patch-level configuration, `osVersion` policy, boot key. Anything
missing there shows up later as an A7 mutation.

**Why deterministic signing is mandatory.** With a random ECDSA nonce the cache can
only *mask* the problem: the first miss after a reboot changes the hash. RFC 6979
makes the rebuild a fixed point, so even a total cache wipe is harmless. Cache and
deterministic signing are complementary — ship both.

**Diagnostics (debug-gated).** Emit, on your module's log tag:

```
chain-cache HIT   uid=… alias=… leaf=<sha16> inter=<sha16>
chain-cache MISS  uid=… alias=… pub=<sha16>
chain-cache STORE uid=… alias=… leaf=<sha16> inter=<sha16>
chain-cache BYPASS (no alias) uid=…
Chain rebuilt with different leaf bytes for uid=… alias=… (prev=<sha16> curr=<sha16>)   # WARN
```

The last line is the only remaining way A7 can mutate; if it ever appears, the
signature is not deterministic or a config input is missing from the fingerprint.

### 3.2 Single source of truth for attestation levels

**Rule:** exactly one object per calling identity supplies `705/706/718/719`; the
certificate extension builder and the characteristics patcher both consume it. Never
read `Build.VERSION` in one place and the probe certificate in another.

**Coherent policy — pick one per UID, never mix:**

* *spoof-all*: patch all four tags identically on the cert extension and on
  characteristics, for **every** algorithm (EC, RSA, AES, HMAC, KDF…);
* *mirror-all* (`device_default`): publish the TEE's own values on both sides;
* *omit*: remove the tags from both sides.

The failing mode is "EC spoofed + AES stock", which is exactly what an
`if (chain != null)` guard produces. Symmetric keys never have a certificate, so the
characteristics patch must be a sibling of the chain patch, not nested inside it.

**Mechanics.**

* Emit tags in the rebuilt `teeEnforced` sequence; strip the originals so the value
  is not duplicated.
* Replace existing authorizations for those tags and add the missing ones, keeping
  `securityLevel = TRUSTED_ENVIRONMENT` for them.
* Bump a config fingerprint when the levels change (§3.1) so cached chains rebuild.
* `osVersion` should come from the TEE's own `OS_VERSION` authorization captured at
  startup, not from a certificate that a different module may have spoofed.

### 3.3 Attest-key (`PURPOSE_ATTEST_KEY`) handling

**Why passthrough is not enough.** A `K_attest`/`K_child` chain is signed by the TEE
attest key. Its TBS is therefore immutable for the module, so its extension keeps the
**real** RootOfTrust while leaf-hacked `K_norm` carries the spoofed one → A1 split.

**Why naive re-signing is worse.** Re-signing both leaves with the keybox while
keeping the TEE public keys breaks `K_child.verify(K_attest.publicKey)`
("Patch Mode resign break").

**CA virtualisation (the pattern).**

1. **Detect** attest keys. Sources, in order of reliability:
   * keygen parameters contain `Tag.PURPOSE == KeyPurpose.ATTEST_KEY`;
   * the `generateKey` reply's authorizations contain purpose `7`;
   * a `getKeyEntry` reply's authorizations contain purpose `7`;
   * the keygen used a designated attestation key (`attestationKeyDescriptor != null`)
     → the *designated* alias is an attest key.
2. **Rebuild** the attest key's leaf as a signable CA:
   * keep subject / serial / validity from the TEE leaf,
   * `subjectPublicKeyInfo` = the keybox public key used for signing,
   * `basicConstraints cA=TRUE`, `keyUsage keyCertSign | digitalSignature`
     (replace any OEM value; the module really signs the children now),
   * attestation extension rebuilt through the same patch pipeline (purpose `7`,
     versions, RoT all coherent with the rest of the device).
3. **Children** generated with `setAttestKeyAlias` are ordinary leaf-hacks: they get
   the same keybox signature and therefore verify against the parent's advertised
   public key, and their RoT is the same patched value.
4. **Persist** the alias list (e.g. `attest_key_aliases.txt`,
   `uid \t base64(alias)`) and load it at daemon start; the flag must survive the
   restart between two probe runs.
5. **Cache** the CA variant under a distinct identity (`alias#ak`) and drop any plain
   chain / cached response for that alias at the moment the mark is applied.
6. **Cleanup**: drop the mark on `deleteKey`, `updateSubcomponent`, `importKey`
   overwrite and config changes, so a deleted-and-recreated key is re-evaluated.
7. **Exclude generate mode**: aliases whose keys are synthesised by the module never
   come from the TEE; the CA path must not apply to them.

**Invariants.** `childVerifyOk=true`; identical `deviceLocked`/`verifiedBootState`/
`verifiedBootKey`/`verifiedBootHash` on `K_norm` and `K_child`; purpose `7` visible in
`teeEnforced`; an honest CA template (so an OEM-quirk exemption is not needed).

### 3.4 RootOfTrust parity

Every re-signed leaf must carry **one** RootOfTrust tuple, derived from one policy,
not from per-certificate data:

```
rootOfTrust = SEQUENCE {
    verifiedBootKey   OCTET STRING  -- one module-wide value, persisted
    deviceLocked      BOOLEAN       -- policy: TRUE when claiming VERIFIED
    verifiedBootState ENUMERATED    -- policy: 0 = VERIFIED (green)
    verifiedBootHash  OCTET STRING  -- single value per process/boot
}
```

* `verifiedBootKey`: persist one value under module data; never regenerate per boot
  (a changed key is itself a detectable mutation and breaks A7 leaf stability).
* `verifiedBootHash`: prefer one canonical value for **all** certificates. If you take
  it from the incoming certificate's own RoT, cache the first value you see so a
  certificate that omits it cannot introduce a mismatch between two keys
  (`K_norm` vs `K_child` compare it byte-for-byte). The `ro.boot.vbmeta.digest`
  property is a usable second source — but only if your policy keeps it consistent
  with the value you publish.
* `deviceLocked`/`verifiedBootState` must agree with any property-based check
  elsewhere in the same report (`ro.boot.verifiedbootstate`), otherwise a
  cross-check probe fires on the contradiction.
* Strip and re-emit `704` so a certificate never ends up with two RoTs.
* If you publish "green", publish it **everywhere**: RoT, characteristics, patch
  levels and the KeyMint `securityLevel` of the relevant tags.

### 3.5 Timing hygiene (Duck)

Duck compares attested vs non-attested paths. Rules that keep the ratio ≤ ~1.1x:

* Never add work that only the attested path pays for (extra binder calls, extra
  parses, extra key generation). Cache hits are the intended optimisation: parsing
  one cached chain is cheaper than DER-parsing + ECDSA signing.
* Deterministic ECDSA (`HMacDSAKCalculator`) is cheaper than provider ECDSA with
  `SecureRandom`; it is a timing *improvement*, not a cost.
* No `Thread.sleep`, no busy waits, no artificial latency "to look real" — ever.
  They are trivially visible and they break other timing probes.
* Do the expensive part (chain build) once per `(key, config)` and make every read
  path hit the cache, including `KEY_ID` reads and grant reads.

---

## 4. Implementation checklist for a different interceptor

Work bottom-up; each step is independently verifiable on device.

1. **Map the hooks.** Find, in the target codebase:
   * `IKeystoreService.getKeyEntry` (post-transact: reply carries
     `KeyEntryResponse{metadata.certificate, metadata.certificateChain,
     metadata.authorizations, iSecurityLevel}`);
   * `IKeystoreSecurityLevel.generateKey` / `importKey` (post-transact);
   * `IKeystoreService.deleteKey` / `updateSubcomponent` (for invalidation);
   * wherever the current code builds the hacked leaf and/or patches
     authorizations. Note every branch that can return a chain — grant reads,
     `KEY_ID` reads, cached responses, "generate" mode.
2. **Deterministic signing + cache.** Replace the provider ECDSA signer with RFC 6979
   for EC keybox keys (leave RSA PKCS#1 v1.5 alone), add the persistent
   `(uid, alias, leaf-pubkey-hash)` cache with a config fingerprint, alias resolution
   for `KEY_ID`, atomic writes and the invalidation table in §3.1.
3. **Unify levels.** Introduce one `AttestationLevels`-style object per calling
   identity; apply it to the extension *and* to `KeyEntryResponse.authorizations` on
   **every** reply, certificate or not (§3.2). Remove any `if (chain != null)` guard
   around the characteristics patch.
4. **Attest-key CA path + RoT parity.** Detect `PURPOSE_ATTEST_KEY`, rebuild that leaf
   as a signable CA (§3.3), persist the alias list, and centralise the RoT tuple
   (§3.4). Verify `childVerifyOk` on device before touching anything else.
5. **Hardware-backend pitfalls.** Keep keys generated with a **hardware** designated
   attest key on the real TEE (forward the keygen); never let a wrap key or a
   usage-count key fall into a software path (A10 H3a/H4a). Symmetric keys are not
   attestation keys — consider forwarding them rather than forging.
6. **Validation matrix.** On device, in this order: Honeypot run #1 → reboot →
   Honeypot run #2 (§5), then Duck. Regression-check the domains you did not touch
   (Runtime, Mount) and any previously clean probe.
7. **Logging.** Emit the §3.1 `chain-cache HIT/MISS/STORE/BYPASS` lines and the
   attest-key mark line (`Marked uid=… alias=… as app attestation key (CA variant)`)
   at DEBUG/INFO on your module tag, so a report can prove cache behaviour instead of
   inferring it. Keep WARN only for the "different leaf bytes" case.

---

## 5. On-device validation protocol

Preconditions (all matter):

* Leaf-hack, not generate mode: `target.txt` contains `com.scdetector.app?`
  (`?` forces leaf-hack; `!` would force generate mode — do not use it).
* `security_patch.txt` absent, or consistent with `ro.build.version.security_patch`.
* **Exactly one** keystore interceptor active (disable `teesim` / `oh_my_keymint` and
  any other module hooking `keystore2`); two interceptors race on `getKeyEntry` and
  bypass each other's cache.
* Flash the **Release** module zip (not Debug), then reboot.

Procedure:

1. Verify the build: `su -c 'cat /data/adb/modules/tricky_store/module.prop'` — check
   `versionCode`/`version` match the artifact you flashed.
2. **Wipe the chain cache once** after any change to the cache layout, keying or the
   attest-key alias semantics: `su -c 'rm -rf /data/adb/tricky_store/attest_cache'`,
   then reboot. (Skipping this can leave a chain built under the old rules and look
   like a regression.)
3. **Honeypot run #1** (creates the sentinel anchor and the A1 keys). In a second
   shell, capture `su -c 'logcat -d -s <your tag>'`.
4. **Reboot.**
5. **Honeypot run #2** — this is the run that proves persistence. Capture logcat
   again.
6. **Duck Detector run** — timing ratio must be ≤ ~1.1x / "Not positive".
7. Paste both raw evidence JSONs plus both logcats.

What CLEAN looks like:

| Probe | CLEAN evidence |
| --- | --- |
| A7 `att_sentinel_immutability` | `samePubKey=true`, `certMutated=false`, `keyReplaced=false`, `sentinelSignOk=true`, `prevLeaf == currLeaf`, `prevInter == currInter`; logcat shows `chain-cache HIT` for the sentinel alias and no `Chain rebuilt with different leaf bytes` |
| A10 `att_char_wrap_diff` | `h1Mismatches=""`, `h1bMismatches=""`, `h3aExpOk=true`, H4a symmetric (`direct Tee == ak Tee`, `direct Sw == ak Sw`; `Tee=-1 Sw=1` is acceptable when symmetric) |
| A1 `att_attest_key_split` | `attest=true(p7=true,ca=true,kcs=true) child=true verify=true`, no `RootOfTrust split`, no `engine split`, no `Tag 724`/`Tag 701` issue; `locked=true`/`state=0` on **both** `K_norm` and `K_child` (or both truthful under a mirror-all policy) |

Mark any result as **unverified** until the user pastes the report; nothing in this
class of work can be validated in CI.

---

## 6. File map in THIS repo

Codebase-agnostic patterns above map onto these concrete units.

| Pattern | Where |
| --- | --- |
| Persistent chain cache, config fingerprint, attest-key alias list, HIT/MISS/STORE diagnostics | `app/src/main/java/io/github/beakthoven/TrickyStoreOSS/AttestationChainCache.kt` (`CACHE_DIR`, `CA_VARIANT`, `resolve`, `store`, `markAttestKey`, `isAttestKey`, `remove`, `configFingerprint`) |
| Deterministic RFC 6979 signing; leaf rebuild; CA virtualisation; single RoT tuple; extension patch | `app/src/main/java/io/github/beakthoven/TrickyStoreOSS/CertificateHack.kt` (`buildLeafSigner`, `hackLeaf(attestKeyCa=…)`, `hackCertificateChain`, `hackAttestExtension`, `observedBootHash`) |
| `AttestationLevels` single source of truth; characteristics patch for all algorithms | same file: `AttestationLevels.forUid`, `patchAuthorizations(authorizations, levels)`; values from `AndroidUtils.kt` (`osVersion`, `patchLevelOverride`, `vendorPatchLevelOverride`, `bootPatchLevelOverride`, `bootKey`, `DO_NOT_REPORT`) |
| TEE `OS_VERSION` capture for `osVersion` | `AttestUtils.kt` (`AttestationData.teeOsVersion`, `ATTESTATION_OID`, `BASIC_CONSTRAINTS_OID`, `KEY_USAGE_OID`) |
| `generateKey` post-hook: attest-key detection/marking, chain patch, unconditional characteristics patch, hardware-attest-key forwarding (A10 H3a/H4a) | `app/src/main/java/io/github/beakthoven/TrickyStoreOSS/interceptors/SecurityLevelInterceptor.kt` (`onPreTransact` keygen forwarding, `onPostTransact`, `generateKeyTransaction`, `importKeyTransaction`, `cleanupKey`, `invalidatePatchedResponses`) |
| `getKeyEntry` post-hook: alias/`KEY_ID` resolution, CA variant selection, cache/CACHED-response handling; invalidation on `deleteKey`/`updateSubcomponent` | `app/src/main/java/io/github/beakthoven/TrickyStoreOSS/interceptors/Keystore2Interceptor.kt` (`onPreTransact`, `onPostTransact`, `getKeyEntryTransaction`, `deleteKeyTransaction`, `updateSubcomponentTransaction`) |
| Config semantics (`target.txt` `?`/`!`, `security_patch.txt`, per-UID patch levels) | `app/src/main/java/io/github/beakthoven/TrickyStoreOSS/config/Config.kt` (`PkgConfig.needHack` / `needGenerate` / `globalPatchLevelConfig`), `module/target.txt`, `module/customize.sh` |
| Round-by-round device evidence, per-fix rationale, artifact history | [`../HONEYPOT-A7-A10.md`](../HONEYPOT-A7-A10.md) |
