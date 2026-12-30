# Honeypot Detector v2.6.1 — A1 / A7 / A10 Hardware Attestation Fix Notes

Target device profile: SM-A055F, Android 14 (API 34), kernel 4.19.191 non-GKI,
KeyMint TEE present, no StrongBox, root via KSUN (kernel untouched).

> **Portable pattern:** the codebase-agnostic version of everything below — probe →
> root cause → mechanism → invariants, plus a port checklist for other interceptors
> (TEESimulator and friends) — lives in
> [`docs/HONEYPOT-PORTABLE-FIX-PATTERN.md`](docs/HONEYPOT-PORTABLE-FIX-PATTERN.md).
> This file stays the *repo-specific* record: round-by-round device evidence, exact
> commits, artifacts and configuration for this fork.

> **Validation status:** the fix series is **CLEAN (T1 = 0)** on device for Honeypot
> Detector v2.6.1 (Hardware Attestation, Runtime, Mount), boot class `NATIVE_GREEN`
> on the user's report (versionCode 229-class build). The per-round sections below
> were written as *unverified predictions* before each flash and are kept verbatim as
> the audit trail; treat §0 and the checklist in
> [`docs/HONEYPOT-PORTABLE-FIX-PATTERN.md`](docs/HONEYPOT-PORTABLE-FIX-PATTERN.md) §5
> as the authoritative current state.

---

## 0. Round history

| Round | Artifact | Result |
| --- | --- | --- |
| 1 (`870234c`) | `Tricky-Store-OSS-v3.1.0-202-870234c-Release.zip` | A10 **H1 EC** fixed (`h1Mismatches` empty), A10 **H3a** fixed (`h3aExpOk=true`), **but** new T1 **A1** regression + A7 and A10 H1b/H4a still open |
| 2 (`67c9211` / `77b30c9`, built at `8cfcb5d`) | `Tricky-Store-OSS-v3.1.0-219-8cfcb5d-Release.zip` | A10 **CLEAN** (H1/H1b/H3a), A1 signature fixed (`childVerifyOk=true`) but new **RootOfTrust split** (K_norm `locked=true/state=0` vs K_child `locked=false/state=2`), A7 still open |
| 3 (`b32fbce` / `70540fa` / `0ca606d`, built at `0ca606d`) | `Tricky-Store-OSS-v3.1.0-229-0ca606d-Release.zip` | This document — virtualises the app attest key as a keybox-backed CA (A1 RoT parity), adds chain-cache diagnostics (A7). A10 untouched |

Round-2 and round-3 on-device evidence is preserved verbatim in §1.

---

## 1. On-device failure evidence (round 1 → round 2 work)

### A1 `att_attest_key_split` — NEW T1 regression

```
Cert(K_child).verify(K_attest.pub) FAILED (Patch Mode resign break!)
K_attest leaf missing BasicConstraints cA=true (and purpose7=true, verify=false)
attest=true(p7=true,ca=false,kcs=true) child=true verify=false
attLeafHasCa=false attHasPurpose7=true childVerifyOk=false
```

The probe (`hb_a1_attest_key`) generates an app-owned attestation key
(`PURPOSE_ATTEST_KEY`, EC P-256), then generates a child key with
`setAttestKeyAlias(<attest key>)` and checks:

* `childLeaf.verify(attLeaf.publicKey)` must succeed (the TEE signs `K_child` with
  `K_attest`), and
* `K_attest`'s leaf must be a usable attesting CA (`basicConstraints cA=true`,
  `keyUsage[5]=keyCertSign`, TEE-enforced `purpose 7`).

Honeypot only forgives missing `cA`/`keyCertSign` when **both** `childVerifyOk` *and*
`attHasPurpose7` hold (`oemX509Quirk`). Here purpose 7 was present but the child
signature check failed, so both hard issues fired.

### A7 `att_sentinel_immutability` — still T1

```
samePubKey=true certMutated=true keyReplaced=false sentinelSignOk=true
prevLeaf cd69a384f331… → currLeaf 0847458b2063…
prevInter 22e9a3d8…   → currInter 498b3ee8…
```

Public key never changed and signing still worked, but the leaf **and** the
intermediate DER changed between runs.

### A10 `att_char_wrap_diff` — residual

```
h1Mismatches  = ""                                            (good)
h3aExpOk      = true                                          (good)
h1bMismatches = tag706(ec=202612!=aes=202407)
                tag718(ec=20261205!=aes=20240701)
                tag719(ec=20261205!=aes=20240701)
h4a           = direct Tee=-1 Sw=1 ; ak Tee=-1 Sw=1
```

### Round 3 evidence (after `219-8cfcb5d`)

A10 `att_char_wrap_diff`: **CLEAN** (H1, H1b, H3a) — do not touch.

A1 `att_attest_key_split` — signature now verifies, RootOfTrust splits:

```
attest=true(p7=true,ca=false,kcs=true) child=true verify=true
oemX509Quirk=true | note=OEM_X509_CA_OMITTED
ERR=K_norm vs K_child RootOfTrust split (locked=true/false, state=0/2)!
```

A7 `att_sentinel_immutability` — reported hashes are the *same hex* as the
pre-`219` report (`cd69a384…` → `0847458b…`, `22e9a3d8…` → `498b3ee8…`), i.e. the
report appears to have been carried over rather than re-measured after the
deterministic-signing build. Round 3 therefore adds explicit cache diagnostics so
the next report can prove hit/miss behaviour instead of inferring it.

---

## 2. Root causes (round 2)

### A1 — the leaf-hack re-signed the attestation key itself

`SecurityLevelInterceptor.onPostTransact` and `Keystore2Interceptor.onPostTransact`
called `CertificateHack.hackCertificateChain()` on **every** successful
`generateKey` / `getKeyEntry` reply, with no notion of key purpose. That means:

1. The TEE-produced `K_attest` leaf (purpose 7, `cA=true`, `keyCertSign`, signed by
   the vendor attestation key) was **replaced** by a keybox-signed leaf built from
   `X509v3CertificateBuilder`. The replacement kept the TEE leaf's public key but
   **not** its signature and not necessarily its `basicConstraints`/`keyUsage`
   copy, so `attLeafHasCa=false` while `attHasPurpose7=true`.
2. The child key's leaf was replaced the same way — it was signed by the **keybox**
   key instead of `K_attest`, so `childLeaf.verify(attLeaf.publicKey)` failed.

Net effect: two independently keybox-signed leaves that no longer form an
`attest → child` signature pair. Hence "Patch Mode resign break".

### A7 — non-deterministic ECDSA + un-cached read paths

1. **Fresh ECDSA nonce per resign.** `JcaContentSignerBuilder("SHA256withECDSA")`
   signs with a random nonce, so the same input (same real TEE leaf, same keybox)
   produces a *different* leaf DER every time. Any cache miss therefore mutates the
   leaf hash even when nothing actually changed. Persisting `patchedResponses`
   alone cannot survive `keystore2` restart / reboot.
2. **Un-cached read paths.** The cache key is `(uid, alias, real leaf pubkey)`, but
   `getKeyEntry` is frequently called with a `KEY_ID` descriptor (`nspace` +
   `domain`), where `descriptor.alias == null`. Those reads fell through to
   `hackCertificateChain(chain, uid, alias = null, …)`, which bypassed the alias
   cache entirely and re-signed. That also explains the *intermediate* hash change:
   a cache-missed alias rebuilds the whole chain.

### A10 H1b — characteristics patch gated behind "has a certificate"

Both post-hooks applied `patchAuthorizations()` **inside** `if (chain != null)`.
An AES/symmetric key has no certificate chain, so its `KeyCharacteristics` were
never touched and kept the stock TEE values (`202407` / `20240701`), while EC keys
got the spoofed `202612` / `20261205`. EC and AES therefore disagreed (H1b), even
though cert↔chars agreed for EC (H1 was already clean).

### A10 H4a — `maxUsageCount` never lands in `teeEnforced`

`direct Tee=-1 Sw=1` for both the direct key and the app-attest-key-attested key
makes this a **platform/TEE property**, not a module-induced split: this KeyMint TA
on the A055F does not enforce tag `405` (`usageCountLimit`) in hardware for either
path — both go to `swEnforced`. The module no longer moves the attested path to a
different backend (round 1 fix), so both stay symmetric (`Tee` equal on both sides,
`Sw` equal on both sides). Not spoofable without lying about hardware enforcement
for `405`, which would itself be a detectable inconsistency; documented as a
known-limitation, not "fixed".

### Round 3 root causes

**A1 residual — RootOfTrust split.** Round 2 kept the TEE chain untouched for
`PURPOSE_ATTEST_KEY` keys *and* for keys generated with `setAttestKeyAlias`. The
child certificate is therefore signed by the real TEE attest key and carries the
TEE's *real* RootOfTrust (`deviceLocked=false`, `verifiedBootState=2` on an
unlocked bootloader), while every normal key (`K_norm`) is still leaf-hacked and
carries the module's spoofed RootOfTrust (`deviceLocked=true`,
`verifiedBootState=0`). Honeypot compares the two byte-for-byte
(`deviceLocked`, `verifiedBootState`, `verifiedBootKey`, `verifiedBootHash`), so
preserve-passthrough can never be clean once the RoT is spoofed elsewhere.

The child's extension cannot be edited in place: its TBS is signed by the real
attest key, whose private key lives in the TEE. The only coherent options are
(a) un-spoof the RoT for the whole UID (breaks GREEN boot reporting and trips the
`ro.boot.verifiedbootstate` cross-check), or (b) make the attest key a CA that
this module can actually sign with, so both leaves can carry the same patched
RootOfTrust. Round 3 implements (b).

`attLeafHasCa=false` is *not* a failure by itself: Honeypot only raises it when
`childVerifyOk` is false or purpose 7 is missing (`OEM_X509_CA_OMITTED` quirk).
Round 3 emits an honest `CA:TRUE` + `keyCertSign` template anyway, because the
module really does sign the children now.

**A7 — why the cache was still suspect.** The persistent chain cache is keyed by
`(uid, alias, sha256(real leaf public key))`, and after round 2 the leaf is
deterministic, so a hit *must* return identical bytes. What was missing was
evidence: no log line proved a hit, and any rebuild that produced different bytes
(patch-level config change, keybox reload, `KEY_ID`-vs-alias resolution miss)
was silent. Round 3 logs `chain-cache HIT/MISS/STORE` with leaf and intermediate
hashes plus an explicit warning when a rebuild ever yields different leaf bytes,
so the next device run can distinguish "cache worked" from "cache was bypassed".

---

## 3. Patch approach (round 2)

### A1 — preserve TEE attestation chains end to end

* `AttestationChainCache` gained a persisted "preserved" alias set
  (`/data/adb/tricky_store/attest_cache/preserved_aliases.txt`, `uid \t base64(alias)`),
  loaded at daemon start, so it survives reboot.
* `SecurityLevelInterceptor` `generateKey` post-hook now parses the AIDL arguments
  (`key`, `attestationKey`, `params`) and detects attestation keys via
  `Tag.PURPOSE == KeyPurpose.ATTEST_KEY` in the request params **or** in the reply's
  authorizations. If the key is itself an attestation key, or the keygen used a
  designated attestation key, the alias is marked preserved and the reply is passed
  through **unmodified** — the TEE chain (and therefore
  `Cert(K_child).verify(K_attest.pub)`, `cA=true`, `keyCertSign`, purpose 7) stays
  byte-identical to what the TA produced.
* `Keystore2Interceptor.getKeyEntry` pre-hook short-circuits to `Skip` for preserved
  aliases (and drops any stale `patchedResponses` entry), so the read returns the raw
  TEE chain. The post-hook repeats the check (alias from descriptor, from the
  resolved key, or via `findAliasForNspace`) and also skips keys whose reply
  authorizations carry purpose 7.
* Preserved aliases are removed from the set on `deleteKey` / `updateSubcomponent` /
  `cleanupKey` (via `AttestationChainCache.remove`), so a deleted-and-recreated
  attestation key is re-evaluated from scratch.
* Normal app keys are unaffected: they still get the keybox leaf-hack chain, and
  nothing about the chain shape changes for them (same builder, same extensions,
  same intermediate/root).

### A7 — byte-identical chains on every path

* **RFC 6979 deterministic ECDSA** for EC keyboxes (`CertificateHack.buildLeafSigner`):
  `ECDSASigner(HMacDSAKCalculator(SHA-xxx))` seeded from the keybox private key
  (`PrivateKeyFactory.createKey(PrivateKeyInfo)` → `ECPrivateKeyParameters`),
  emitting a DER `SEQUENCE{r,s}` with the matching `ecdsa-with-SHA*`
  `AlgorithmIdentifier`. RSA keyboxes are already deterministic (PKCS#1 v1.5).
  Result: for identical input (real leaf, serial, validity, keybox) the rebuilt leaf
  is **always** the same bytes — cache hits, cache misses, daemon restarts and
  reboots all yield the identical `chain[0]`/`chain[1]` hashes.
* `getKeyEntry` now resolves the alias for `KEY_ID` descriptors via
  `findAliasForNspace(uid, nspace)`, so namespace reads hit the same
  `(uid, alias, real leaf pubkey)` cache entry instead of re-signing with
  `alias = null`. Combined with the existing persistence
  (`attest_cache/<sha256(uid:alias)>.chain`, `TSOSS1`) this covers every path the
  sentinel probe uses: `generateKey`, `getKeyEntry` by alias, `getKeyEntry` by
  namespace, grant reads, and post-restart reads.
* Still no sleeps and no extra work on cache hits (deterministic signing is also
  cheaper than `SecureRandom`-backed ECDSA), so the Duck timing ratio is unaffected.

### A10 H1b — one level policy for every algorithm

* `patchAuthorizations(metadata.authorizations, levels)` is now applied to **every**
  successful `generateKey` reply and **every** `getKeyEntry` reply, whether or not
  the key has a certificate. AES/HMAC/symmetric keys therefore report the same
  `705/706/718/719` TEE values as EC keys — one `AttestationLevels` object per UID
  feeding both the certificate extension and the characteristics.
* Chain patching and characteristics patching were split into independent steps, so
  a missing/absent certificate can never again disable level syncing. The
  `patchedResponses` entry is only stored when a chain was actually produced (so a
  certificate-less AES response cannot be replayed as a hacked EC response).

### Round 3 — attest key becomes a real CA (A1) + cache diagnostics (A7)

**A1: `CertificateHack.hackCertificateChain(..., attestKeyCa = true)`.**
For a key that was generated as `PURPOSE_ATTEST_KEY`:

* the leaf keeps the TEE subject, serial and validity, but its
  `subjectPublicKeyInfo` is replaced with the keybox public key that the module
  actually signs with, so `Cert(K_child).verify(K_attest.pub)` succeeds;
* an honest `basicConstraints cA=TRUE` + `keyUsage keyCertSign|digitalSignature`
  template is emitted (replacing whatever the TA produced), so
  `attLeafHasCa`/`attLeafHasKeyCertSign` are true and `oemX509Quirk` is no longer
  needed;
* the attestation extension is rebuilt from the TEE's own extension and patched
  by the same `hackAttestExtension`/`AttestationLevels` path as every other key.

Keys generated with `setAttestKeyAlias(<that key>)` are then plain leaf-hacks:
they are re-signed by the same keybox key that now appears in the attest key's
certificate, so verification succeeds **and** their RootOfTrust is the same
patched value. Both leaves derive `verifiedBootKey` from `AndroidUtils.bootKey`
and `verifiedBootHash` from one value per process/certificate (first non-null of
TEE RoT, `ro.boot.vbmeta.digest`, previously observed hash), so `K_norm` and
`K_child` agree on `deviceLocked=true`, `verifiedBootState=0`, key and hash.

Attest key aliases are tracked persistently (`attest_key_aliases.txt`, legacy
`preserved_aliases.txt` still read on upgrade) and the CA chain is cached under a
separate `#ak` cache identity, so a plain chain can never be served after an alias
has been virtualised. `generate` mode is excluded (its keys never come from the
TEE) and the alias mark is dropped on delete/`updateSubcomponent`.

**A7: provable cache behaviour.**

* `chain-cache HIT uid=… alias=… leaf=… inter=…`,
  `chain-cache MISS (empty) uid=… alias=… pub=…`,
  `chain-cache STORE uid=… alias=… leaf=… inter=…`,
  `chain-cache BYPASS (no alias) uid=…` at DEBUG on tag `TrickyStoreOSS`, so a
  sentinel read that misses the cache is visible in one `logcat -d -s TrickyStoreOSS`.
* `Chain rebuilt with different leaf bytes for uid=… alias=… (prev=… curr=…)` at
  WARN if a store ever overwrites an entry with different bytes (the only way A7
  can still mutate).
* `Marked uid=… alias=… as app attestation key (CA variant)` at INFO.

### Not changed

* No new binder hooks; Runtime and Mount domains untouched.
* No kernel/root-stack changes.
* Leaf-hack remains the default (no generate-mode requirement).

---

## 4. Configuration

### `target.txt` (`/data/adb/tricky_store/target.txt`)

Use **leaf-hack** — `?` forces it explicitly:

```
com.scdetector.app?
```

Do **not** mark Honeypot (or any keygen-inspection target) with `!` (generate mode);
generate mode creates software keys and reintroduces wrapped-import / usage-count
differentials.

### `security_patch.txt` (`/data/adb/tricky_store/security_patch.txt`)

Leave unset (mirrors `ro.build.version.security_patch`), or align with the system
property. Whatever you set feeds the single `AttestationLevels` used for the
certificate extension **and** the KeyCharacteristics of **all** algorithms:

```
system=2026-12-05
vendor=2026-12-05
boot=2026-12-05
```

`device_default` keeps the true TEE values everywhere; `no` omits the tags
everywhere. Either is coherent — what must never happen is EC-spoofed + AES-stock.

### Conflicting keystore modules

`module/customize.sh` removes `oh_my_keymint` / `teesim` on install. Keep it that
way: a second keystore2 interceptor that re-attests keys on every read will bypass
this cache and re-break A7/A1.

### Cache directory

`/data/adb/tricky_store/attest_cache/`:

* `<sha256(uid:alias)>.chain` — cached hacked chains (`TSOSS1`); the
  attestation-CA variant of an alias is stored under the identity `alias#ak`
* `attest_key_aliases.txt` — aliases generated as app attestation keys
  (legacy `preserved_aliases.txt` from 3.1.0-219 is still read)

**Wipe it once after flashing this build** (the cache layout and the meaning of
the alias list changed; `219` marks an alias as "do not touch" where `229` marks
it as "virtualise as CA"):

```sh
su -c 'rm -rf /data/adb/tricky_store/attest_cache'
```

After that wipe, two Honeypot scans with a reboot in between must show
`certMutated=false` with identical `prevLeaf`/`currLeaf` and `prevInter`/`currInter`.

Safe to delete (forces one deterministic rebuild, chains come back byte-identical for
the same key); managed automatically otherwise. No reboot required after config
changes.

---

## 5. Build / flash

**Round-2 release artifact:**

* file: `Tricky-Store-OSS-v3.1.0-229-0ca606d-Release.zip` (1,363,160 B)
* `module.prop`: `version=v3.1.0 (229-0ca606d-release)`, `versionCode=229`
* source: branch `arena/7cf22fa0-trickystoreoss`; round-3 code commits `b32fbce`
  (attest key CA + cache diagnostics), `70540fa` (BC `addExtension` OID overload),
  `0ca606d` (single RoT boot hash); CI build commit `0ca606d`
* CI: `Build` workflow (`assembleRelease` + `assembleDebug` + `lintRelease`),
  GitHub Actions run `52676089753` — **success**
* verified `classes.dex` contains `attest_key_aliases.txt`,
  `chain-cache HIT/MISS/STORE`, `Marked uid=`, `Chain rebuilt with different leaf bytes`
* verified `classes.dex` contains `preserved_aliases.txt`,
  `Preserving TEE-signed attestation chain` and `Synced attestation cert/chars`;
  the zip has 28 files (`classes.dex`, `customize.sh`, `daemon`, `service.sh`,
  `module.prop`, keybox/target defaults, native libs for arm64-v8a, armeabi-v7a,
  x86, x86_64)

Local rebuild (JDK 26 + Android SDK 37 + NDK 29.0.14206865):

```sh
./gradlew --parallel assembleRelease
# output: out/Tricky-Store-OSS-v3.1.0-<count>-<hash>-Release.zip
```

Flash the **Release** zip in Magisk / KernelSU Manager (recovery flash is rejected by
`customize.sh`), then reboot. Files under `/data/adb/tricky_store/` survive updates.

> Build + `lintRelease` passed in CI; **runtime behavior is unverified on device**.

---

## 6. On-device checklist

1. Flash `Tricky-Store-OSS-v3.1.0-229-0ca606d-Release.zip`, reboot.
   `su -c 'cat /data/adb/modules/tricky_store/module.prop'` → `versionCode=229`.
2. Confirm config: `target.txt` has `com.scdetector.app?` (no `!`);
   `security_patch.txt` matches `getprop ro.build.version.security_patch`;
   `teesim` / `oh_my_keymint` inactive.
3. **Required once for this upgrade:** `su -c 'rm -rf /data/adb/tricky_store/attest_cache'`
   (also removes the old `preserved_aliases.txt` semantics), then reboot.
4. Run Honeypot Detector v2.6.1 **run #1** (initializes the sentinel anchor and
   generates the A1 keys). While it runs, in a second shell:
   `su -c 'logcat -d -s TrickyStoreOSS'` and keep the output.
5. **Reboot**, run Honeypot **run #2** and compare:
   * `A1 att_attest_key_split`: CLEAN — `childVerifyOk=true`, `attLeafHasCa=true`,
     `attLeafHasKeyCertSign=true`, `attHasPurpose7=true`, no
     `RootOfTrust split`, `engine split`, `Tag 724` or `Tag 701` issue. Expect
     `locked=true/state=0` (VERIFIED) on **both** `K_norm` and `K_child`.
   * `A7 att_sentinel_immutability`: CLEAN — `samePubKey=true`,
     `certMutated=false`, `keyReplaced=false`, `sentinelSignOk=true`,
     `prevLeaf == currLeaf`, `prevInter == currInter`.
     Cross-check logcat: run #2 must show `chain-cache HIT` for the sentinel
     alias, and **no** `Chain rebuilt with different leaf bytes` warning.
   * `A10 att_char_wrap_diff`: must stay CLEAN (`h1Mismatches=""`,
     `h1bMismatches=""`, `h3aExpOk=true`).
   * `A10 att_char_wrap_diff`: `h1Mismatches=""`, `h1bMismatches=""`,
     `h3aExpOk=true`; `H4a` expected to remain `Tee=-1 Sw=1` **symmetrically** on
     both the direct and attested keys (platform limitation, see §2).
6. Run Duck Detector: timing ratio must stay ≤ ~1.1x / "Not positive".
7. Open a KeyAttestation viewer on a target app: OS version `140000`, patch levels
   as configured, and `KeyCharacteristics` TEE tags equal to the certificate
   extension tags **for AES keys too**.
8. Paste the full raw evidence JSON for `att_attest_key_split` and
   `att_sentinel_immutability` (plus `att_char_wrap_diff` to prove A10 is still
   clean) and `logcat -d -s TrickyStoreOSS` from both runs. Useful markers:
   `Marked uid=… alias=hb_a1_attest_key as app attestation key (CA variant)`,
   `chain-cache HIT uid=… alias=hb_sentinel_v2 leaf=… inter=…`,
   `Synced attestation cert/chars for uid=…`; and **not** seeing
   `Chain rebuilt with different leaf bytes`.

### Known limitations

* `A10 H4a` (`maxUsageCount`/tag 405) stays `Tee=-1 Sw=1` symmetrically on this
  device's KeyMint TA — platform property, see §2. Not spoofed on purpose.
* Refusing to spoof `405` keeps `H4a` at its truthful hardware answer; forcing it
  into `teeEnforced` would be a new detectable inconsistency.
