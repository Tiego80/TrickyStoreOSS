# Honeypot Detector v2.6.1 — A1 / A7 / A10 Hardware Attestation Fix Notes

Target device profile: SM-A055F, Android 14 (API 34), kernel 4.19.191 non-GKI,
KeyMint TEE present, no StrongBox, root via KSUN (kernel untouched).

> **Validation status: UNVERIFIED ON DEVICE.** These changes are based on source-level
> root-cause analysis against Honeypot Detector v2.6.1
> (`KeyAttestationHoneyBadger.kt`) plus the on-device report from the previous build.
> Honeypot cannot be executed in CI here. Do not treat this as a clean report until a
> fresh Honeypot run is pasted back.

---

## 0. Round history

| Round | Artifact | Result |
| --- | --- | --- |
| 1 (`870234c`) | `Tricky-Store-OSS-v3.1.0-202-870234c-Release.zip` | A10 **H1 EC** fixed (`h1Mismatches` empty), A10 **H3a** fixed (`h3aExpOk=true`), **but** new T1 **A1** regression + A7 and A10 H1b/H4a still open |
| 2 (`67c9211` / `8e0e1b8`, built at `8cfcb5d`) | `Tricky-Store-OSS-v3.1.0-219-8cfcb5d-Release.zip` | This document — fixes A1, A7, A10 H1b |

Round-2 on-device evidence (before these fixes) is preserved verbatim in §1.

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

* `<sha256(uid:alias)>.chain` — cached hacked chains (`TSOSS1`)
* `preserved_aliases.txt` — aliases whose TEE chain must stay untouched (A1)

Safe to delete (forces one deterministic rebuild, chains come back byte-identical for
the same key); managed automatically otherwise. No reboot required after config
changes.

---

## 5. Build / flash

**Round-2 release artifact:**

* file: `Tricky-Store-OSS-v3.1.0-219-8cfcb5d-Release.zip` (1,362,153 B)
* `module.prop`: `version=v3.1.0 (219-8cfcb5d-release)`, `versionCode=219`
* source: branch `arena/7cf22fa0-trickystoreoss`; code commits `6d4c87c`
  (A1/A7/A10), `1763933` (BC API), `67c9211` (AIDL drift), `8e0e1b8` (generate-mode
  guard); CI build commit `8cfcb5d`
* CI: `Build` workflow (`assembleRelease` + `assembleDebug` + `lintRelease`),
  GitHub Actions run `52672065447` — **success**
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

1. Flash `Tricky-Store-OSS-v3.1.0-219-8cfcb5d-Release.zip`, reboot.
   `su -c 'cat /data/adb/modules/tricky_store/module.prop'` → `versionCode=219`.
2. Confirm config: `target.txt` has `com.scdetector.app?` (no `!`);
   `security_patch.txt` matches `getprop ro.build.version.security_patch`;
   `teesim` / `oh_my_keymint` inactive.
3. Delete stale caches once (optional but recommended after this upgrade, since the
   preserved-alias list is new): `su -c 'rm -rf /data/adb/tricky_store/attest_cache'`,
   then reboot.
4. Run Honeypot Detector v2.6.1 **run #1** (initializes the sentinel anchor and
   generates the A1 keys).
5. **Reboot**, run Honeypot **run #2** and compare:
   * `A1 att_attest_key_split`: CLEAN — `childVerifyOk=true`, `attLeafHasCa=true`,
     `attHasPurpose7=true`, `attLeafHasKeyCertSign=true`.
   * `A7 att_sentinel_immutability`: CLEAN — `samePubKey=true`,
     `certMutated=false`, `keyReplaced=false`, `sentinelSignOk=true`,
     `prevLeaf == currLeaf`, `prevInter == currInter`.
   * `A10 att_char_wrap_diff`: `h1Mismatches=""`, `h1bMismatches=""`,
     `h3aExpOk=true`; `H4a` expected to remain `Tee=-1 Sw=1` **symmetrically** on
     both the direct and attested keys (platform limitation, see §2).
6. Run Duck Detector: timing ratio must stay ≤ ~1.1x / "Not positive".
7. Open a KeyAttestation viewer on a target app: OS version `140000`, patch levels
   as configured, and `KeyCharacteristics` TEE tags equal to the certificate
   extension tags **for AES keys too**.
8. Paste the full raw evidence JSON (`att_attest_key_split`,
   `att_sentinel_immutability`, `att_rot_vbmeta`, `att_char_wrap_diff`) plus
   `logcat -d -s TrickyStoreOSS` from both runs. Useful markers:
   `Preserving TEE-signed attestation chain uid=… alias=hb_a1_attest_key`,
   `Synced attestation cert/chars for uid=…`, and no repeated
   `Hacked certificate for uid=…` for the same alias after reboot.
