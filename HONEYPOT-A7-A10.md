# Honeypot Detector v2.6.1 — A7 / A10 Hardware Attestation Fix Notes

Target device profile: SM-A055F, Android 14 (API 34), kernel 4.19.191 non-GKI,
KeyMint TEE present, no StrongBox, root via KSUN (kernel untouched).

> **Validation status: UNVERIFIED ON DEVICE.** These changes are based on source-level
> root-cause analysis against Honeypot Detector v2.6.1 (`KeyAttestationHoneyBadger.kt`)
> and this fork. Honeypot cannot be executed in CI here. Do not treat this as a clean
> report until a fresh Honeypot run is pasted back.

---

## 1. Root causes

### A7 `att_sentinel_immutability` (T1, +70)

Honeypot keeps a persistent sentinel key (`hb_sentinel_v2`), saves the SHA-256 of
`chain[0]` (leaf) and `chain[1]` (intermediate) plus the public key on first run,
and on later runs compares them while live-verifying a signature against the leaf
public key. `certMutated = (samePubKey && (prevLeaf != currLeaf || prevInter != currInter))`.

In leaf-hack mode this fork rebuilds and **re-signs** the leaf on every
`getKeyEntry` using the keybox private key. ECDSA uses a fresh random nonce per
signature, so the rebuilt leaf is byte-different every time even when the real TEE
certificate and public key are unchanged. In-memory `patchedResponses` masked this
only while the same daemon instance stayed alive; after a keystore2/daemon restart
(or if the key was not in `patchedResponses`), `getKeyEntry` re-hacked the chain and
mutated the sentinel leaf. An intermediate hash change additionally indicates a
keybox/chain rebuild (or a second keystore hook re-attesting on reads).

### A10 `att_char_wrap_diff` (T1, +70)

* **H1** compares `getKeyEntry` certificate `teeEnforced` tags `705` (osVersion),
  `706` (osPatch), `718` (vendorPatch), `719` (bootPatch) against the TEE-level
  `Authorization` tags in the same `KeyEntryResponse`.
* **H1b** checks that an EC attested key and a plain AES key have identical TEE
  characteristics for those four tags.

Before this patch:
* `CertificateHack.hackAttestExtension` **overwrote** tag `705` with
  `AndroidUtils.osVersion` (sourced from the startup probe certificate, which can
  be spoofed by another keystore module to 160000 on an A14 device) and injected
  patch tags from `Build.VERSION.SECURITY_PATCH` (e.g. 202612 / 20261205).
* `CertificateHack.patchAuthorizations` patched only `706/718/719` and **never**
  `Tag.OS_VERSION` (705). If a response bypassed that patch, all four TEE
  characteristics stayed at the truthful TEE values (140000 / 202407 / 20240701).
  Result: cert 160000/202612/20261205/20261205 vs chars 140000/202407/20240701/20240701.

* **H3a** (`h3aExpOk=false`, keystore `-33` `KM_ERROR_INVALID_KEY_BLOB`) is a
  control-vs-experiment `importWrappedKey` differential: a normal
  `PURPOSE_WRAP_KEY` key succeeds, while an RSA `PURPOSE_WRAP_KEY` generated with
  `setAttestKeyAlias(appOwnedAttestKey)` fails. That happens when a keygen with a
  designated app-owned attestation key is forced into a software/virtualized TA:
  the wrapping key blob is not usable by the TEE's `importWrappedKey`.
* **H4a** (`setMaxUsageCount(1)` differential, TEE paths `-1` vs software `1`)
  checks that `tag 405` (usageCountLimit) lands in `teeEnforced` for both the
  direct key and the app-attest-key-attested key. Forcing that second path to
  software puts `405` in `swEnforced` instead, producing the differential.

---

## 2. Patch approach

### A7 — persistent key-bound chain cache (`AttestationChainCache.kt`)

* Cache the final hacked chain (leaf + intermediates) per `(uid, alias, SHA-256 of
  real leaf public key)` both in memory and on disk at
  `/data/adb/tricky_store/attest_cache/<sha256(uid:alias)>.chain`.
* `CertificateHack.hackCertificateChain` resolves the cache using the alias and
  public key before doing any DER parsing or signing; on hit it returns the exact
  same leaf and intermediate bytes. The public-key check guarantees a rotated or
  replaced key cannot receive a stale chain.
* Invalidation: `deleteKey`, `importKey` overwrite (`cleanupKey`),
  `updateSubcomponent`, and config fingerprint changes (keybox certificates,
  global patch config, OS version, boot key). Config reloads recompute the
  fingerprint **without** deleting unchanged entries, so chains survive daemon
  restarts and reboots.
* Bonus: cache hits avoid ECDSA signing on the hot `getKeyEntry` path — no added
  sleeps or heavy work, so the Duck timing ratio is unaffected/improved.

### A10 — coherent dual-update of cert extension and KeyCharacteristics

* New `CertificateHack.AttestationLevels` is the **single source of truth** for
  `705 / 706 / 718 / 719`, applied identically to:
  1. `hackAttestExtension` (certificate `teeEnforced`), and
  2. `patchAuthorizations` (`KeyEntryResponse.metadata.authorizations` TEE tags,
     including `Tag.OS_VERSION`, which was previously never synced).
* `osVersion` is now taken from the TEE's own `OS_VERSION` authorization captured
  during `AttestUtils.probe()` (`AttestationData.teeOsVersion`), not from a possibly
  spoofed probe certificate. On this A14 device that is `140000`, which also
  removes Honeypot A7's "Tag 705 osVersion major split" hard issue (160000 = A16).
* Patch levels keep the TrickyStore config semantics: default mirrors
  `ro.build.version.security_patch` (e.g. `202612` / `20261205`, satisfying A7's
  same-partition SPL check), `device_default` keeps the real TEE values on **both**
  sides, and `no` omits the tag on **both** sides.
* `patchAuthorizations` adds a missing TEE authorization tag when the cert emits it
  but the authorization list omitted it, so the two views cannot silently diverge.
* H3a/H4a: `SecurityLevelInterceptor` now forwards `generateKey` to the real TEE
  whenever the designated attestation key is a real hardware key (`info == null`),
  even if `generate` mode is enabled for the UID. This keeps app-attest-key-attested
  wrapping keys and `maxUsageCount` keys on the same TEE backend as the control key
  (no `-33` software/TEE split, no TEE/SW `405` differential).
* No new binder hooks, no changes to Runtime/Mount paths, no arbitrary sleeps.

---

## 3. Configuration

### `target.txt` (`/data/adb/tricky_store/target.txt`)

Use **leaf-hack** (auto mode on a TEE-working device already selects leaf-hack; the
`?` suffix forces it explicitly). Add the Honeypot package if it is not already
present, and do **not** mark it with `!` (generate mode):

```
com.scdetector.app?
```

Do not use `!` for any app whose keygen you want Honeypot/KeyAttestation to inspect;
generate mode creates software keys and reintroduces wrapped-import / usage-count
differentials.

### `security_patch.txt` (`/data/adb/tricky_store/security_patch.txt`)

Leave unset (mirrors `ro.build.version.security_patch`) or align with the system
patch property:

```
# default: mirror Build.VERSION.SECURITY_PATCH on both cert and characteristics
system=2026-12-05
vendor=2026-12-05
boot=2026-12-05
```

`device_default` and `no` remain supported and are now applied coherently to both
the certificate and KeyCharacteristics. Verify `ro.build.version.security_patch`
matches the dates you put here, otherwise A7 `att_rot_vbmeta` will still flag
`osPatchLevel mismatch: cert != Build`.

### Conflicting keystore modules

`module/customize.sh` marks `oh_my_keymint` and `teesim` for removal on install.
For a deterministic result, flash this module **without** TEESimulator enabled: two
independent keystore2 interceptors can race on `getKeyEntry`/`generateKey`, and a
module that re-attests keys on every read will bypass this cache. If you intentionally
keep TEESimulator, disable it first and re-test A7/A10 before attributing a failure
to this fork.

### Cache directory

`/data/adb/tricky_store/attest_cache/` — safe to delete to force one fresh rebuild;
normally managed automatically. No reboot required after config changes.

---

## 4. Build / flash instructions

**Built release artifact for this branch:**
`Tricky-Store-OSS-v3.1.0-202-870234c-Release.zip` (1.30 MB, `versionCode=205`,
`v3.1.0 (205-827e192-release)`), produced by the `Build` workflow (`assembleRelease`
+ `lintRelease`) on commit `870234c` — GitHub Actions run `52664778243`.
`classes.dex` was verified to contain the new `AttestationChainCache` /
`AttestationLevels` code and `/data/adb/tricky_store/attest_cache` path; the zip
contains `classes.dex`, `customize.sh`, `daemon`, `service.sh`, `module.prop`,
keybox/target defaults and native libs for arm64-v8a, armeabi-v7a, x86, x86_64.

Local rebuild (JDK 26 + Android SDK 37 + NDK 29.0.14206865 required):

```sh
./gradlew --parallel assembleRelease
# output: out/Tricky-Store-OSS-v3.1.0-<count>-<hash>-Release.zip
```

Flash in Magisk / KernelSU Manager (recovery flash is rejected by `customize.sh`),
then reboot. Config files under `/data/adb/tricky_store/` are preserved across
updates.

> Build/lint passed in CI, but **runtime behavior is unverified on device** — no
> Honeypot or Duck Detector can be executed in this environment.

---

## 5. On-device test checklist

1. Flash the release zip from this branch, reboot, confirm the module is active:
   `su -c 'cat /data/adb/modules/tricky_store/module.prop'` and
   `logcat -d -s TrickyStoreOSS` (no `Failed to hack certificate chain` spam).
2. Confirm config:
   * `/data/adb/tricky_store/target.txt` contains `com.scdetector.app?` (no `!`).
   * `/data/adb/tricky_store/security_patch.txt` matches `getprop ro.build.version.security_patch`.
   * `teesim` / `oh_my_keymint` are not active (`ls /data/adb/modules`).
3. Run Honeypot Detector v2.6.1 once to initialize the sentinel anchor
   (`att_sentinel_immutability` CLEAN, "initialized ...").
4. **Reboot** (or force-restart keystore2 / re-flash) and run Honeypot a second time:
   * `A7 att_sentinel_immutability`: CLEAN, `samePubKey=true`, `certMutated=false`,
     `sentinelSignOk=true`, identical `prevLeaf/currLeaf` and `prevInter/currInter`.
   * `A10 att_char_wrap_diff`: CLEAN / no `H1`, `H1b`, `H3a`, `H4a` hard issues;
     `h1Mismatches=""`, `h1bMismatches=""`, `h3aCtrlOk == h3aExpOk`,
     `h4aDirectTee == h4aAkTee` (both 1).
   * `A7 att_rot_vbmeta`: check `tag705OsVer` is 140000 (A14) and `certOsPatch`
     equals `buildSecurityPatch` YYYYMM.
5. Run Duck Detector: timing ratio must stay ≤ ~1.1x / "Not positive".
6. Run a KeyAttestation viewer on a target app and verify:
   * OS version = 140000, patch levels = configured values,
   * `KeyCharacteristics` TEE tags equal the certificate extension tags.
7. If anything still fails, paste the full Honeypot raw evidence JSON
   (`att_sentinel_immutability`, `att_rot_vbmeta`, `att_vts_char_wrap_diff`) plus
   `logcat -d -s TrickyStoreOSS` for the two runs.
