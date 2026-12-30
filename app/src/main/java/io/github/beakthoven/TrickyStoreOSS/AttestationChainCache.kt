/*
 * Copyright 2026 Dakkshesh <beakthoven@gmail.com>
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package io.github.beakthoven.TrickyStoreOSS

import io.github.beakthoven.TrickyStoreOSS.config.PkgConfig
import io.github.beakthoven.TrickyStoreOSS.logging.Logger
import java.io.ByteArrayInputStream
import java.io.File
import java.security.MessageDigest
import java.security.cert.Certificate
import java.util.Base64
import java.util.concurrent.ConcurrentHashMap

/**
 * Key-bound, persistent cache of hacked attestation chains for leaf-hack mode.
 *
 * A real keystore key's certificate is generated once by the TEE and returned by
 * getKeyEntry on every read. Leaf-hack re-signs that leaf with the keybox key, and
 * ECDSA uses a fresh random nonce per signature; rebuilding it on every getKeyEntry
 * (or after a daemon restart) makes a persistent key's leaf hash change even though
 * its public key never changed (Honeypot A7 att_sentinel_immutability). Reusing one
 * cached chain per (uid, alias, public key) keeps leaf and intermediate bytes stable
 * across sessions and removes repeated DER parsing/signing from the attested path.
 *
 * Entries are invalidated automatically when the key is deleted/rotated, when an
 * attestation chain is updated, or when keybox / patch-level / version config changes.
 */
object AttestationChainCache {
    private const val CACHE_DIR = "/data/adb/tricky_store/attest_cache"
    private const val MAGIC = "TSOSS1"
    private const val ATTEST_KEY_FILE = "attest_key_aliases.txt"
    /** Legacy name written by 3.1.0-219; still read so upgrades keep their marks. */
    private const val LEGACY_PRESERVED_FILE = "preserved_aliases.txt"
    /** Suffix marking the CA-virtualised variant of a chain (Honeypot A1). */
    const val CA_VARIANT = "#ak"

    data class Key(val uid: Int, val alias: String)

    private data class Entry(
        val pubKeySha256: String,
        val configFingerprint: String,
        val chain: Array<ByteArray>,
    )

    private val memory = ConcurrentHashMap<Key, Entry>()
    private val attestKeys = ConcurrentHashMap<Key, Boolean>()
    private val encoder: Base64.Encoder = Base64.getEncoder()
    private val decoder: Base64.Decoder = Base64.getDecoder()

    @Volatile private var cachedConfigFingerprint: String? = null

    init {
        loadAttestKeys()
    }

    private fun fileFor(key: Key): File {
        val digest = MessageDigest.getInstance("SHA-256")
            .digest("${key.uid}:${key.alias}".toByteArray(Charsets.UTF_8))
        return File(CACHE_DIR, digest.toHex() + ".chain")
    }

    private fun sha256(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes).toHex()

    /** Forces a fingerprint recompute on config reload without discarding unchanged entries. */
    fun invalidateConfigFingerprint() {
        cachedConfigFingerprint = null
    }

    /** Changes whenever inputs to the generated leaf change; forces a single clean rebuild. */
    fun configFingerprint(): String {
        cachedConfigFingerprint?.let { return it }
        val md = MessageDigest.getInstance("SHA-256")
        KeyBoxUtils.keyboxes.forEach { (algorithm, box) ->
            md.update(algorithm.toByteArray(Charsets.UTF_8))
            box.certificates.forEach { md.update(it.encoded) }
        }
        val cfg = PkgConfig.globalPatchLevelConfig
        md.update((cfg?.system ?: "").toByteArray(Charsets.UTF_8))
        md.update((cfg?.vendor ?: "").toByteArray(Charsets.UTF_8))
        md.update((cfg?.boot ?: "").toByteArray(Charsets.UTF_8))
        md.update((cfg?.all ?: "").toByteArray(Charsets.UTF_8))
        md.update(AndroidUtils.osVersion.toString().toByteArray(Charsets.UTF_8))
        md.update(AndroidUtils.bootKey)
        val fingerprint = md.digest().toHex()
        cachedConfigFingerprint = fingerprint
        return fingerprint
    }

    fun resolve(uid: Int, alias: String, realLeafPublicKey: ByteArray): Array<Certificate>? {
        val key = Key(uid, alias)
        val pubHash = sha256(realLeafPublicKey)
        val fingerprint = configFingerprint()
        val entry = memory[key] ?: readFromDisk(key)
        if (entry == null) {
            Logger.d("chain-cache MISS (empty) uid=$uid alias=$alias pub=${pubHash.take(16)}")
            return null
        }
        if (entry.pubKeySha256 != pubHash || entry.configFingerprint != fingerprint) {
            Logger.d("Invalidating cached attestation chain for uid=$uid alias=$alias")
            remove(key)
            return null
        }
        val chain =
            runCatching {
                entry.chain.map { CertificateUtils.certificateFactory.generateCertificate(ByteArrayInputStream(it)) }
            }
                .getOrNull()
        if (chain == null || chain.isEmpty() || chain[0].publicKey.encoded?.let(::sha256) != pubHash) {
            remove(key)
            return null
        }
        memory[key] = entry
        Logger.d(
            "chain-cache HIT uid=$uid alias=$alias leaf=${sha256(entry.chain[0]).take(16)} " +
                "inter=${entry.chain.getOrNull(1)?.let { sha256(it).take(16) }}"
        )
        return chain.toTypedArray()
    }

    fun store(
        uid: Int,
        alias: String,
        realLeafPublicKey: ByteArray,
        chain: Array<Certificate>,
        allowLeafKeyOverride: Boolean = false,
    ) {
        if (chain.isEmpty()) return
        val pubHash = sha256(realLeafPublicKey)
        if (!allowLeafKeyOverride && chain[0].publicKey.encoded?.let(::sha256) != pubHash) return
        val key = Key(uid, alias)
        val encoded = chain.map { it.encoded }.toTypedArray()
        // Determinism self-check: a persistent key must always rebuild to the same
        // leaf bytes. Anything else means the signature is not deterministic (or a
        // different keybox/config is in play) and shows up in logcat via this warning.
        val previous = memory[key] ?: readFromDisk(key)
        if (previous != null && previous.chain.isNotEmpty() &&
            !previous.chain[0].contentEquals(encoded[0])
        ) {
            Logger.w(
                "Chain rebuilt with different leaf bytes for uid=$uid alias=$alias " +
                    "(prev=${sha256(previous.chain[0]).take(16)} curr=${sha256(encoded[0]).take(16)})"
            )
        }
        val entry = Entry(pubHash, configFingerprint(), encoded)
        memory[key] = entry
        writeToDisk(key, entry)
        Logger.d(
            "chain-cache STORE uid=$uid alias=$alias leaf=${sha256(encoded[0]).take(16)} " +
                "inter=${encoded.getOrNull(1)?.let { sha256(it).take(16) }}"
        )
    }

    /**
     * Aliases that were generated as app-owned PURPOSE_ATTEST_KEY keys. Their leaf is
     * virtualised as a keybox-signed CA (see CertificateHack.hackCertificateChain
     * attestKeyCa=true) so that keys attested by them still verify against the
     * returned attestation certificate while both sides carry the same RootOfTrust.
     */
    fun markAttestKey(uid: Int, alias: String) {
        val key = Key(uid, alias)
        if (attestKeys.putIfAbsent(key, true) == null) {
            // Force one rebuild in the CA variant so cached plain chains are dropped.
            remove(key)
            persistAttestKeys()
            Logger.i("Marked uid=$uid alias=$alias as app attestation key (CA variant)")
        }
    }

    fun isAttestKey(uid: Int, alias: String): Boolean = attestKeys.containsKey(Key(uid, alias))

    fun remove(uid: Int, alias: String) = remove(Key(uid, alias))

    private fun remove(key: Key) {
        memory.remove(key)
        memory.remove(Key(key.uid, key.alias + CA_VARIANT))
        runCatching { fileFor(key).delete() }
        runCatching { fileFor(Key(key.uid, key.alias + CA_VARIANT)).delete() }
        if (attestKeys.remove(key) != null) persistAttestKeys()
    }

    fun clear() {
        memory.clear()
        attestKeys.clear()
        cachedConfigFingerprint = null
        runCatching {
            val dir = File(CACHE_DIR)
            if (dir.isDirectory) dir.listFiles()?.forEach { file ->
                if (file.isFile &&
                    (file.extension == "chain" || file.name == ATTEST_KEY_FILE ||
                        file.name == LEGACY_PRESERVED_FILE)
                ) {
                    file.delete()
                }
            }
        }
    }

    private fun attestKeysFile(): File = File(CACHE_DIR, ATTEST_KEY_FILE)

    private fun loadAttestKeys() {
        listOf(attestKeysFile(), File(CACHE_DIR, LEGACY_PRESERVED_FILE)).forEach { file ->
            readAttestKeyFile(file)
        }
    }

    private fun readAttestKeyFile(file: File) {
        runCatching {
            if (!file.isFile) return@runCatching
            file.readLines().forEach { line ->
                val parts = line.split('\t')
                if (parts.size != 2) return@forEach
                val uid = parts[0].toIntOrNull() ?: return@forEach
                val alias = String(decoder.decode(parts[1]), Charsets.UTF_8)
                attestKeys[Key(uid, alias)] = true
            }
        }.onFailure { Logger.w("Failed to load attestation key aliases: ${it.javaClass.simpleName}") }
    }

    private fun persistAttestKeys() {
        runCatching {
            val dir = File(CACHE_DIR)
            if (!dir.exists() && !dir.mkdirs()) return@runCatching
            val text = buildString {
                attestKeys.keys.sortedWith(compareBy<Key> { it.uid }.thenBy { it.alias }).forEach { key ->
                    append(key.uid).append('\t')
                        .append(encoder.encodeToString(key.alias.toByteArray(Charsets.UTF_8))).appendLine()
                }
            }
            val target = attestKeysFile()
            val tmp = File(dir, target.name + ".tmp")
            tmp.writeText(text)
            if (!tmp.renameTo(target)) {
                target.writeText(text)
                tmp.delete()
            }
        }.onFailure { Logger.w("Failed to persist attestation key aliases: ${it.javaClass.simpleName}") }
    }

    private fun readFromDisk(key: Key): Entry? =
        runCatching {
            val lines = fileFor(key).takeIf { it.isFile }?.readLines() ?: return null
            if (lines.size < 5 || lines[0] != MAGIC) return null
            val count = lines[3].toIntOrNull() ?: return null
            if (count <= 0 || lines.size != 4 + count) return null
            val chain = (4 until 4 + count).map { decoder.decode(lines[it]) }.toTypedArray()
            Entry(lines[1], lines[2], chain)
        }
            .onFailure { Logger.w("Failed to read cached attestation chain: ${it.javaClass.simpleName}") }
            .getOrNull()

    private fun writeToDisk(key: Key, entry: Entry) {
        val target = fileFor(key)
        val text = buildString {
            appendLine(MAGIC)
            appendLine(entry.pubKeySha256)
            appendLine(entry.configFingerprint)
            appendLine(entry.chain.size)
            entry.chain.forEach { appendLine(encoder.encodeToString(it)) }
        }
        runCatching {
            val dir = target.parentFile ?: return@runCatching
            if (!dir.exists() && !dir.mkdirs()) return@runCatching
            val tmp = File(dir, target.name + ".tmp")
            tmp.writeText(text)
            if (!tmp.renameTo(target)) {
                target.writeText(text)
                tmp.delete()
            }
        }
            .onFailure { Logger.w("Failed to persist attestation chain cache: ${it.javaClass.simpleName}") }
    }
}
