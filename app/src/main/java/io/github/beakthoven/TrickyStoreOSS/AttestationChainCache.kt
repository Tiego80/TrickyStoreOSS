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
    private const val PRESERVED_FILE = "preserved_aliases.txt"

    data class Key(val uid: Int, val alias: String)

    private data class Entry(
        val pubKeySha256: String,
        val configFingerprint: String,
        val chain: Array<ByteArray>,
    )

    private val memory = ConcurrentHashMap<Key, Entry>()
    private val preserved = ConcurrentHashMap<Key, Boolean>()
    private val encoder: Base64.Encoder = Base64.getEncoder()
    private val decoder: Base64.Decoder = Base64.getDecoder()

    @Volatile private var cachedConfigFingerprint: String? = null

    init {
        loadPreserved()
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
        val entry = memory[key] ?: readFromDisk(key) ?: return null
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
        return chain.toTypedArray()
    }

    fun store(uid: Int, alias: String, realLeafPublicKey: ByteArray, chain: Array<Certificate>) {
        if (chain.isEmpty()) return
        val pubHash = sha256(realLeafPublicKey)
        if (chain[0].publicKey.encoded?.let(::sha256) != pubHash) return
        val entry = Entry(pubHash, configFingerprint(), chain.map { it.encoded }.toTypedArray())
        val key = Key(uid, alias)
        memory[key] = entry
        writeToDisk(key, entry)
    }

    /** Keys whose TEE-issued chain must stay untouched (app-owned ATTEST_KEY + its children). */
    fun markPreserved(uid: Int, alias: String) {
        val key = Key(uid, alias)
        if (preserved.put(key, true) == null) persistPreserved()
    }

    fun isPreserved(uid: Int, alias: String): Boolean = preserved.containsKey(Key(uid, alias))

    fun unmarkPreserved(uid: Int, alias: String) {
        if (preserved.remove(Key(uid, alias)) != null) persistPreserved()
    }

    fun remove(uid: Int, alias: String) = remove(Key(uid, alias))

    private fun remove(key: Key) {
        memory.remove(key)
        runCatching { fileFor(key).delete() }
        if (preserved.remove(key) != null) persistPreserved()
    }

    fun clear() {
        memory.clear()
        preserved.clear()
        cachedConfigFingerprint = null
        runCatching {
            val dir = File(CACHE_DIR)
            if (dir.isDirectory) dir.listFiles()?.forEach { file ->
                if (file.isFile && (file.extension == "chain" || file.name == PRESERVED_FILE)) file.delete()
            }
        }
    }

    private fun preservedFile(): File = File(CACHE_DIR, PRESERVED_FILE)

    private fun loadPreserved() {
        runCatching {
            val file = preservedFile()
            if (!file.isFile) return@runCatching
            file.readLines().forEach { line ->
                val parts = line.split('\t')
                if (parts.size != 2) return@forEach
                val uid = parts[0].toIntOrNull() ?: return@forEach
                val alias = String(decoder.decode(parts[1]), Charsets.UTF_8)
                preserved[Key(uid, alias)] = true
            }
        }.onFailure { Logger.w("Failed to load preserved attestation aliases: ${it.javaClass.simpleName}") }
    }

    private fun persistPreserved() {
        runCatching {
            val dir = File(CACHE_DIR)
            if (!dir.exists() && !dir.mkdirs()) return@runCatching
            val text = buildString {
                preserved.keys.sortedWith(compareBy<Key> { it.uid }.thenBy { it.alias }).forEach { key ->
                    append(key.uid).append('\t')
                        .append(encoder.encodeToString(key.alias.toByteArray(Charsets.UTF_8))).appendLine()
                }
            }
            val target = preservedFile()
            val tmp = File(dir, target.name + ".tmp")
            tmp.writeText(text)
            if (!tmp.renameTo(target)) {
                target.writeText(text)
                tmp.delete()
            }
        }.onFailure { Logger.w("Failed to persist preserved attestation aliases: ${it.javaClass.simpleName}") }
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
