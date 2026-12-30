/*
 * Copyright 2026 Dakkshesh <beakthoven@gmail.com>
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package io.github.beakthoven.TrickyStoreOSS

import android.hardware.security.keymint.KeyParameter
import android.hardware.security.keymint.KeyParameterValue
import android.hardware.security.keymint.SecurityLevel
import android.hardware.security.keymint.Tag
import android.system.keystore2.Authorization
import io.github.beakthoven.TrickyStoreOSS.logging.Logger
import java.io.ByteArrayInputStream
import java.security.cert.Certificate
import java.security.cert.X509Certificate
import java.util.LinkedList
import java.util.concurrent.ConcurrentHashMap
import org.bouncycastle.asn1.ASN1Boolean
import org.bouncycastle.asn1.ASN1Encodable
import org.bouncycastle.asn1.ASN1EncodableVector
import org.bouncycastle.asn1.ASN1Enumerated
import org.bouncycastle.asn1.ASN1Integer
import org.bouncycastle.asn1.ASN1Sequence
import org.bouncycastle.asn1.ASN1TaggedObject
import org.bouncycastle.asn1.DEROctetString
import org.bouncycastle.asn1.DERSequence
import org.bouncycastle.asn1.DERTaggedObject
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.cert.X509CertificateHolder
import org.bouncycastle.cert.X509v3CertificateBuilder
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder

object CertificateHack {
    data class KeyIdentifier(val alias: String, val uid: Int)

    /**
     * One set of OS / patch levels used for BOTH the attestation extension and
     * KeyCharacteristics. null means "leave the real TEE value untouched"
     * (device_default); AndroidUtils.DO_NOT_REPORT means "omit the tag" (no).
     * Keeping both sides derived from the same values is what makes Honeypot A10
     * H1/H1b closed.
     */
    data class AttestationLevels(
        val osVersion: Int?,
        val osPatch: Int?,
        val vendorPatch: Int?,
        val bootPatch: Int?,
    ) {
        fun overrideFor(tag: Int): Int? =
            when (tag) {
                Tag.OS_VERSION -> osVersion
                Tag.OS_PATCHLEVEL -> osPatch
                Tag.VENDOR_PATCHLEVEL -> vendorPatch
                Tag.BOOT_PATCHLEVEL -> bootPatch
                else -> null
            }

        fun explicitOverrides(): List<Pair<Int, Int>> =
            listOf(
                Tag.OS_VERSION to osVersion,
                Tag.OS_PATCHLEVEL to osPatch,
                Tag.VENDOR_PATCHLEVEL to vendorPatch,
                Tag.BOOT_PATCHLEVEL to bootPatch,
            ).mapNotNull { (tag, value) -> value?.let { tag to it } }

        companion object {
            /** Fallback when only the UID is known (no certificate to inspect). */
            fun forUid(uid: Int): AttestationLevels =
                AttestationLevels(
                    osVersion = AndroidUtils.osVersion,
                    osPatch = AndroidUtils.patchLevelOverride(uid),
                    vendorPatch = AndroidUtils.vendorPatchLevelOverride(uid),
                    bootPatch = AndroidUtils.bootPatchLevelOverride(uid),
                )

            /**
             * Resolve from the real TEE leaf certificate plus config overrides. The
             * OS version comes from the TEE's own tag 705 (not from the startup probe,
             * which another module may have spoofed) so cert and KeyCharacteristics
             * both report the truthful hardware OS version.
             */
            fun resolve(chain: Array<Certificate>, uid: Int): AttestationLevels {
                val original = teeTags(chain)
                return AttestationLevels(
                    osVersion = original[705] ?: AndroidUtils.osVersion,
                    osPatch = AndroidUtils.patchLevelOverride(uid),
                    vendorPatch = AndroidUtils.vendorPatchLevelOverride(uid),
                    bootPatch = AndroidUtils.bootPatchLevelOverride(uid),
                )
            }
        }
    }

    val leafAlgorithms = ConcurrentHashMap<KeyIdentifier, String>()

    /** Keep existing callers working; they get config-derived levels. */
    fun patchAuthorizations(authorizations: Array<Authorization>?, uid: Int): Array<Authorization>? =
        patchAuthorizations(authorizations, AttestationLevels.forUid(uid))

    fun patchAuthorizations(authorizations: Array<Authorization>?, levels: AttestationLevels): Array<Authorization>? {
        if (authorizations == null) return null
        val result = ArrayList<Authorization>(authorizations.size + 4)
        val seen = HashSet<Int>()
        for (auth in authorizations) {
            val tag = auth.keyParameter.tag
            val override = levels.overrideFor(tag)
            if (override == AndroidUtils.DO_NOT_REPORT) continue
            if (override == null) {
                result.add(auth)
                continue
            }
            seen.add(tag)
            result.add(
                Authorization().apply {
                    securityLevel = auth.securityLevel
                    keyParameter =
                        KeyParameter().apply {
                            this.tag = tag
                            this.value = KeyParameterValue.integer(override)
                        }
                },
            )
        }
        // If the TEE cert carries a tag that the authorization list omitted, add the
        // matching TEE authorization rather than letting cert and characteristics diverge.
        val teeLevel =
            authorizations.firstOrNull { it.keyParameter.tag == Tag.OS_VERSION }?.securityLevel
                ?: SecurityLevel.TRUSTED_ENVIRONMENT
        for ((tag, value) in levels.explicitOverrides()) {
            if (value == AndroidUtils.DO_NOT_REPORT || tag in seen) continue
            result.add(
                Authorization().apply {
                    securityLevel = teeLevel
                    keyParameter =
                        KeyParameter().apply {
                            this.tag = tag
                            this.value = KeyParameterValue.integer(value)
                        }
                },
            )
        }
        return result.toTypedArray()
    }

    fun clearLeafAlgorithms() {
        leafAlgorithms.clear()
    }

    private fun hackLeaf(certificateChain: Array<Certificate>, levels: AttestationLevels): Array<Certificate> {
        val leaf =
            CertificateUtils.certificateFactory.generateCertificate(ByteArrayInputStream(certificateChain[0].encoded))
                as X509Certificate
        val leafHolder = X509CertificateHolder(leaf.encoded)
        val extension = leafHolder.getExtension(ATTESTATION_OID) ?: return certificateChain
        val encodables = ASN1Sequence.getInstance(extension.extnValue.octets).toArray()
        // Some Android 11 Keymasters emit softwareEnforced/teeEnforced swapped.
        val teeIndex = if (containsRootOfTrust(encodables[6])) 6 else 7
        val teeEnforced = encodables[teeIndex] as ASN1Sequence

        var rootOfTrust: ASN1Encodable? = null
        val vector = ASN1EncodableVector()
        teeEnforced.forEach {
            (it as ASN1TaggedObject).let {
                if (it.tagNo == 704) rootOfTrust = it.baseObject.toASN1Primitive() else vector.add(it)
            }
        }

        val algorithm = leaf.publicKey.algorithm
        val keybox =
            KeyBoxUtils.keyboxes[algorithm]
                ?: KeyBoxUtils.keyboxes.entries.firstOrNull()?.value
                ?: throw UnsupportedOperationException("No keybox for algorithm: $algorithm")
        val certs = LinkedList(keybox.certificates)
        val builder =
            X509v3CertificateBuilder(
                X509CertificateHolder(certs[0].encoded).subject,
                leafHolder.serialNumber,
                leafHolder.notBefore,
                leafHolder.notAfter,
                leafHolder.subject,
                leafHolder.subjectPublicKeyInfo,
            )
        builder.addExtension(hackAttestExtension(rootOfTrust, vector, encodables, teeIndex, levels))
        leafHolder.extensions.extensionOIDs.forEach { oid ->
            if (oid.id != ATTESTATION_OID.id) builder.addExtension(leafHolder.getExtension(oid))
        }
        val leafDigest = leaf.sigAlgName.substringBefore("with", "SHA256")
        val keyboxSignerAlgo =
            when (keybox.keyPair.private) {
                is java.security.interfaces.ECPrivateKey -> "ECDSA"
                is java.security.interfaces.RSAPrivateKey -> "RSA"
                else ->
                    throw UnsupportedOperationException(
                        "Unsupported keybox signing key algorithm: ${keybox.keyPair.private.algorithm}"
                    )
            }
        certs.addFirst(
            JcaX509CertificateConverter()
                .getCertificate(
                    builder.build(
                        JcaContentSignerBuilder("${leafDigest}with$keyboxSignerAlgo").build(keybox.keyPair.private)
                    )
                )
        )
        return certs.toTypedArray()
    }

    fun hackCertificateChain(
        certificateChain: Array<Certificate>?,
        uid: Int,
        alias: String? = null,
        levels: AttestationLevels? = null,
    ): Array<Certificate> {
        if (certificateChain == null) throw UnsupportedOperationException("Certificate chain is null!")
        return try {
            val realPubKey = certificateChain[0].publicKey.encoded
            if (alias != null) {
                AttestationChainCache.resolve(uid, alias, realPubKey)?.let { cached ->
                    Logger.d("Reusing cached attestation chain for uid=$uid alias=$alias")
                    return cached
                }
            }
            val resolvedLevels = levels ?: AttestationLevels.resolve(certificateChain, uid)
            val hacked = hackLeaf(certificateChain, resolvedLevels)
            if (alias != null) AttestationChainCache.store(uid, alias, realPubKey, hacked)
            hacked
        } catch (t: Throwable) {
            Logger.e("Failed to hack certificate chain", t)
            certificateChain
        }
    }

    fun hackCACertificateChain(caList: ByteArray?, alias: String, uid: Int): ByteArray {
        if (caList == null) throw UnsupportedOperationException("CA list is null!")
        return try {
            val algorithm =
                leafAlgorithms.remove(KeyIdentifier(alias, uid))
                    ?: throw UnsupportedOperationException("No algorithm found for key ($alias, $uid)")
            val keybox =
                KeyBoxUtils.keyboxes[algorithm]
                    ?: KeyBoxUtils.keyboxes.entries.firstOrNull()?.value
                    ?: throw UnsupportedOperationException("Unsupported algorithm: $algorithm")
            CertificateUtils.run { keybox.certificates.toByteArray() } ?: caList
        } catch (t: Throwable) {
            Logger.e("Failed to hack CA certificate chain", t)
            caList
        }
    }

    fun hackUserCertificate(certificate: ByteArray?, alias: String, uid: Int): ByteArray {
        if (certificate == null) throw UnsupportedOperationException("Leaf certificate is null!")
        return try {
            val leaf =
                CertificateUtils.certificateFactory.generateCertificate(ByteArrayInputStream(certificate))
                    as X509Certificate
            if (leaf.getExtensionValue(ATTESTATION_OID.id) == null) return certificate
            leafAlgorithms[KeyIdentifier(alias, uid)] = leaf.publicKey.algorithm
            val hacked = hackCertificateChain(arrayOf(leaf), uid, alias)
            hacked[0].encoded
        } catch (t: Throwable) {
            Logger.e("Failed to hack user certificate", t)
            certificate
        }
    }

    private fun hackAttestExtension(
        originalRootOfTrust: ASN1Encodable?,
        vector: ASN1EncodableVector,
        originalEncodables: Array<ASN1Encodable>,
        teeIndex: Int,
        levels: AttestationLevels,
    ): Extension {
        val verifiedBootKey = AndroidUtils.bootKey
        var verifiedBootHash: ByteArray? = null

        try {
            if (originalRootOfTrust is ASN1Sequence) {
                verifiedBootHash = CertificateUtils.getByteArrayFromAsn1(originalRootOfTrust.getObjectAt(3))
            }
        } catch (t: Throwable) {
            Logger.e("Failed to get verified boot hash from original, using generated", t)
        }

        if (verifiedBootHash == null) {
            verifiedBootHash = AndroidUtils.getBootHashFromProp()
        }

        val rootOfTrustElements =
            arrayOf(
                DEROctetString(verifiedBootKey),
                ASN1Boolean.TRUE,
                ASN1Enumerated(0),
                DEROctetString(verifiedBootHash),
            )
        val hackedRootOfTrust = DERSequence(rootOfTrustElements)

        val rebuilt = mutableListOf<ASN1TaggedObject>()
        for (i in 0 until vector.size()) {
            val obj = vector.get(i)
            if (obj !is ASN1TaggedObject) continue
            // 704 (root of trust) is always rebuilt. An OS/patch tag is stripped only
            // when we have an explicit value or omission for it; null signals
            // device_default (keep the original, correctly-sourced TEE value).
            when (obj.tagNo) {
                704 -> continue
                705 -> if (levels.osVersion != null) continue
                706 -> if (levels.osPatch != null) continue
                718 -> if (levels.vendorPatch != null) continue
                719 -> if (levels.bootPatch != null) continue
            }
            rebuilt.add(obj)
        }
        val newTags =
            listOf(
                705 to levels.osVersion,
                706 to levels.osPatch,
                718 to levels.vendorPatch,
                719 to levels.bootPatch,
            )
        for ((tag, value) in newTags) {
            if (value != null && value != AndroidUtils.DO_NOT_REPORT) {
                rebuilt.add(DERTaggedObject(true, tag, ASN1Integer(value.toLong())))
            }
        }
        rebuilt.add(DERTaggedObject(704, hackedRootOfTrust))
        rebuilt.sortBy { it.tagNo }

        val rebuiltVector = ASN1EncodableVector()
        rebuilt.forEach { rebuiltVector.add(it) }

        val hackEnforced = DERSequence(rebuiltVector)
        originalEncodables[teeIndex] = hackEnforced
        val hackedSequence = DERSequence(originalEncodables)
        val hackedSequenceOctets = DEROctetString(hackedSequence)

        return Extension(ATTESTATION_OID, false, hackedSequenceOctets)
    }

    private fun containsRootOfTrust(list: ASN1Encodable): Boolean {
        if (list !is ASN1Sequence) return false
        return list.toArray().any { it is ASN1TaggedObject && it.tagNo == 704 }
    }

    private fun teeTags(chain: Array<Certificate>): Map<Int, Int> =
        runCatching {
            val leaf =
                CertificateUtils.certificateFactory.generateCertificate(ByteArrayInputStream(chain[0].encoded))
                    as X509Certificate
            val extension = X509CertificateHolder(leaf.encoded).getExtension(ATTESTATION_OID)
                ?: return@runCatching emptyMap()
            val encodables = ASN1Sequence.getInstance(extension.extnValue.octets).toArray()
            val teeIndex = if (containsRootOfTrust(encodables[6])) 6 else 7
            val tags = HashMap<Int, Int>()
            (encodables[teeIndex] as ASN1Sequence).forEach { item ->
                val tagged = item as? ASN1TaggedObject ?: return@forEach
                if (tagged.tagNo !in setOf(705, 706, 718, 719)) return@forEach
                runCatching { ASN1Integer.getInstance(tagged.baseObject.toASN1Primitive()).value.toInt() }
                    .getOrNull()?.let { tags[tagged.tagNo] = it }
            }
            tags
        }
            .onFailure { Logger.w("Failed to read TEE attestation tags: ${it.javaClass.simpleName}") }
            .getOrDefault(emptyMap())
}
