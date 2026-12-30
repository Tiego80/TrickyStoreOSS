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
import java.io.ByteArrayOutputStream
import java.io.OutputStream
import java.security.PrivateKey
import java.security.cert.Certificate
import java.security.cert.X509Certificate
import java.security.interfaces.ECPrivateKey
import java.security.interfaces.RSAPrivateKey
import java.util.LinkedList
import java.util.Locale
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
import org.bouncycastle.asn1.x509.AlgorithmIdentifier
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.KeyUsage
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers
import org.bouncycastle.cert.X509CertificateHolder
import org.bouncycastle.cert.X509v3CertificateBuilder
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.crypto.digests.SHA1Digest
import org.bouncycastle.crypto.digests.SHA224Digest
import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.digests.SHA384Digest
import org.bouncycastle.crypto.digests.SHA512Digest
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo
import org.bouncycastle.crypto.params.ECPrivateKeyParameters
import org.bouncycastle.crypto.signers.ECDSASigner
import org.bouncycastle.crypto.signers.HMacDSAKCalculator
import org.bouncycastle.crypto.util.PrivateKeyFactory
import org.bouncycastle.operator.ContentSigner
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
            /**
             * The single source of truth for a UID. osVersion is sourced from the TEE's
             * own OS_VERSION authorization during the startup probe (not from a possibly
             * spoofed probe certificate), so it reflects the real hardware OS level.
             */
            fun forUid(uid: Int): AttestationLevels =
                AttestationLevels(
                    osVersion = AndroidUtils.osVersion,
                    osPatch = AndroidUtils.patchLevelOverride(uid),
                    vendorPatch = AndroidUtils.vendorPatchLevelOverride(uid),
                    bootPatch = AndroidUtils.bootPatchLevelOverride(uid),
                )
        }
    }

    val leafAlgorithms = ConcurrentHashMap<KeyIdentifier, String>()

    /** First RootOfTrust hash seen in this process; keeps patched RoT identical per key. */
    @Volatile private var observedBootHash: ByteArray? = null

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

    private fun hackLeaf(
        certificateChain: Array<Certificate>,
        levels: AttestationLevels,
        attestKeyCa: Boolean = false,
    ): Array<Certificate>? {
        val leaf =
            CertificateUtils.certificateFactory.generateCertificate(ByteArrayInputStream(certificateChain[0].encoded))
                as X509Certificate
        val leafHolder = X509CertificateHolder(leaf.encoded)
        val extension = leafHolder.getExtension(ATTESTATION_OID) ?: return null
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
        // Honeypot A1: an app-owned PURPOSE_ATTEST_KEY leaf signs the child keys it
        // attests. The TEE does that with the real attest key, whose private key we
        // cannot use after rewriting the RootOfTrust of both leaves. Advertising the
        // keybox key as the attestation CA makes Cert(K_child).verify(K_attest.pub)
        // succeed against the certificate we actually return, so K_norm and K_child
        // can share one patched RootOfTrust instead of TEE-real vs keybox-spoofed.
        val subjectPublicKey =
            if (attestKeyCa) {
                SubjectPublicKeyInfo.getInstance(keybox.keyPair.public.encoded)
            } else {
                leafHolder.subjectPublicKeyInfo
            }
        val builder =
            X509v3CertificateBuilder(
                X509CertificateHolder(certs[0].encoded).subject,
                leafHolder.serialNumber,
                leafHolder.notBefore,
                leafHolder.notAfter,
                leafHolder.subject,
                subjectPublicKey,
            )
        builder.addExtension(hackAttestExtension(rootOfTrust, vector, encodables, teeIndex, levels))
        val caManagedOids = if (attestKeyCa) setOf(BASIC_CONSTRAINTS_OID, KEY_USAGE_OID) else emptySet()
        leafHolder.extensions.extensionOIDs.forEach { oid ->
            if (oid.id == ATTESTATION_OID.id || oid.id in caManagedOids) return@forEach
            builder.addExtension(leafHolder.getExtension(oid))
        }
        if (attestKeyCa) {
            // Valid CA template for the key that actually signs the children. Stock
            // KeyMint sets cA=true + keyCertSign on ATTEST_KEY leaves; this device's TA
            // omits them (Honeypot OEM_X509_CA_OMITTED) which is only tolerated, so
            // emit the honest template instead of relying on the quirk.
            builder.addExtension(Extension.basicConstraints, true, BasicConstraints(true))
            builder.addExtension(
                Extension.keyUsage,
                true,
                KeyUsage(KeyUsage.keyCertSign or KeyUsage.digitalSignature),
            )
        }
        val leafDigest = leaf.sigAlgName.substringBefore("with", "SHA256")
        val signer = buildLeafSigner(leafDigest, keybox.keyPair.private)
        certs.addFirst(JcaX509CertificateConverter().getCertificate(builder.build(signer)))
        return certs.toTypedArray()
    }

    /**
     * RFC 6979 deterministic ECDSA for EC keyboxes (RSA PKCS#1 v1.5 is already
     * deterministic). Without this, a cache miss or daemon restart produces a
     * fresh random ECDSA nonce and mutates the leaf hash of a persistent key even
     * when the input certificate and keybox are identical (A7 sentinel).
     */
    private fun buildLeafSigner(leafDigest: String, privateKey: PrivateKey): ContentSigner {
        if (privateKey is ECPrivateKey) {
            val name = leafDigest.uppercase(Locale.US)
            val digestFactory: () -> org.bouncycastle.crypto.Digest = {
                when (name) {
                    "SHA1" -> SHA1Digest()
                    "SHA224" -> SHA224Digest()
                    "SHA384" -> SHA384Digest()
                    "SHA512" -> SHA512Digest()
                    else -> SHA256Digest()
                }
            }
            val algId =
                AlgorithmIdentifier(
                    when (name) {
                        "SHA1" -> X9ObjectIdentifiers.ecdsa_with_SHA1
                        "SHA224" -> X9ObjectIdentifiers.ecdsa_with_SHA224
                        "SHA384" -> X9ObjectIdentifiers.ecdsa_with_SHA384
                        "SHA512" -> X9ObjectIdentifiers.ecdsa_with_SHA512
                        else -> X9ObjectIdentifiers.ecdsa_with_SHA256
                    },
                )
            val keyInfo = PrivateKeyInfo.getInstance(privateKey.encoded)
            val ecParams =
                PrivateKeyFactory.createKey(keyInfo) as? ECPrivateKeyParameters
                    ?: throw UnsupportedOperationException("Unsupported EC keybox key: ${privateKey.algorithm}")
            val signer = ECDSASigner(HMacDSAKCalculator(digestFactory()))
            signer.init(true, ecParams)
            val out = ByteArrayOutputStream()
            return object : ContentSigner {
                override fun getAlgorithmIdentifier(): AlgorithmIdentifier = algId

                override fun getOutputStream(): OutputStream = out

                override fun getSignature(): ByteArray {
                    val message = out.toByteArray()
                    val md = digestFactory()
                    md.update(message, 0, message.size)
                    val hash = ByteArray(md.digestSize)
                    md.doFinal(hash, 0)
                    val rs = signer.generateSignature(hash)
                    return DERSequence(ASN1Integer(rs[0]), ASN1Integer(rs[1])).encoded
                }
            }
        }
        val keyboxSignerAlgo =
            when (privateKey) {
                is RSAPrivateKey -> "RSA"
                else -> throw UnsupportedOperationException("Unsupported keybox signing key: ${privateKey.algorithm}")
            }
        return JcaContentSignerBuilder("${leafDigest}with$keyboxSignerAlgo").build(privateKey)
    }

    fun hackCertificateChain(
        certificateChain: Array<Certificate>?,
        uid: Int,
        alias: String? = null,
        levels: AttestationLevels? = null,
        attestKeyCa: Boolean = false,
    ): Array<Certificate> {
        if (certificateChain == null) throw UnsupportedOperationException("Certificate chain is null!")
        return try {
            val realPubKey = certificateChain[0].publicKey.encoded
            // The CA variant is cached separately: the same alias must never be served
            // a plain chain after it has been virtualised as an attestation CA.
            val cacheAlias = alias?.let { if (attestKeyCa) it + AttestationChainCache.CA_VARIANT else it }
            if (cacheAlias != null) {
                AttestationChainCache.resolve(uid, cacheAlias, realPubKey)?.let { cached ->
                    Logger.d("Reusing cached attestation chain for uid=$uid alias=$cacheAlias")
                    return cached
                }
            } else {
                Logger.d("chain-cache BYPASS (no alias) uid=$uid")
            }
            val resolvedLevels = levels ?: AttestationLevels.forUid(uid)
            val hacked = hackLeaf(certificateChain, resolvedLevels, attestKeyCa) ?: return certificateChain
            if (cacheAlias != null) {
                AttestationChainCache.store(
                    uid,
                    cacheAlias,
                    realPubKey,
                    hacked,
                    allowLeafKeyOverride = attestKeyCa,
                )
            }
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

        // Honeypot A1 compares RootOfTrust of a normal key against a key attested by an
        // app attest key byte-for-byte. Reuse the first hash we ever saw so a certificate
        // that omits it cannot introduce a mismatch between two keys of one device.
        if (verifiedBootHash == null) verifiedBootHash = AndroidUtils.getBootHashFromProp()
        if (verifiedBootHash == null) verifiedBootHash = observedBootHash
        observedBootHash = verifiedBootHash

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
}
