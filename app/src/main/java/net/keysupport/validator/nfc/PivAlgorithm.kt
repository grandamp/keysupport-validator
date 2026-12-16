package net.keysupport.validator.nfc

import java.security.PublicKey
import java.security.interfaces.ECPublicKey
import java.security.interfaces.RSAPublicKey

/**
 * Abstraction for PIV cryptographic algorithm identifiers (NIST SP 800-78 / vendor extensions)
 * used in GENERAL AUTHENTICATE and key/certificate metadata.
 */
interface PivAlgorithm {
    val algId: Byte
    val displayName: String
    val jcaSignatureAlgorithm: String?
    val isPostQuantum: Boolean
}

/**
 * Standard classical PIV algorithms (NIST SP 800-78).
 */
enum class ClassicalPivAlgorithm(
    override val algId: Byte,
    override val displayName: String,
    override val jcaSignatureAlgorithm: String?
) : PivAlgorithm {
    RSA_1024(0x06.toByte(), "RSA-1024", "SHA256withRSA"),
    RSA_2048(0x07.toByte(), "RSA-2048", "SHA256withRSA"),
    RSA_3072(0x05.toByte(), "RSA-3072", "SHA256withRSA"),
    RSA_4096(0x16.toByte(), "RSA-4096", "SHA256withRSA"),
    ECC_P256(0x11.toByte(), "ECC-P256", "SHA256withECDSA"),
    ECC_P384(0x14.toByte(), "ECC-P384", "SHA384withECDSA");

    override val isPostQuantum: Boolean = false
}

/**
 * Standard symmetric PIV algorithms (NIST SP 800-78) for Card Application Administration (9B)
 * and Symmetric Card Authentication Key / CAK (9E).
 */
enum class SymmetricPivAlgorithm(
    override val algId: Byte,
    override val displayName: String,
    val jcaCipherAlgorithm: String,
    val keyLengthBytes: Int,
    val challengeLengthBytes: Int
) : PivAlgorithm {
    TDES_2KEY(0x00.toByte(), "2TDES", "DESede/ECB/NoPadding", 16, 8),
    TDES_3KEY(0x03.toByte(), "3TDES", "DESede/ECB/NoPadding", 24, 8),
    AES_128(0x08.toByte(), "AES-128", "AES/ECB/NoPadding", 16, 16),
    AES_192(0x0A.toByte(), "AES-192", "AES/ECB/NoPadding", 24, 16),
    AES_256(0x0C.toByte(), "AES-256", "AES/ECB/NoPadding", 32, 16);

    override val jcaSignatureAlgorithm: String? = null
    override val isPostQuantum: Boolean = false
}

/**
 * Post-quantum PIV algorithm identifiers (per Yubico yubikey-manager 6.0.0-beta.1).
 *
 * See:  https://github.com/Yubico/yubikey-manager/blob/6.0.0-beta.1/crates/yubikit/src/piv.rs#L163
 *
 * Lines 163 through 174 in `KeyType` enum documents ML-DSA and ML-KEM identifiers
 */
enum class PqcPivAlgorithm(
    override val algId: Byte,
    override val displayName: String,
    override val jcaSignatureAlgorithm: String?,
    val oid: String,
    val derOid: ByteArray
) : PivAlgorithm {
    ML_DSA_44(
        algId = 0xE2.toByte(),
        displayName = "ML-DSA-44",
        jcaSignatureAlgorithm = "ML-DSA-44",
        oid = "2.16.840.1.101.3.4.3.17",
        derOid = byteArrayOf(0x06, 0x09, 0x60, 0x86.toByte(), 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11)
    ),
    ML_DSA_65(
        algId = 0xE3.toByte(),
        displayName = "ML-DSA-65",
        jcaSignatureAlgorithm = "ML-DSA-65",
        oid = "2.16.840.1.101.3.4.3.18",
        derOid = byteArrayOf(0x06, 0x09, 0x60, 0x86.toByte(), 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12)
    ),
    ML_DSA_87(
        algId = 0xE4.toByte(),
        displayName = "ML-DSA-87",
        jcaSignatureAlgorithm = "ML-DSA-87",
        oid = "2.16.840.1.101.3.4.3.19",
        derOid = byteArrayOf(0x06, 0x09, 0x60, 0x86.toByte(), 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13)
    ),
    ML_KEM_512(
        algId = 0xE5.toByte(),
        displayName = "ML-KEM-512",
        jcaSignatureAlgorithm = null,
        oid = "2.16.840.1.101.3.4.4.1",
        derOid = byteArrayOf(0x06, 0x09, 0x60, 0x86.toByte(), 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x01)
    ),
    ML_KEM_768(
        algId = 0xE6.toByte(),
        displayName = "ML-KEM-768",
        jcaSignatureAlgorithm = null,
        oid = "2.16.840.1.101.3.4.4.2",
        derOid = byteArrayOf(0x06, 0x09, 0x60, 0x86.toByte(), 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x02)
    ),
    ML_KEM_1024(
        algId = 0xE7.toByte(),
        displayName = "ML-KEM-1024",
        jcaSignatureAlgorithm = null,
        oid = "2.16.840.1.101.3.4.4.3",
        derOid = byteArrayOf(0x06, 0x09, 0x60, 0x86.toByte(), 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x03)
    );

    override val isPostQuantum: Boolean = true
}

/**
 * Resolves a [PublicKey] to its corresponding [PivAlgorithm].
 */
interface PivAlgorithmResolver {
    fun resolve(publicKey: PublicKey): PivAlgorithm
}

object DefaultPivAlgorithmResolver : PivAlgorithmResolver {
    override fun resolve(publicKey: PublicKey): PivAlgorithm {
        return when (publicKey) {
            is RSAPublicKey -> when (publicKey.modulus.bitLength()) {
                1024 -> ClassicalPivAlgorithm.RSA_1024
                2048 -> ClassicalPivAlgorithm.RSA_2048
                3072 -> ClassicalPivAlgorithm.RSA_3072
                4096 -> ClassicalPivAlgorithm.RSA_4096
                else -> throw IllegalArgumentException("Unsupported RSA key size: ${publicKey.modulus.bitLength()}")
            }
            is ECPublicKey -> {
                val fieldSize = publicKey.params.curve.field.fieldSize
                if (fieldSize <= 256) ClassicalPivAlgorithm.ECC_P256 else ClassicalPivAlgorithm.ECC_P384
            }
            else -> resolvePqc(publicKey)
        }
    }

    private fun resolvePqc(publicKey: PublicKey): PivAlgorithm {
        val spkiOid = extractSpkiAlgorithmOid(publicKey.encoded)
        val alg = publicKey.algorithm.uppercase()
        return when {
            spkiOid == PqcPivAlgorithm.ML_DSA_44.oid ||
                alg == PqcPivAlgorithm.ML_DSA_44.oid ||
                (alg.startsWith("ML-DSA") && alg.endsWith("44")) -> PqcPivAlgorithm.ML_DSA_44
            spkiOid == PqcPivAlgorithm.ML_DSA_65.oid ||
                alg == PqcPivAlgorithm.ML_DSA_65.oid ||
                (alg.startsWith("ML-DSA") && alg.endsWith("65")) -> PqcPivAlgorithm.ML_DSA_65
            spkiOid == PqcPivAlgorithm.ML_DSA_87.oid ||
                alg == PqcPivAlgorithm.ML_DSA_87.oid ||
                (alg.startsWith("ML-DSA") && alg.endsWith("87")) -> PqcPivAlgorithm.ML_DSA_87
            else -> throw IllegalArgumentException("Unsupported key type: ${publicKey.algorithm} (OID: $spkiOid)")
        }
    }

    /**
     * Parses a DER-encoded X.509 SubjectPublicKeyInfo (SEQUENCE { AlgorithmIdentifier SEQUENCE { OID, ... }, BIT STRING })
     * and returns the dotted-decimal algorithm OID, or null if malformed.
     */
    internal fun extractSpkiAlgorithmOid(spki: ByteArray?): String? {
        if (spki == null || spki.size < 8) return null
        // Outer SubjectPublicKeyInfo SEQUENCE (0x30)
        if (spki[0] != 0x30.toByte()) return null
        val (_, spkiContentStart) = readDerLength(spki, 1) ?: return null
        if (spkiContentStart >= spki.size) return null

        // Inner AlgorithmIdentifier SEQUENCE (0x30)
        if (spki[spkiContentStart] != 0x30.toByte()) return null
        val (algIdLen, algIdStart) = readDerLength(spki, spkiContentStart + 1) ?: return null
        val algIdEnd = algIdStart + algIdLen
        if (algIdEnd > spki.size || algIdStart >= algIdEnd) return null

        // Algorithm OBJECT IDENTIFIER (0x06)
        if (spki[algIdStart] != 0x06.toByte()) return null
        val (oidLen, oidStart) = readDerLength(spki, algIdStart + 1) ?: return null
        val oidEnd = oidStart + oidLen
        if (oidLen <= 0 || oidEnd > algIdEnd) return null

        return decodeOid(spki, oidStart, oidEnd)
    }

    private fun readDerLength(data: ByteArray, offset: Int): Pair<Int, Int>? {
        if (offset >= data.size) return null
        val first = data[offset].toInt() and 0xFF
        if (first < 0x80) return Pair(first, offset + 1)
        val numBytes = first and 0x7F
        if (numBytes == 0 || numBytes > 4 || offset + 1 + numBytes > data.size) return null
        var len = 0
        for (i in 1..numBytes) {
            len = (len shl 8) or (data[offset + i].toInt() and 0xFF)
        }
        return Pair(len, offset + 1 + numBytes)
    }

    private fun decodeOid(data: ByteArray, start: Int, end: Int): String {
        val sb = StringBuilder()
        val firstByte = data[start].toInt() and 0xFF
        val firstArc = if (firstByte < 80) firstByte / 40 else 2
        val secondArc = if (firstByte < 80) firstByte % 40 else firstByte - 80
        sb.append(firstArc).append('.').append(secondArc)

        var value = 0L
        for (i in (start + 1) until end) {
            val b = data[i].toInt() and 0xFF
            value = (value shl 7) or (b and 0x7F).toLong()
            if ((b and 0x80) == 0) {
                sb.append('.').append(value)
                value = 0L
            }
        }
        return sb.toString()
    }
}
