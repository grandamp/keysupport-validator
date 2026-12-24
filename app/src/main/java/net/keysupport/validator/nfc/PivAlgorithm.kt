package net.keysupport.validator.nfc

import java.security.PublicKey
import java.security.interfaces.ECPublicKey
import java.security.interfaces.RSAPublicKey

/**
 * Abstraction for PIV cryptographic algorithm identifiers (NIST SP 800-78-5 / vendor extensions)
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
 * Standard symmetric PIV algorithms (NIST SP 800-78) for Card Application Administration (9B).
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
 * Post-quantum PIV cipher suite identifiers (NIST SP 800-78-5 Table 6-2).
 */
enum class PqcCipherSuite(
    val suiteId: Byte,
    val mechanismId: Byte,
    val displayName: String
) {
    CS_SM_ML_KEM_768(0x1E.toByte(), 0x1B.toByte(), "CS-SM-ML-KEM-768"),
    CS_SM_ML_KEM_1024(0x1F.toByte(), 0x1C.toByte(), "CS-SM-ML-KEM-1024"),
    CS_CAK_ML_KEM_768(0x21.toByte(), 0x1B.toByte(), "CS-CAK-ML-KEM-768"),
    CS_CAK_ML_KEM_1024(0x22.toByte(), 0x1C.toByte(), "CS-CAK-ML-KEM-1024")
}

/**
 * Post-quantum PIV algorithm identifiers per NIST SP 800-78-5
 * (https://pages.nist.gov/piv-standards/sp800-78/#table-piv-algorithm-identifiers),
 * retaining Yubico 6.0.0-beta.1 vendor extension IDs (0xE2..0xE7) as fallback.
 */
enum class PqcPivAlgorithm(
    override val algId: Byte,
    val legacyAlgId: Byte,
    val cakCipherSuiteId: Byte?,
    val smCipherSuiteId: Byte?,
    override val displayName: String,
    override val jcaSignatureAlgorithm: String?,
    val oid: String,
    val derOid: ByteArray
) : PivAlgorithm {
    ML_DSA_44(
        algId = 0x17.toByte(),
        legacyAlgId = 0xE2.toByte(),
        cakCipherSuiteId = null,
        smCipherSuiteId = null,
        displayName = "ML-DSA-44",
        jcaSignatureAlgorithm = "ML-DSA-44",
        oid = "2.16.840.1.101.3.4.3.17",
        derOid = byteArrayOf(0x06, 0x09, 0x60, 0x86.toByte(), 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11)
    ),
    ML_DSA_65(
        algId = 0x18.toByte(),
        legacyAlgId = 0xE3.toByte(),
        cakCipherSuiteId = null,
        smCipherSuiteId = null,
        displayName = "ML-DSA-65",
        jcaSignatureAlgorithm = "ML-DSA-65",
        oid = "2.16.840.1.101.3.4.3.18",
        derOid = byteArrayOf(0x06, 0x09, 0x60, 0x86.toByte(), 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12)
    ),
    ML_DSA_87(
        algId = 0x19.toByte(),
        legacyAlgId = 0xE4.toByte(),
        cakCipherSuiteId = null,
        smCipherSuiteId = null,
        displayName = "ML-DSA-87",
        jcaSignatureAlgorithm = "ML-DSA-87",
        oid = "2.16.840.1.101.3.4.3.19",
        derOid = byteArrayOf(0x06, 0x09, 0x60, 0x86.toByte(), 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13)
    ),
    ML_KEM_512(
        algId = 0x1A.toByte(),
        legacyAlgId = 0xE5.toByte(),
        cakCipherSuiteId = null,
        smCipherSuiteId = null,
        displayName = "ML-KEM-512",
        jcaSignatureAlgorithm = null,
        oid = "2.16.840.1.101.3.4.4.1",
        derOid = byteArrayOf(0x06, 0x09, 0x60, 0x86.toByte(), 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x01)
    ),
    ML_KEM_768(
        algId = 0x1B.toByte(),
        legacyAlgId = 0xE6.toByte(),
        cakCipherSuiteId = PqcCipherSuite.CS_CAK_ML_KEM_768.suiteId,
        smCipherSuiteId = PqcCipherSuite.CS_SM_ML_KEM_768.suiteId,
        displayName = "ML-KEM-768",
        jcaSignatureAlgorithm = null,
        oid = "2.16.840.1.101.3.4.4.2",
        derOid = byteArrayOf(0x06, 0x09, 0x60, 0x86.toByte(), 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x02)
    ),
    ML_KEM_1024(
        algId = 0x1C.toByte(),
        legacyAlgId = 0xE7.toByte(),
        cakCipherSuiteId = PqcCipherSuite.CS_CAK_ML_KEM_1024.suiteId,
        smCipherSuiteId = PqcCipherSuite.CS_SM_ML_KEM_1024.suiteId,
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

/**
 * Default [PivAlgorithmResolver] supporting RSA, ECDSA (P-256/P-384), ML-DSA, and ML-KEM.
 */
object DefaultPivAlgorithmResolver : PivAlgorithmResolver {

    override fun resolve(publicKey: PublicKey): PivAlgorithm {
        val spkiOid = extractSpkiAlgorithmOid(publicKey.encoded)
        if (spkiOid != null) {
            PqcPivAlgorithm.entries.firstOrNull { it.oid == spkiOid }?.let { return it }
        }

        val alg = publicKey.algorithm.uppercase()
        PqcPivAlgorithm.entries.firstOrNull {
            alg == it.displayName.uppercase() || alg == it.oid
        }?.let { return it }

        return when (publicKey) {
            is RSAPublicKey -> {
                when (publicKey.modulus.bitLength()) {
                    1024 -> ClassicalPivAlgorithm.RSA_1024
                    2048 -> ClassicalPivAlgorithm.RSA_2048
                    3072 -> ClassicalPivAlgorithm.RSA_3072
                    4096 -> ClassicalPivAlgorithm.RSA_4096
                    else -> throw IllegalArgumentException(
                        "Unsupported RSA key size: ${publicKey.modulus.bitLength()}"
                    )
                }
            }
            is ECPublicKey -> {
                when (publicKey.params.curve.field.fieldSize) {
                    256 -> ClassicalPivAlgorithm.ECC_P256
                    384 -> ClassicalPivAlgorithm.ECC_P384
                    else -> throw IllegalArgumentException(
                        "Unsupported EC curve size: ${publicKey.params.curve.field.fieldSize}"
                    )
                }
            }
            else -> throw IllegalArgumentException(
                "Unsupported public key algorithm: ${publicKey.algorithm} (OID: $spkiOid)"
            )
        }
    }

    internal fun extractSpkiAlgorithmOid(spki: ByteArray?): String? {
        if (spki == null || spki.size < 6 || spki[0] != 0x30.toByte()) return null
        val (_, outerContentStart) = readLength(spki, 1) ?: return null
        if (outerContentStart >= spki.size || spki[outerContentStart] != 0x30.toByte()) return null
        val (_, algIdContentStart) = readLength(spki, outerContentStart + 1) ?: return null
        if (algIdContentStart >= spki.size || spki[algIdContentStart] != 0x06.toByte()) return null
        val (oidLen, oidStart) = readLength(spki, algIdContentStart + 1) ?: return null
        if (oidLen <= 0 || oidStart + oidLen > spki.size) return null
        return decodeDerOid(spki, oidStart, oidLen)
    }

    private fun readLength(data: ByteArray, offset: Int): Pair<Int, Int>? {
        if (offset >= data.size) return null
        val first = data[offset].toInt() and 0xFF
        if (first < 0x80) return first to (offset + 1)
        val numBytes = first and 0x7F
        if (numBytes == 0 || numBytes > 4 || offset + 1 + numBytes > data.size) return null
        var len = 0
        for (i in 0 until numBytes) {
            len = (len shl 8) or (data[offset + 1 + i].toInt() and 0xFF)
        }
        return len to (offset + 1 + numBytes)
    }

    private fun decodeDerOid(data: ByteArray, start: Int, length: Int): String {
        val sb = StringBuilder()
        val first = data[start].toInt() and 0xFF
        sb.append(first / 40).append('.').append(first % 40)
        var value = 0L
        for (i in 1 until length) {
            val b = data[start + i].toInt() and 0xFF
            value = (value shl 7) or (b and 0x7F).toLong()
            if ((b and 0x80) == 0) {
                sb.append('.').append(value)
                value = 0L
            }
        }
        return sb.toString()
    }
}
