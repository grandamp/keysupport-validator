package net.keysupport.validator.nfc

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.KeyPairGenerator
import java.security.PublicKey
import java.security.spec.ECGenParameterSpec

class PivAlgorithmTest {

    private fun fakePublicKey(alg: String, spki: ByteArray?): PublicKey = object : PublicKey {
        override fun getAlgorithm(): String = alg
        override fun getFormat(): String = "X.509"
        override fun getEncoded(): ByteArray? = spki
    }

    private fun wrapSpki(derOid: ByteArray): ByteArray {
        val algIdSeq = byteArrayOf(0x30, derOid.size.toByte()) + derOid
        val bitString = byteArrayOf(0x03, 0x02, 0x00, 0x01)
        val inner = algIdSeq + bitString
        return byteArrayOf(0x30, inner.size.toByte()) + inner
    }

    @Test
    fun pqcAlgorithms_haveExpectedIdsAndOids() {
        assertEquals(0x17.toByte(), PqcPivAlgorithm.ML_DSA_44.algId)
        assertEquals(0xE2.toByte(), PqcPivAlgorithm.ML_DSA_44.legacyAlgId)
        assertEquals("2.16.840.1.101.3.4.3.17", PqcPivAlgorithm.ML_DSA_44.oid)
        assertEquals("ML-DSA-44", PqcPivAlgorithm.ML_DSA_44.jcaSignatureAlgorithm)
        assertTrue(PqcPivAlgorithm.ML_DSA_44.isPostQuantum)

        assertEquals(0x18.toByte(), PqcPivAlgorithm.ML_DSA_65.algId)
        assertEquals(0xE3.toByte(), PqcPivAlgorithm.ML_DSA_65.legacyAlgId)
        assertEquals("2.16.840.1.101.3.4.3.18", PqcPivAlgorithm.ML_DSA_65.oid)

        assertEquals(0x19.toByte(), PqcPivAlgorithm.ML_DSA_87.algId)
        assertEquals(0xE4.toByte(), PqcPivAlgorithm.ML_DSA_87.legacyAlgId)
        assertEquals("2.16.840.1.101.3.4.3.19", PqcPivAlgorithm.ML_DSA_87.oid)

        assertEquals(0x1A.toByte(), PqcPivAlgorithm.ML_KEM_512.algId)
        assertEquals(0xE5.toByte(), PqcPivAlgorithm.ML_KEM_512.legacyAlgId)
        assertEquals("2.16.840.1.101.3.4.4.1", PqcPivAlgorithm.ML_KEM_512.oid)
        assertNull(PqcPivAlgorithm.ML_KEM_512.jcaSignatureAlgorithm)
        assertNull(PqcPivAlgorithm.ML_KEM_512.cakCipherSuiteId)

        assertEquals(0x1B.toByte(), PqcPivAlgorithm.ML_KEM_768.algId)
        assertEquals(0xE6.toByte(), PqcPivAlgorithm.ML_KEM_768.legacyAlgId)
        assertEquals(0x21.toByte(), PqcPivAlgorithm.ML_KEM_768.cakCipherSuiteId)
        assertEquals("2.16.840.1.101.3.4.4.2", PqcPivAlgorithm.ML_KEM_768.oid)
        assertNull(PqcPivAlgorithm.ML_KEM_768.jcaSignatureAlgorithm)

        assertEquals(0x1C.toByte(), PqcPivAlgorithm.ML_KEM_1024.algId)
        assertEquals(0xE7.toByte(), PqcPivAlgorithm.ML_KEM_1024.legacyAlgId)
        assertEquals(0x22.toByte(), PqcPivAlgorithm.ML_KEM_1024.cakCipherSuiteId)
        assertEquals("2.16.840.1.101.3.4.4.3", PqcPivAlgorithm.ML_KEM_1024.oid)
        assertNull(PqcPivAlgorithm.ML_KEM_1024.jcaSignatureAlgorithm)
    }

    @Test
    fun classicalAndSymmetricAlgorithms_haveExpectedMetadata() {
        assertEquals(0x07.toByte(), ClassicalPivAlgorithm.RSA_2048.algId)
        assertEquals(0x11.toByte(), ClassicalPivAlgorithm.ECC_P256.algId)
        assertEquals(0x14.toByte(), ClassicalPivAlgorithm.ECC_P384.algId)
        assertFalse(ClassicalPivAlgorithm.ECC_P256.isPostQuantum)

        assertEquals(0x0C.toByte(), SymmetricPivAlgorithm.AES_256.algId)
        assertEquals(32, SymmetricPivAlgorithm.AES_256.keyLengthBytes)
        assertEquals(16, SymmetricPivAlgorithm.AES_256.challengeLengthBytes)
        assertNull(SymmetricPivAlgorithm.AES_256.jcaSignatureAlgorithm)
        assertFalse(SymmetricPivAlgorithm.AES_256.isPostQuantum)
    }

    @Test
    fun resolve_rsaAndEcKeys() {
        val rsaGen = KeyPairGenerator.getInstance("RSA")
        rsaGen.initialize(2048)
        assertEquals(
            ClassicalPivAlgorithm.RSA_2048,
            DefaultPivAlgorithmResolver.resolve(rsaGen.generateKeyPair().public)
        )

        val ecGen = KeyPairGenerator.getInstance("EC")
        ecGen.initialize(ECGenParameterSpec("secp256r1"))
        assertEquals(
            ClassicalPivAlgorithm.ECC_P256,
            DefaultPivAlgorithmResolver.resolve(ecGen.generateKeyPair().public)
        )

        ecGen.initialize(ECGenParameterSpec("secp384r1"))
        assertEquals(
            ClassicalPivAlgorithm.ECC_P384,
            DefaultPivAlgorithmResolver.resolve(ecGen.generateKeyPair().public)
        )
    }

    @Test
    fun resolve_mlDsaKeys_bySpkiOidAndAlgorithmName() {
        for (alg in listOf(
            PqcPivAlgorithm.ML_DSA_44,
            PqcPivAlgorithm.ML_DSA_65,
            PqcPivAlgorithm.ML_DSA_87
        )) {
            val spki = wrapSpki(alg.derOid)
            assertEquals(alg.oid, DefaultPivAlgorithmResolver.extractSpkiAlgorithmOid(spki))
            assertEquals(alg, DefaultPivAlgorithmResolver.resolve(fakePublicKey("ML-DSA", spki)))
            assertEquals(alg, DefaultPivAlgorithmResolver.resolve(fakePublicKey(alg.displayName, null)))
            assertEquals(alg, DefaultPivAlgorithmResolver.resolve(fakePublicKey(alg.oid, null)))
        }
    }

    @Test
    fun resolve_unsupportedKey_throws() {
        assertThrows(IllegalArgumentException::class.java) {
            DefaultPivAlgorithmResolver.resolve(fakePublicKey("Ed25519", null))
        }
        assertNull(DefaultPivAlgorithmResolver.extractSpkiAlgorithmOid(null))
        assertNull(DefaultPivAlgorithmResolver.extractSpkiAlgorithmOid(byteArrayOf(0x30, 0x00)))
        assertArrayEquals(
            byteArrayOf(0x06, 0x09, 0x60, 0x86.toByte(), 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11),
            PqcPivAlgorithm.ML_DSA_44.derOid
        )
    }
}
