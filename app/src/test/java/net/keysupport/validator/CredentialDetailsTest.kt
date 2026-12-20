package net.keysupport.validator

import net.keysupport.validator.nfc.PqcPivAlgorithm
import org.junit.Assert.assertEquals
import org.junit.Test
import java.security.KeyPairGenerator
import java.security.PublicKey
import java.security.spec.ECGenParameterSpec

class CredentialDetailsTest {

    private fun fakePqcKey(algName: String, derOid: ByteArray): PublicKey {
        // Minimal SubjectPublicKeyInfo: SEQUENCE { SEQUENCE { OID }, BIT STRING { 0x00, 0x01 } }
        val algSeq = byteArrayOf(0x30, derOid.size.toByte()) + derOid
        val bitStr = byteArrayOf(0x03, 0x02, 0x00, 0x01)
        val spki = byteArrayOf(0x30, (algSeq.size + bitStr.size).toByte()) + algSeq + bitStr
        return object : PublicKey {
            override fun getAlgorithm() = algName
            override fun getFormat() = "X.509"
            override fun getEncoded() = spki
        }
    }

    @Test
    fun describesRsaBitLength() {
        val kpg = KeyPairGenerator.getInstance("RSA")
        kpg.initialize(2048)
        assertEquals("RSA 2048", CredentialDetails.describePublicKey(kpg.generateKeyPair().public))
    }

    @Test
    fun describesEcCurve() {
        val kpg = KeyPairGenerator.getInstance("EC")
        kpg.initialize(ECGenParameterSpec("secp256r1"))
        assertEquals("ECC P-256", CredentialDetails.describePublicKey(kpg.generateKeyPair().public))
        kpg.initialize(ECGenParameterSpec("secp384r1"))
        assertEquals("ECC P-384", CredentialDetails.describePublicKey(kpg.generateKeyPair().public))
    }

    @Test
    fun describesMlDsaParameterSetFromGenericAlgorithmName() {
        assertEquals("ML-DSA-44", CredentialDetails.describePublicKey(fakePqcKey("ML-DSA", PqcPivAlgorithm.ML_DSA_44.derOid)))
        assertEquals("ML-DSA-65", CredentialDetails.describePublicKey(fakePqcKey("ML-DSA", PqcPivAlgorithm.ML_DSA_65.derOid)))
        assertEquals("ML-DSA-87", CredentialDetails.describePublicKey(fakePqcKey("ML-DSA", PqcPivAlgorithm.ML_DSA_87.derOid)))
    }
}
