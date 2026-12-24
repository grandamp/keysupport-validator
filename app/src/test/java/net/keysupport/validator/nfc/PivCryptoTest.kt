package net.keysupport.validator.nfc

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.charset.StandardCharsets

class PivCryptoTest {

    private fun hex(s: String): ByteArray =
        s.chunked(2).map { it.toInt(16).toByte() }.toByteArray()

    @Test
    fun aesCmac_matchesRfc4493Vectors() {
        val key = hex("2b7e151628aed2a6abf7158809cf4f3c")
        // Example 1: empty message
        assertArrayEquals(
            hex("bb1d6929e95937287fa37d129b756746"),
            PivCrypto.aesCmac(key, ByteArray(0))
        )
        // Example 2: 16 bytes (exact single block)
        assertArrayEquals(
            hex("070a16b46b4d4144f79bdd9dd04a287c"),
            PivCrypto.aesCmac(key, hex("6bc1bee22e409f96e93d7e117393172a"))
        )
        // Example 3: 40 bytes (incomplete final block)
        assertArrayEquals(
            hex("dfa66747de9ae63030ca32611497c827"),
            PivCrypto.aesCmac(
                key,
                hex("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411")
            )
        )
    }

    @Test
    fun verifyKemCakConfirmation_succeedsFor768And1024AndRejectsTampered() {
        val guid = hex("00112233445566778899aabbccddeeff")
        val ct = ByteArray(1088) { (it and 0xFF).toByte() }
        val sharedSecret = ByteArray(32) { (0xA0 + it).toByte() }

        // Simulate card side for CS-CAK-ML-KEM-768 (16-byte nonce, 128-bit AES-CMAC)
        val nIcc768 = ByteArray(16) { (0x10 + it).toByte() }
        val sk768 = PivCrypto.sp800108CounterKdfHmacSha512(
            sharedSecret,
            "CAKv1".toByteArray(StandardCharsets.US_ASCII),
            guid + nIcc768,
            128
        )
        val tag768 = PivCrypto.aesCmac(
            sk768,
            "KC_1_D".toByteArray(StandardCharsets.US_ASCII) + guid + nIcc768 + ct
        )
        assertTrue(
            PivCrypto.verifyKemCakConfirmation(
                guid = guid,
                ct = ct,
                sharedSecret = sharedSecret.copyOf(),
                response82 = nIcc768 + tag768,
                isKem1024 = false
            )
        )
        val tampered = (nIcc768 + tag768).apply { this[size - 1] = (this[size - 1].toInt() xor 0x01).toByte() }
        assertFalse(
            PivCrypto.verifyKemCakConfirmation(
                guid = guid,
                ct = ct,
                sharedSecret = sharedSecret.copyOf(),
                response82 = tampered,
                isKem1024 = false
            )
        )

        // Simulate card side for CS-CAK-ML-KEM-1024 (32-byte nonce, 256-bit AES-CMAC)
        val ct1024 = ByteArray(1568) { (it and 0xFF).toByte() }
        val nIcc1024 = ByteArray(32) { (0x20 + it).toByte() }
        val sk1024 = PivCrypto.sp800108CounterKdfHmacSha512(
            sharedSecret,
            "CAKv1".toByteArray(StandardCharsets.US_ASCII),
            guid + nIcc1024,
            256
        )
        val tag1024 = PivCrypto.aesCmac(
            sk1024,
            "KC_1_D".toByteArray(StandardCharsets.US_ASCII) + guid + nIcc1024 + ct1024
        )
        assertTrue(
            PivCrypto.verifyKemCakConfirmation(
                guid = guid,
                ct = ct1024,
                sharedSecret = sharedSecret.copyOf(),
                response82 = nIcc1024 + tag1024,
                isKem1024 = true
            )
        )
    }

    @Test
    fun extractChuidGuid_parsesTag34From53Template() {
        val guid = hex("84e45f8a85ab452b8d76ed924d9e7351")
        val chuid = byteArrayOf(
            0x53, 0x20,
            0x30, 0x04, 0x01, 0x02, 0x03, 0x04,
            0x34, 0x10
        ) + guid + byteArrayOf(0x35, 0x08, 0x32, 0x30, 0x33, 0x30, 0x30, 0x31, 0x30, 0x31)
        assertArrayEquals(guid, PivCrypto.extractChuidGuid(chuid))
    }
}
