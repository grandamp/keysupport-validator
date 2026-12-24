package net.keysupport.validator.nfc

import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.util.Arrays
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * Cryptographic primitives for NIST SP 800-73-5 Section 4.1 KEM-based Card Authentication:
 * - SP 800-108 Counter Mode KDF with HMAC-SHA512
 * - SP 800-38B AES-CMAC (128-bit and 256-bit keys)
 * - CHUID GUID (tag 0x34) extraction
 */
object PivCrypto {

    private val LABEL_CAK_V1 = "CAKv1".toByteArray(StandardCharsets.US_ASCII)
    private val LABEL_KC_1_D = "KC_1_D".toByteArray(StandardCharsets.US_ASCII)
    private const val CRYPTOGRAM_LEN = 16

    fun sp800108CounterKdfHmacSha512(
        kIn: ByteArray,
        label: ByteArray,
        context: ByteArray,
        outputBits: Int
    ): ByteArray {
        require(outputBits > 0 && outputBits % 8 == 0) { "outputBits must be a positive multiple of 8" }
        val totalBytes = outputBits / 8
        val out = ByteArray(totalBytes)
        val mac = Mac.getInstance("HmacSHA512")
        mac.init(SecretKeySpec(kIn, "HmacSHA512"))

        var offset = 0
        var counter = 1
        while (offset < totalBytes) {
            mac.reset()
            mac.update(intToBe32(counter))
            mac.update(label)
            mac.update(0x00.toByte())
            mac.update(context)
            mac.update(intToBe32(outputBits))
            val block = mac.doFinal()
            val copyLen = minOf(block.size, totalBytes - offset)
            System.arraycopy(block, 0, out, offset, copyLen)
            Arrays.fill(block, 0.toByte())
            offset += copyLen
            counter++
        }
        return out
    }

    fun aesCmac(key: ByteArray, message: ByteArray): ByteArray {
        require(key.size == 16 || key.size == 24 || key.size == 32) {
            "Invalid AES key length: ${key.size}"
        }
        val cipher = Cipher.getInstance("AES/ECB/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"))

        val l = cipher.doFinal(ByteArray(16))
        val k1 = doubleRb128(l)
        val k2 = doubleRb128(k1)

        val numBlocks = if (message.isEmpty()) 1 else (message.size + 15) / 16
        val lastComplete = message.isNotEmpty() && (message.size % 16 == 0)

        val lastBlock = ByteArray(16)
        val lastStart = (numBlocks - 1) * 16
        val rem = message.size - lastStart
        if (lastComplete) {
            System.arraycopy(message, lastStart, lastBlock, 0, 16)
            xorInPlace(lastBlock, k1)
        } else {
            if (rem > 0) {
                System.arraycopy(message, lastStart, lastBlock, 0, rem)
            }
            lastBlock[rem] = 0x80.toByte()
            xorInPlace(lastBlock, k2)
        }

        var x = ByteArray(16)
        for (i in 0 until numBlocks - 1) {
            val blockOffset = i * 16
            for (j in 0 until 16) {
                x[j] = (x[j].toInt() xor message[blockOffset + j].toInt()).toByte()
            }
            x = cipher.doFinal(x)
        }
        xorInPlace(x, lastBlock)
        val tag = cipher.doFinal(x)

        Arrays.fill(l, 0.toByte())
        Arrays.fill(k1, 0.toByte())
        Arrays.fill(k2, 0.toByte())
        Arrays.fill(lastBlock, 0.toByte())
        return tag
    }

    /**
     * Verifies SP 800-73pt2 Section 4.1.1 Steps H3–H7 for CS-CAK-ML-KEM-768 / CS-CAK-ML-KEM-1024.
     * Zeroizes [sharedSecret] before returning.
     */
    fun verifyKemCakConfirmation(
        guid: ByteArray,
        ct: ByteArray,
        sharedSecret: ByteArray,
        response82: ByteArray,
        isKem1024: Boolean
    ): Boolean {
        val nonceLen = if (isKem1024) 32 else 16
        val keyBits = if (isKem1024) 256 else 128
        if (guid.size != 16 || response82.size != nonceLen + CRYPTOGRAM_LEN) {
            Arrays.fill(sharedSecret, 0.toByte())
            return false
        }

        val nIcc = response82.copyOfRange(0, nonceLen)
        val authCryptogramIcc = response82.copyOfRange(nonceLen, nonceLen + CRYPTOGRAM_LEN)
        val context = guid + nIcc
        val skCfrm = sp800108CounterKdfHmacSha512(sharedSecret, LABEL_CAK_V1, context, keyBits)
        Arrays.fill(sharedSecret, 0.toByte())

        return try {
            val macInput = LABEL_KC_1_D + guid + nIcc + ct
            val expectedCryptogram = aesCmac(skCfrm, macInput)
            MessageDigest.isEqual(authCryptogramIcc, expectedCryptogram)
        } finally {
            Arrays.fill(skCfrm, 0.toByte())
        }
    }

    /**
     * Extracts the 16-byte Card UUID (tag 0x34) from a PIV CHUID (5F C1 02) response.
     */
    fun extractChuidGuid(chuidBytes: ByteArray): ByteArray {
        var idx = 0
        // Optional SW1/SW2 at tail is ignored if caller strips or passes full APDU response
        val end = chuidBytes.size
        // Outer BER-TLV tag 0x53 (Discretionary Data)
        if (idx < end && chuidBytes[idx] == 0x53.toByte()) {
            idx++
            val (_, contentStart) = readBerLength(chuidBytes, idx)
                ?: throw IllegalArgumentException("Malformed CHUID 0x53 length")
            idx = contentStart
        }
        while (idx < end) {
            val tag = chuidBytes[idx++].toInt() and 0xFF
            if (tag == 0x00 || tag == 0xFF) continue
            if (tag == 0x90 && idx == end - 1) break
            val (len, valStart) = readBerLength(chuidBytes, idx)
                ?: break
            if (valStart + len > end) break
            if (tag == 0x34) {
                if (len != 16) {
                    throw IllegalArgumentException("Unexpected CHUID GUID (0x34) length: $len")
                }
                return chuidBytes.copyOfRange(valStart, valStart + 16)
            }
            idx = valStart + len
        }
        throw IllegalArgumentException("CHUID GUID (tag 0x34) not found")
    }

    private fun readBerLength(data: ByteArray, offset: Int): Pair<Int, Int>? {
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

    private fun doubleRb128(input: ByteArray): ByteArray {
        val out = ByteArray(16)
        val msb = (input[0].toInt() and 0x80) != 0
        var carry = 0
        for (i in 15 downTo 0) {
            val b = input[i].toInt() and 0xFF
            out[i] = ((b shl 1) or carry).toByte()
            carry = (b ushr 7) and 1
        }
        if (msb) {
            out[15] = (out[15].toInt() xor 0x87).toByte()
        }
        return out
    }

    private fun xorInPlace(target: ByteArray, mask: ByteArray) {
        for (i in target.indices) {
            target[i] = (target[i].toInt() xor mask[i].toInt()).toByte()
        }
    }

    private fun intToBe32(v: Int): ByteArray = byteArrayOf(
        ((v ushr 24) and 0xFF).toByte(),
        ((v ushr 16) and 0xFF).toByte(),
        ((v ushr 8) and 0xFF).toByte(),
        (v and 0xFF).toByte()
    )
}
