package net.keysupport.validator.nfc

import android.annotation.SuppressLint
import android.nfc.tech.IsoDep
import android.os.Build
import android.util.Log
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.Signature
import java.security.cert.X509Certificate
import java.security.interfaces.ECPublicKey
import java.security.interfaces.RSAPublicKey
import java.util.zip.GZIPInputStream
import javax.crypto.KEM

class PivReader(
    private val isoDep: IsoDep,
    private val algorithmResolver: PivAlgorithmResolver = DefaultPivAlgorithmResolver
) {

    companion object {
        private const val TAG = "PivReader"
        private val PIV_RID_PREFIX = byteArrayOf(
            0xA0.toByte(), 0x00.toByte(), 0x00.toByte(), 0x03.toByte(), 0x08.toByte()
        )
        // Standard 9-byte NIST SP 800-73 PIV AID
        private val PIV_APPLET_AID_9 = byteArrayOf(
            0x00.toByte(), 0xA4.toByte(), 0x04.toByte(), 0x00.toByte(), 0x09.toByte(),
            0xA0.toByte(), 0x00.toByte(), 0x00.toByte(), 0x03.toByte(), 0x08.toByte(),
            0x00.toByte(), 0x00.toByte(), 0x10.toByte(), 0x00.toByte()
        )
        // 11-byte PIV AID (includes PIX version 01 00) as fallback
        private val PIV_APPLET_AID_11 = byteArrayOf(
            0x00.toByte(), 0xA4.toByte(), 0x04.toByte(), 0x00.toByte(), 0x0B.toByte(),
            0xA0.toByte(), 0x00.toByte(), 0x00.toByte(), 0x03.toByte(), 0x08.toByte(),
            0x00.toByte(), 0x00.toByte(), 0x10.toByte(), 0x00.toByte(), 0x01.toByte(),
            0x00.toByte()
        )
        private val GET_DATA_PQC_CARD_AUTH = byteArrayOf(
            0x00.toByte(), 0xCB.toByte(), 0x3F.toByte(), 0xFF.toByte(), 0x05.toByte(),
            0x5C.toByte(), 0x03.toByte(), 0x5F.toByte(), 0xC1.toByte(), 0x27.toByte(),
            0x00.toByte()
        )
        private val GET_DATA_PQC_CARD_AUTH_NO_LE = byteArrayOf(
            0x00.toByte(), 0xCB.toByte(), 0x3F.toByte(), 0xFF.toByte(), 0x05.toByte(),
            0x5C.toByte(), 0x03.toByte(), 0x5F.toByte(), 0xC1.toByte(), 0x27.toByte()
        )
        private val GET_DATA_CARD_AUTH = byteArrayOf(
            0x00.toByte(), 0xCB.toByte(), 0x3F.toByte(), 0xFF.toByte(), 0x05.toByte(),
            0x5C.toByte(), 0x03.toByte(), 0x5F.toByte(), 0xC1.toByte(), 0x01.toByte(),
            0x00.toByte()
        )
        private val GET_DATA_CARD_AUTH_NO_LE = byteArrayOf(
            0x00.toByte(), 0xCB.toByte(), 0x3F.toByte(), 0xFF.toByte(), 0x05.toByte(),
            0x5C.toByte(), 0x03.toByte(), 0x5F.toByte(), 0xC1.toByte(), 0x01.toByte()
        )
        private val GET_DATA_CHUID = byteArrayOf(
            0x00.toByte(), 0xCB.toByte(), 0x3F.toByte(), 0xFF.toByte(), 0x05.toByte(),
            0x5C.toByte(), 0x03.toByte(), 0x5F.toByte(), 0xC1.toByte(), 0x02.toByte(),
            0x00.toByte()
        )
        private const val KEY_REF_CARD_AUTH: Byte = 0x9E.toByte()
        private const val KEY_REF_PQC_CARD_AUTH: Byte = 0x99.toByte()
    }

    private var cardAuthKeyRef: Byte = KEY_REF_CARD_AUTH

    fun readCardAuthCertificate(): ByteArray {
        isoDep.connect()
        try {
            isoDep.timeout = 10000

            if (isPivImplicitlySelected(isoDep.historicalBytes)) {
                Log.d(TAG, "PIV Applet implicitly selected via historical bytes")
            } else {
                var selectResponse = transceive(PIV_APPLET_AID_9)
                if (!isSuccess(selectResponse)) {
                    Log.d(TAG, "9-byte PIV SELECT failed (${toHex(selectResponse)}), trying 11-byte AID")
                    selectResponse = transceive(PIV_APPLET_AID_11)
                    if (!isSuccess(selectResponse)) {
                        throw Exception("Failed to select PIV Applet: ${toHex(selectResponse)}")
                    }
                }
                Log.d(TAG, "PIV Applet selected successfully")
            }

            // Prefer NIST SP 800-73-5 PQC Card Auth container (5F C1 27, keyRef 0x99),
            // falling back to classical/Yubico Beta Card Auth container (5F C1 01, keyRef 0x9E).
            var certResponse = transceive(GET_DATA_PQC_CARD_AUTH)
            if (!isSuccess(certResponse) && !isDataNotFound(certResponse)) {
                certResponse = transceive(GET_DATA_PQC_CARD_AUTH_NO_LE)
            }
            if (isSuccess(certResponse)) {
                cardAuthKeyRef = KEY_REF_PQC_CARD_AUTH
                Log.d(TAG, "Read PQC CardAuth certificate from 5F C1 27 (keyRef=0x99)")
            } else {
                certResponse = transceive(GET_DATA_CARD_AUTH)
                if (!isSuccess(certResponse)) {
                    certResponse = transceive(GET_DATA_CARD_AUTH_NO_LE)
                    if (!isSuccess(certResponse)) {
                        throw Exception("Failed to get CardAuth certificate: ${toHex(certResponse.takeLast(2).toByteArray())}")
                    }
                }
                cardAuthKeyRef = KEY_REF_CARD_AUTH
                Log.d(TAG, "Read CardAuth certificate from 5F C1 01 (keyRef=0x9E)")
            }

            return extractCertDer(certResponse)
        } finally {
            // Keep connection open for PoP if needed, or caller manages it? 
            // Wait, we need to leave isoDep open for performPoP!
            // Let's remove isoDep.close() from here and let the caller manage it, or we reconnect.
            // Wait, we can't reconnect easily without losing applet selection state.
            // I'll comment out close() here, but we should close it in MainActivity.
        }
    }

    private fun isPivImplicitlySelected(historicalBytes: ByteArray?): Boolean {
        if (historicalBytes == null || historicalBytes.isEmpty()) return false
        // ISO 7816-4 category indicator 0x80: COMPACT-TLV data objects
        if (historicalBytes[0] != 0x80.toByte()) return false
        var idx = 1
        while (idx < historicalBytes.size) {
            val tagLen = historicalBytes[idx].toInt() and 0xFF
            val tag = tagLen and 0xF0
            val len = tagLen and 0x0F
            idx++
            if (idx + len > historicalBytes.size) break
            // Tag 0xF_ in COMPACT-TLV: implicitly selected application AID
            if (tag == 0xF0 && len >= PIV_RID_PREFIX.size) {
                var matches = true
                for (i in PIV_RID_PREFIX.indices) {
                    if (historicalBytes[idx + i] != PIV_RID_PREFIX[i]) {
                        matches = false
                        break
                    }
                }
                if (matches) return true
            }
            idx += len
        }
        return false
    }
    
    fun performPoP(cert: X509Certificate): Boolean {
        val pubKey = cert.publicKey
        val pivAlg = algorithmResolver.resolve(pubKey)

        if (pivAlg is PqcPivAlgorithm && (pivAlg == PqcPivAlgorithm.ML_KEM_768 || pivAlg == PqcPivAlgorithm.ML_KEM_1024)) {
            return performKemCakPoP(cert, pivAlg)
        }

        val nonce = ByteArray(64)
        SecureRandom().nextBytes(nonce)
        val algRef: Byte = pivAlg.algId
        val sigAlg: String = pivAlg.jcaSignatureAlgorithm
            ?: throw Exception("Algorithm ${pivAlg.displayName} does not support signing")

        val challengeBlock: ByteArray = when (pivAlg) {
            ClassicalPivAlgorithm.RSA_2048,
            ClassicalPivAlgorithm.RSA_3072,
            ClassicalPivAlgorithm.RSA_4096 -> {
                val bitLen = (pubKey as RSAPublicKey).modulus.bitLength()
                val keyBytes = bitLen / 8
                val hash = MessageDigest.getInstance("SHA-256").digest(nonce)
                val digestInfo = intArrayOf(
                    0x30, 0x31, 0x30, 0x0D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20
                ).map { it.toByte() }.toByteArray() + hash

                ByteArray(keyBytes).apply {
                    this[0] = 0x00
                    this[1] = 0x01
                    for (i in 2 until keyBytes - digestInfo.size - 1) {
                        this[i] = 0xFF.toByte()
                    }
                    this[keyBytes - digestInfo.size - 1] = 0x00
                    System.arraycopy(digestInfo, 0, this, keyBytes - digestInfo.size, digestInfo.size)
                }
            }
            ClassicalPivAlgorithm.ECC_P256 -> MessageDigest.getInstance("SHA-256").digest(nonce)
            ClassicalPivAlgorithm.ECC_P384 -> MessageDigest.getInstance("SHA-384").digest(nonce)
            PqcPivAlgorithm.ML_DSA_44,
            PqcPivAlgorithm.ML_DSA_65,
            PqcPivAlgorithm.ML_DSA_87 -> nonce
            else -> throw Exception("Unsupported key type for PoP: ${pivAlg.displayName}")
        }

        val tlv = ByteArrayOutputStream()
        tlv.write(0x7C)
        val len81 = challengeBlock.size
        val len81Size = if (len81 < 0x80) 1 else if (len81 <= 0xFF) 2 else 3
        val totalLen = 1 + len81Size + len81 + 2
        writeTlvLength(tlv, totalLen)
        
        tlv.write(0x81)
        writeTlvLength(tlv, len81)
        tlv.write(challengeBlock)
        
        tlv.write(0x82)
        tlv.write(0x00)
        
        val payload = tlv.toByteArray()
        
        var resp = sendGeneralAuthenticate(algRef, cardAuthKeyRef, payload)
        if (!isSuccess(resp) && pivAlg is PqcPivAlgorithm) {
            Log.d(TAG, "NIST PQC algId 0x${String.format("%02X", algRef)} failed (${toHex(resp.takeLast(2).toByteArray())}), retrying Yubico Beta 0x${String.format("%02X", pivAlg.legacyAlgId)}")
            resp = sendGeneralAuthenticate(pivAlg.legacyAlgId, KEY_REF_CARD_AUTH, payload)
        }
        if (!isSuccess(resp)) {
            throw Exception("GENERAL AUTHENTICATE failed: ${toHex(resp.takeLast(2).toByteArray())}")
        }
        
        val sigBytes = extractSignatureFrom7C(resp)
        
        val sig = try {
            Signature.getInstance(sigAlg)
        } catch (e: java.security.NoSuchAlgorithmException) {
            if (sigAlg.startsWith("ML-DSA")) Signature.getInstance("ML-DSA") else throw e
        }
        sig.initVerify(pubKey)
        sig.update(nonce)
        return sig.verify(sigBytes)
    }

    @SuppressLint("NewApi")
    private fun performKemCakPoP(cert: X509Certificate, pivAlg: PqcPivAlgorithm): Boolean {
        if (Build.VERSION.SDK_INT < 36) {
            throw Exception("ML-KEM Card Authentication requires Android 16+ (API 36+)")
        }
        val suiteId = pivAlg.cakCipherSuiteId
            ?: throw Exception("No CAK cipher suite for ${pivAlg.displayName}")

        val chuidResp = transceive(GET_DATA_CHUID)
        if (!isSuccess(chuidResp)) {
            throw Exception("Failed to read CHUID for GUID: ${toHex(chuidResp.takeLast(2).toByteArray())}")
        }
        val guid = PivCrypto.extractChuidGuid(chuidResp)

        val kem = KEM.getInstance(pivAlg.displayName)
        val encap = kem.newEncapsulator(cert.publicKey).encapsulate()
        val ct = encap.encapsulation()
        val sharedSecret = encap.key().encoded
            ?: throw Exception("KEM shared secret encoding unavailable")

        // SP 800-73pt2 Section 4.1.8: 7C { 82 00 81 <len> <ct> }
        val tlv = ByteArrayOutputStream()
        tlv.write(0x7C)
        val len81 = ct.size
        val len81Size = if (len81 < 0x80) 1 else if (len81 <= 0xFF) 2 else 3
        val totalLen = 2 + 1 + len81Size + len81
        writeTlvLength(tlv, totalLen)
        tlv.write(0x82)
        tlv.write(0x00)
        tlv.write(0x81)
        writeTlvLength(tlv, len81)
        tlv.write(ct)

        val resp = sendGeneralAuthenticate(suiteId, cardAuthKeyRef, tlv.toByteArray())
        if (!isSuccess(resp)) {
            java.util.Arrays.fill(sharedSecret, 0.toByte())
            throw Exception("KEM GENERAL AUTHENTICATE failed: ${toHex(resp.takeLast(2).toByteArray())}")
        }
        val response82 = extractSignatureFrom7C(resp)
        return PivCrypto.verifyKemCakConfirmation(
            guid = guid,
            ct = ct,
            sharedSecret = sharedSecret,
            response82 = response82,
            isKem1024 = (pivAlg == PqcPivAlgorithm.ML_KEM_1024)
        )
    }

    private fun sendGeneralAuthenticate(algRef: Byte, keyRef: Byte, payload: ByteArray): ByteArray {
        if (payload.size <= 250) {
            val cmd = ByteArrayOutputStream()
            cmd.write(byteArrayOf(0x00, 0x87.toByte(), algRef, keyRef, payload.size.toByte()))
            cmd.write(payload)
            cmd.write(0x00)
            return transceive(cmd.toByteArray())
        } else if (isoDep.isExtendedLengthApduSupported) {
            val cmd = ByteArrayOutputStream()
            cmd.write(byteArrayOf(0x00, 0x87.toByte(), algRef, keyRef, 0x00))
            cmd.write((payload.size shr 8) and 0xFF)
            cmd.write(payload.size and 0xFF)
            cmd.write(payload)
            cmd.write(0x00)
            cmd.write(0x00)
            return transceive(cmd.toByteArray())
        } else {
            var offset = 0
            var resp = ByteArray(0)
            while (offset < payload.size) {
                val isLast = (payload.size - offset) <= 250
                val chunkLen = if (isLast) payload.size - offset else 250
                val cla = if (isLast) 0x00.toByte() else 0x10.toByte()
                
                val cmd = ByteArrayOutputStream()
                cmd.write(byteArrayOf(cla, 0x87.toByte(), algRef, keyRef, chunkLen.toByte()))
                cmd.write(payload, offset, chunkLen)
                if (isLast) cmd.write(0x00)
                
                resp = transceive(cmd.toByteArray())
                if (!isSuccess(resp) && !isLast) {
                    throw Exception("Chaining failed: ${toHex(resp)}")
                }
                offset += chunkLen
            }
            return resp
        }
    }

    private fun extractSignatureFrom7C(response: ByteArray): ByteArray {
        var offset = 0
        if (response[offset] != 0x7C.toByte()) throw Exception("Expected Tag 7C in Auth response")
        offset++
        offset += getTlvLengthSize(response, offset)
        
        if (response[offset] != 0x82.toByte()) throw Exception("Expected Tag 82 in Auth response")
        offset++
        
        val sigLen = getTlvLength(response, offset)
        val lenSize = getTlvLengthSize(response, offset)
        offset += lenSize
        
        return response.copyOfRange(offset, offset + sigLen)
    }

    private fun writeTlvLength(out: ByteArrayOutputStream, length: Int) {
        if (length < 0x80) {
            out.write(length)
        } else if (length <= 0xFF) {
            out.write(0x81)
            out.write(length)
        } else if (length <= 0xFFFF) {
            out.write(0x82)
            out.write(length shr 8)
            out.write(length and 0xFF)
        } else {
            throw IllegalArgumentException("Length too large")
        }
    }

    private fun transceive(command: ByteArray): ByteArray {
        var response = isoDep.transceive(command)
        Log.d(TAG, "Command: ${toHex(command)}")
        Log.d(TAG, "Response: ${toHex(response)}")
        
        val result = ByteArrayOutputStream()
        
        while (true) {
            val sw1 = response[response.size - 2].toInt() and 0xFF
            val sw2 = response[response.size - 1].toInt() and 0xFF

            if (sw1 == 0x61) {
                result.write(response, 0, response.size - 2)
                val getResponseCmd = byteArrayOf(0x00.toByte(), 0xC0.toByte(), 0x00.toByte(), 0x00.toByte(), sw2.toByte())
                response = isoDep.transceive(getResponseCmd)
            } else if (sw1 == 0x6C) {
                val reissueCmd = command.copyOf(command.size + 1)
                reissueCmd[reissueCmd.size - 1] = sw2.toByte()
                response = isoDep.transceive(reissueCmd)
            } else {
                if (response.size >= 2) {
                    result.write(response, 0, response.size - 2)
                    result.write(response, response.size - 2, 2)
                } else {
                    result.write(response)
                }
                break
            }
        }
        return result.toByteArray()
    }

    private fun isDataNotFound(response: ByteArray): Boolean {
        if (response.size < 2) return false
        return response[response.size - 2] == 0x6A.toByte() &&
            response[response.size - 1] == 0x82.toByte()
    }

    private fun isSuccess(response: ByteArray): Boolean {
        if (response.size < 2) return false
        val sw1 = response[response.size - 2].toInt() and 0xFF
        val sw2 = response[response.size - 1].toInt() and 0xFF
        return sw1 == 0x90 && sw2 == 0x00
    }

    private fun extractCertDer(response: ByteArray): ByteArray {
        var offset = 0
        if (response[offset] != 0x53.toByte()) throw Exception("Expected Tag 53, got ${toHex(byteArrayOf(response[offset]))}")
        offset++
        offset += getTlvLengthSize(response, offset)

        if (response[offset] != 0x70.toByte()) {
             var found70 = false
             while (offset < response.size - 4) {
                 if (response[offset] == 0x70.toByte()) {
                     found70 = true
                     break
                 }
                 val tag = response[offset]
                 offset++
                 val len = getTlvLength(response, offset)
                 val lenSize = getTlvLengthSize(response, offset)
                 offset += lenSize + len
             }
             if (!found70) {
                 throw Exception("Expected Tag 70 not found in payload")
             }
        }
        offset++
        
        val certLength = getTlvLength(response, offset)
        val lenSize = getTlvLengthSize(response, offset)
        offset += lenSize
        
        val certBytes = response.copyOfRange(offset, offset + certLength)
        
        if (certBytes.size > 2 && certBytes[0] == 0x1F.toByte() && certBytes[1] == 0x8B.toByte()) {
            val gis = GZIPInputStream(ByteArrayInputStream(certBytes))
            val decompressed = gis.readBytes()
            gis.close()
            return decompressed
        }
        
        if (certBytes.size > 0 && certBytes[0] != 0x30.toByte()) {
            throw Exception("Expected X.509 DER Sequence (0x30) or Gzip (0x1F) but got ${toHex(byteArrayOf(certBytes[0]))}")
        }
        
        return certBytes
    }

    private fun getTlvLength(data: ByteArray, offset: Int): Int {
        val lenByte = data[offset].toInt() and 0xFF
        if (lenByte < 0x80) return lenByte
        val numBytes = lenByte and 0x7F
        var length = 0
        for (i in 1..numBytes) {
            length = (length shl 8) or (data[offset + i].toInt() and 0xFF)
        }
        return length
    }

    private fun getTlvLengthSize(data: ByteArray, offset: Int): Int {
        val lenByte = data[offset].toInt() and 0xFF
        if (lenByte < 0x80) return 1
        return 1 + (lenByte and 0x7F)
    }

    private fun toHex(bytes: ByteArray): String {
        return bytes.joinToString("") { "%02X".format(it) }
    }
}
