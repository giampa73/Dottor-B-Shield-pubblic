package it.bbshield.antivirus.engine

import java.io.File
import java.io.InputStream
import java.security.MessageDigest

object Hashing {

    data class Digests(val sha256: String, val md5: String, val size: Long)

    /** Calcola SHA-256 e MD5 in una sola lettura del flusso (MD5 serve per le firme ClamAV .hdb). */
    /** withMd5 = false quando nessuna firma usa MD5: si risparmia circa un terzo del calcolo. */
    fun digest(input: InputStream, withMd5: Boolean = true): Digests {
        val sha = MessageDigest.getInstance("SHA-256")
        val md5 = if (withMd5) MessageDigest.getInstance("MD5") else null
        val buf = ByteArray(1 shl 16)
        var total = 0L
        input.use { stream ->
            while (true) {
                val n = stream.read(buf)
                if (n < 0) break
                sha.update(buf, 0, n)
                md5?.update(buf, 0, n)
                total += n
            }
        }
        return Digests(sha.digest().toHex(), md5?.digest()?.toHex() ?: "", total)
    }

    fun digest(file: File, withMd5: Boolean = true): Digests = digest(file.inputStream(), withMd5)

    fun md5Hex(bytes: ByteArray): String = MessageDigest.getInstance("MD5").digest(bytes).toHex()

    fun sha1Hex(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-1").digest(bytes).toHex().uppercase()

    private val HEX = "0123456789abcdef".toCharArray()

    fun ByteArray.toHex(): String {
        val out = CharArray(size * 2)
        for (i in indices) {
            val v = this[i].toInt() and 0xff
            out[i * 2] = HEX[v ushr 4]
            out[i * 2 + 1] = HEX[v and 0x0f]
        }
        return String(out)
    }

    private val HEX_RE = Regex("^[0-9a-fA-F]+$")

    fun isSha256(s: String) = s.length == 64 && HEX_RE.matches(s)
    fun isMd5(s: String) = s.length == 32 && HEX_RE.matches(s)
}
