package it.bbshield.antivirus.net

import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL
import java.net.URLEncoder

/** Piccolo client HTTP basato su HttpURLConnection (nessuna libreria esterna). */
object Http {

    private const val UA = "BBShield-Antivirus/1.0 (Android)"

    fun get(url: String, maxBytes: Int = 64 * 1024 * 1024): String {
        val c = open(url)
        try {
            c.requestMethod = "GET"
            return read(c, maxBytes)
        } finally {
            c.disconnect()
        }
    }

    /** Scarica un file binario (es. uno zip) in memoria, fino a [maxBytes]. */
    fun getBytes(url: String, maxBytes: Int): ByteArray = stream(url).use { s ->
        val out = java.io.ByteArrayOutputStream()
        val buf = ByteArray(1 shl 16)
        while (out.size() < maxBytes) {
            val n = s.read(buf)
            if (n < 0) break
            out.write(buf, 0, n)
        }
        out.toByteArray()
    }

    /** Apre un download in streaming (per file grandi). Chi chiama deve chiudere lo stream. */
    fun stream(url: String, headers: Map<String, String> = emptyMap()): java.io.InputStream {
        val c = open(url)
        headers.forEach { (k, v) -> c.setRequestProperty(k, v) }
        c.requestMethod = "GET"
        c.readTimeout = 120_000
        val code = c.responseCode
        if (code !in 200..299) {
            c.disconnect()
            throw HttpError(code, "")
        }
        return object : java.io.FilterInputStream(c.inputStream) {
            override fun close() {
                try { super.close() } finally { c.disconnect() }
            }
        }
    }

    /**
     * Come [stream], ma se la connessione cade a metà (tipico in 4G o con un Wi-Fi debole)
     * si ricollega da solo e riprende dal punto raggiunto, invece di ricominciare o fallire.
     * Se il server non sa riprendere, riscarica dall'inizio scartando la parte già letta.
     */
    fun resumableStream(url: String, headers: Map<String, String> = emptyMap(), maxRetries: Int = 8): java.io.InputStream =
        ResumingStream(url, headers, maxRetries)

    private class ResumingStream(
        private val url: String,
        private val headers: Map<String, String>,
        private val maxRetries: Int,
    ) : java.io.InputStream() {
        private var pos = 0L
        private var retries = 0
        private var cur: java.io.InputStream = stream(url, headers)

        private fun reopen(cause: IOException) {
            if (++retries > maxRetries) throw cause
            try { cur.close() } catch (_: Exception) { }
            Thread.sleep(minOf(30_000L, 2_000L shl (retries - 1)))
            val c = open(url)
            headers.forEach { (k, v) -> c.setRequestProperty(k, v) }
            c.setRequestProperty("Range", "bytes=$pos-")
            c.readTimeout = 120_000
            val code = try { c.responseCode } catch (e: IOException) { c.disconnect(); return reopen(e) }
            val input = when (code) {
                206 -> c.inputStream
                200 -> c.inputStream.also { s ->
                    // Nessuna ripresa possibile: si salta ciò che era già stato letto.
                    var skip = pos
                    val buf = ByteArray(1 shl 16)
                    while (skip > 0) {
                        val n = s.read(buf, 0, minOf(buf.size.toLong(), skip).toInt())
                        if (n < 0) throw IOException("file più corto del previsto")
                        skip -= n
                    }
                }
                else -> { c.disconnect(); throw HttpError(code, "") }
            }
            cur = object : java.io.FilterInputStream(input) {
                override fun close() { try { super.close() } finally { c.disconnect() } }
            }
        }

        override fun read(): Int {
            val b = ByteArray(1)
            return if (read(b, 0, 1) < 0) -1 else b[0].toInt() and 0xff
        }

        override fun read(b: ByteArray, off: Int, len: Int): Int {
            while (true) {
                try {
                    val n = cur.read(b, off, len)
                    if (n > 0) pos += n
                    return n
                } catch (e: IOException) {
                    if (e is HttpError) throw e
                    reopen(e)
                }
            }
        }

        override fun close() = cur.close()
    }

    fun postForm(url: String, form: Map<String, String>, headers: Map<String, String> = emptyMap()): String {
        val c = open(url)
        try {
            c.requestMethod = "POST"
            c.doOutput = true
            c.setRequestProperty("Content-Type", "application/x-www-form-urlencoded")
            headers.forEach { (k, v) -> c.setRequestProperty(k, v) }
            val body = form.entries.joinToString("&") {
                URLEncoder.encode(it.key, "UTF-8") + "=" + URLEncoder.encode(it.value, "UTF-8")
            }
            c.outputStream.use { it.write(body.toByteArray()) }
            return read(c, 32 * 1024 * 1024)
        } finally {
            c.disconnect()
        }
    }

    private fun open(url: String): HttpURLConnection {
        if (!url.startsWith("https://")) throw IOException("Sono ammessi solo indirizzi https://")
        return (URL(url).openConnection() as HttpURLConnection).apply {
            connectTimeout = 20_000
            readTimeout = 60_000
            setRequestProperty("User-Agent", UA)
        }
    }

    private fun read(c: HttpURLConnection, maxBytes: Int): String {
        val code = c.responseCode
        val stream = if (code in 200..299) c.inputStream else c.errorStream
        val bytes = stream?.use { s ->
            val out = java.io.ByteArrayOutputStream()
            val buf = ByteArray(1 shl 16)
            while (out.size() < maxBytes) {
                val n = s.read(buf)
                if (n < 0) break
                out.write(buf, 0, n)
            }
            out.toByteArray()
        } ?: ByteArray(0)
        if (code !in 200..299) throw HttpError(code, String(bytes).take(200))
        return String(bytes, Charsets.UTF_8)
    }

    class HttpError(val code: Int, body: String) : IOException("HTTP $code ${body.trim()}")
}
