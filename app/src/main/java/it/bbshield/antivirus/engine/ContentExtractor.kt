package it.bbshield.antivirus.engine

import java.io.ByteArrayInputStream
import java.io.File
import java.io.InputStream
import java.util.zip.ZipFile
import java.util.zip.ZipInputStream

/**
 * Estrae i contenuti da analizzare. Un APK è uno ZIP compresso: cercare stringhe
 * nel file grezzo non funziona, quindi si decomprimono le voci interessanti
 * (classes.dex, manifest, librerie native, asset) e si analizzano una per volta.
 * Gli APK/JAR annidati (tipici dei "dropper") vengono aperti di un livello.
 */
object ContentExtractor {

    const val MAX_ENTRY_BYTES = 24 * 1024 * 1024
    const val MAX_TOTAL_BYTES = 128L * 1024 * 1024

    /** Le librerie native enormi (motori di gioco, Flutter, ecc.) non contengono ciò che le regole cercano. */
    const val MAX_NATIVE_LIB_BYTES = 8L * 1024 * 1024

    /** Estensioni multimediali che non contengono codice: saltate per velocità. */
    private val SKIP_EXT = setOf(
        "png", "jpg", "jpeg", "webp", "gif", "bmp", "ico", "svg",
        "mp3", "ogg", "wav", "m4a", "aac", "flac", "mp4", "webm", "mkv",
        "ttf", "otf", "woff", "woff2", "9.png",
        "avif", "heic", "heif", "3gp", "opus", "mov", "avi", "m4v", "mid", "midi", "wma",
        // Modelli di intelligenza artificiale: grandi e senza codice da cercare.
        "tflite", "onnx", "ort",
    )

    private val NESTED_EXT = setOf("apk", "jar", "zip", "xapk", "apks")

    fun isZip(file: File): Boolean = try {
        file.inputStream().use { s ->
            val h = ByteArray(4)
            s.read(h) == 4 && h[0] == 'P'.code.toByte() && h[1] == 'K'.code.toByte() &&
                h[2].toInt() == 3 && h[3].toInt() == 4
        }
    } catch (e: Exception) {
        false
    }

    fun blocks(file: File): Sequence<ContentBlock> = sequence {
        if (isZip(file)) {
            var total = 0L
            val zf = try { ZipFile(file) } catch (e: Exception) { null }
            if (zf == null) {
                yield(ContentBlock(file.name, file.inputStream().readCapped(MAX_ENTRY_BYTES, file.length())))
                return@sequence
            }
            zf.use { zip ->
                val entries = zip.entries().toList()
                    .filter { !it.isDirectory && !skip(it.name) && !(it.name.endsWith(".so") && it.size > MAX_NATIVE_LIB_BYTES) }
                    .sortedBy { priority(it.name) }
                for (e in entries) {
                    if (total >= MAX_TOTAL_BYTES) break
                    val bytes = try {
                        // Dimensione nota dall'indice dello ZIP: si alloca una volta sola la memoria giusta.
                        zip.getInputStream(e).readCapped(MAX_ENTRY_BYTES, e.size)
                    } catch (ex: Exception) {
                        continue
                    }
                    total += bytes.size
                    yield(ContentBlock(e.name, bytes))
                    if (isNested(e.name, bytes)) {
                        yieldAll(nestedBlocks(e.name, bytes))
                    }
                }
            }
        } else {
            yield(ContentBlock(file.name, file.inputStream().readCapped(MAX_ENTRY_BYTES, file.length())))
        }
    }

    private fun nestedBlocks(parent: String, data: ByteArray): Sequence<ContentBlock> = sequence {
        try {
            ZipInputStream(ByteArrayInputStream(data)).use { zin ->
                while (true) {
                    val e = zin.nextEntry ?: break
                    if (e.isDirectory || skip(e.name)) continue
                    if (e.size > MAX_NATIVE_LIB_BYTES && e.name.endsWith(".so")) continue
                    yield(ContentBlock("$parent!/${e.name}", zin.readCapped(MAX_ENTRY_BYTES)))
                }
            }
        } catch (e: Exception) {
            // ZIP annidato corrotto o cifrato: lo si ignora, il blocco grezzo è già stato analizzato.
        }
    }

    private fun ext(name: String) = name.substringAfterLast('/').substringAfterLast('.', "").lowercase()

    private fun skip(name: String) = ext(name) in SKIP_EXT || name.startsWith("META-INF/") && name.endsWith(".MF")

    private fun isNested(name: String, bytes: ByteArray) =
        ext(name) in NESTED_EXT || (bytes.size > 4 && bytes[0] == 'P'.code.toByte() && bytes[1] == 'K'.code.toByte() && bytes[2].toInt() == 3 && bytes[3].toInt() == 4)

    private fun priority(name: String) = when {
        name.endsWith(".dex") -> 0
        name == "AndroidManifest.xml" -> 1
        name.endsWith(".so") -> 2
        name.startsWith("assets/") -> 3
        else -> 4
    }

    fun InputStream.readCapped(max: Int, knownSize: Long = -1): ByteArray {
        use { s ->
            if (knownSize in 0..max.toLong()) {
                val out = ByteArray(knownSize.toInt())
                var off = 0
                while (off < out.size) {
                    val n = s.read(out, off, out.size - off)
                    if (n < 0) return out.copyOf(off)
                    off += n
                }
                return out
            }
            val out = java.io.ByteArrayOutputStream()
            val buf = ByteArray(1 shl 16)
            var total = 0
            while (total < max) {
                val n = s.read(buf, 0, minOf(buf.size, max - total))
                if (n < 0) break
                out.write(buf, 0, n)
                total += n
            }
            return out.toByteArray()
        }
    }

    // Variante per ZipInputStream: non va chiuso a ogni voce.
    private fun ZipInputStream.readCapped(max: Int): ByteArray {
        val out = java.io.ByteArrayOutputStream()
        val buf = ByteArray(1 shl 16)
        var total = 0
        while (total < max) {
            val n = read(buf, 0, minOf(buf.size, max - total))
            if (n < 0) break
            out.write(buf, 0, n)
            total += n
        }
        return out.toByteArray()
    }
}
