package it.bbshield.antivirus.engine.links

import java.io.DataOutputStream
import java.io.File
import java.io.RandomAccessFile
import java.nio.ByteBuffer
import java.nio.channels.FileChannel

/**
 * Insieme di impronte a 64 bit salvato come file ordinato: si cerca con una ricerca binaria
 * direttamente sul file mappato in memoria, quindi 400.000 domini occupano circa 3 MB e
 * non vanno caricati nella RAM dell'app.
 */
class HashSetFile private constructor(private val buf: ByteBuffer?, val size: Int) {

    fun contains(h: Long): Boolean {
        val b = buf ?: return false
        var lo = 0
        var hi = size - 1
        while (lo <= hi) {
            val mid = (lo + hi) ushr 1
            val v = b.getLong(HEADER + mid * 8)
            when {
                v < h -> lo = mid + 1
                v > h -> hi = mid - 1
                else -> return true
            }
        }
        return false
    }

    companion object {
        private const val MAGIC = 0x44424C31 // "DBL1"
        private const val HEADER = 8

        val EMPTY = HashSetFile(null, 0)

        fun open(f: File): HashSetFile {
            if (!f.isFile || f.length() < HEADER) return EMPTY
            RandomAccessFile(f, "r").use { raf ->
                val map = raf.channel.map(FileChannel.MapMode.READ_ONLY, 0, raf.length())
                if (map.getInt(0) != MAGIC) return EMPTY
                val n = map.getInt(4)
                if (HEADER + n.toLong() * 8 > raf.length()) return EMPTY
                return HashSetFile(map, n)
            }
        }

        /** Ordina, elimina i doppioni e scrive il file in modo atomico. */
        fun write(f: File, hashes: LongArray, count: Int = hashes.size) {
            val a = hashes.copyOf(count)
            a.sort()
            var n = 0
            for (i in a.indices) if (i == 0 || a[i] != a[i - 1]) a[n++] = a[i]
            val tmp = File(f.path + ".tmp")
            DataOutputStream(tmp.outputStream().buffered(1 shl 16)).use { out ->
                out.writeInt(MAGIC)
                out.writeInt(n)
                for (i in 0 until n) out.writeLong(a[i])
            }
            if (!tmp.renameTo(f)) { f.delete(); tmp.renameTo(f) }
        }

        /** Legge tutte le impronte di un file (per unire elenchi). */
        fun readAll(f: File): LongArray {
            val s = open(f)
            val b = s.buf ?: return LongArray(0)
            return LongArray(s.size) { b.getLong(HEADER + it * 8) }
        }
    }
}

/** Raccoglie impronte in un array che cresce, senza creare un oggetto per ciascuna. */
class LongList(initial: Int = 1024) {
    var data = LongArray(initial); private set
    var size = 0; private set
    fun add(v: Long) {
        if (size == data.size) data = data.copyOf(data.size * 2)
        data[size++] = v
    }
}
