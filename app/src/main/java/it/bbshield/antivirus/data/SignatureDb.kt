package it.bbshield.antivirus.data

import android.content.ContentValues
import android.content.Context
import android.database.sqlite.SQLiteDatabase
import android.database.sqlite.SQLiteOpenHelper
import it.bbshield.antivirus.engine.HashHit
import it.bbshield.antivirus.engine.HashLookup

/** Una firma hash: tipo "sha256" o "md5" (MD5 serve per i database hash di ClamAV). */
data class HashRecord(val hash: String, val type: String, val name: String, val source: String)

/** Minaccia salvata dall'ultima scansione, mostrata nella schermata principale. */
data class ThreatRow(
    val id: Long,
    val time: Long,
    val kind: String,          // "app" oppure "file"
    val title: String,
    val location: String,      // package name o percorso
    val sha256: String,
    val engine: String,
    val name: String,
    val description: String,
    val source: String,
    val severity: String,
)

class SignatureDb private constructor(ctx: Context) :
    SQLiteOpenHelper(ctx.applicationContext, "bbshield.db", null, 2), HashLookup {

    init {
        // Letture in parallelo (i thread della scansione e la schermata) senza bloccarsi a vicenda.
        setWriteAheadLoggingEnabled(true)
    }

    override fun onCreate(db: SQLiteDatabase) {
        db.execSQL("CREATE TABLE hashes(hash TEXT PRIMARY KEY, type TEXT NOT NULL, name TEXT, source TEXT, added INTEGER)")
        db.execSQL(CACHE_TABLE)
        db.execSQL("CREATE TABLE allowlist(sha256 TEXT PRIMARY KEY, label TEXT, added INTEGER)")
        db.execSQL(
            "CREATE TABLE threats(id INTEGER PRIMARY KEY AUTOINCREMENT, time INTEGER, kind TEXT, title TEXT, " +
                "location TEXT, sha256 TEXT, engine TEXT, name TEXT, description TEXT, source TEXT, severity TEXT)"
        )
        db.execSQL(
            "CREATE TABLE history(id INTEGER PRIMARY KEY AUTOINCREMENT, time INTEGER, kind TEXT, " +
                "scanned INTEGER, threats INTEGER, duration INTEGER)"
        )
    }

    override fun onUpgrade(db: SQLiteDatabase, oldVersion: Int, newVersion: Int) {
        if (oldVersion < 2) db.execSQL(CACHE_TABLE)
    }

    // ---------------------------------------------------------------- firme hash

    /** Inserisce le firme ignorando i duplicati; restituisce quante sono nuove. */
    fun insertHashes(records: List<HashRecord>): Int {
        if (records.isEmpty()) return 0
        val db = writableDatabase
        var added = 0
        val now = System.currentTimeMillis()
        db.beginTransaction()
        try {
            val st = db.compileStatement("INSERT OR IGNORE INTO hashes(hash, type, name, source, added) VALUES (?,?,?,?,?)")
            for (r in records) {
                st.bindString(1, r.hash.lowercase())
                st.bindString(2, r.type)
                st.bindString(3, r.name)
                st.bindString(4, r.source)
                st.bindLong(5, now)
                if (st.executeInsert() != -1L) added++
                st.clearBindings()
            }
            db.setTransactionSuccessful()
        } finally {
            db.endTransaction()
        }
        return added
    }

    fun deleteHashesFrom(source: String): Int = writableDatabase.delete("hashes", "source = ?", arrayOf(source))

    /** Quanti hash arrivano da ciascuna fonte. */
    fun hashSources(): List<Pair<String, Long>> {
        val out = ArrayList<Pair<String, Long>>()
        readableDatabase.rawQuery("SELECT source, COUNT(*) FROM hashes GROUP BY source ORDER BY 2 DESC", null).use { c ->
            while (c.moveToNext()) out += (c.getString(0) ?: "?") to c.getLong(1)
        }
        return out
    }

    /** C'è almeno una firma MD5? Se no, durante la scansione basta calcolare lo SHA-256. */
    fun hasMd5(): Boolean =
        readableDatabase.rawQuery("SELECT 1 FROM hashes WHERE type = 'md5' LIMIT 1", null).use { it.moveToFirst() }

    fun hashCount(): Long = readableDatabase.compileStatement("SELECT COUNT(*) FROM hashes").simpleQueryForLong()

    override fun find(sha256: String, md5: String): HashHit? {
        readableDatabase.rawQuery(
            "SELECT name, source FROM hashes WHERE hash IN (?, ?) LIMIT 1",
            arrayOf(sha256.lowercase(), md5.lowercase()),
        ).use { c ->
            return if (c.moveToFirst()) HashHit(c.getString(0) ?: "Malware", c.getString(1) ?: "") else null
        }
    }

    // ---------------------------------------------------------------- app già visitate

    /** Esito "pulita" di un'app: se l'APK e le regole non cambiano, non serve rileggerla. */
    data class CacheRow(val updated: Long, val size: Long, val sha256: String, val md5: String, val epoch: String)

    fun cacheGet(pkg: String): CacheRow? =
        readableDatabase.rawQuery("SELECT updated, size, sha256, md5, epoch FROM scan_cache WHERE pkg = ?", arrayOf(pkg)).use { c ->
            if (c.moveToFirst()) CacheRow(c.getLong(0), c.getLong(1), c.getString(2), c.getString(3), c.getString(4)) else null
        }

    fun cachePut(pkg: String, r: CacheRow) {
        writableDatabase.insertWithOnConflict("scan_cache", null, ContentValues().apply {
            put("pkg", pkg); put("updated", r.updated); put("size", r.size)
            put("sha256", r.sha256); put("md5", r.md5); put("epoch", r.epoch)
        }, SQLiteDatabase.CONFLICT_REPLACE)
    }

    fun cacheRemove(pkg: String) { writableDatabase.delete("scan_cache", "pkg = ?", arrayOf(pkg)) }

    fun cacheClear() { writableDatabase.delete("scan_cache", null, null) }

    fun cacheCount(): Long = readableDatabase.compileStatement("SELECT COUNT(*) FROM scan_cache").simpleQueryForLong()

    // ---------------------------------------------------------------- elementi ignorati

    fun allow(sha256: String, label: String) {
        writableDatabase.insertWithOnConflict(
            "allowlist", null,
            ContentValues().apply {
                put("sha256", sha256); put("label", label); put("added", System.currentTimeMillis())
            },
            SQLiteDatabase.CONFLICT_REPLACE,
        )
        writableDatabase.delete("threats", "sha256 = ?", arrayOf(sha256))
    }

    fun isAllowed(sha256: String): Boolean =
        readableDatabase.rawQuery("SELECT 1 FROM allowlist WHERE sha256 = ?", arrayOf(sha256)).use { it.moveToFirst() }

    fun clearAllowlist() { writableDatabase.delete("allowlist", null, null) }

    fun allowlistCount(): Long = readableDatabase.compileStatement("SELECT COUNT(*) FROM allowlist").simpleQueryForLong()

    // ---------------------------------------------------------------- minacce e cronologia

    /** Sostituisce le minacce di un tipo ("app"/"file") con quelle dell'ultima scansione completa. */
    fun replaceThreats(kind: String, rows: List<ThreatRow>) {
        val db = writableDatabase
        db.beginTransaction()
        try {
            db.delete("threats", "kind = ?", arrayOf(kind))
            rows.forEach { insertThreat(db, it) }
            db.setTransactionSuccessful()
        } finally {
            db.endTransaction()
        }
    }

    /** Aggiunge minacce trovate da una scansione singola (nuova installazione, nuovo download). */
    fun addThreats(rows: List<ThreatRow>) {
        val db = writableDatabase
        rows.forEach { r ->
            db.delete("threats", "location = ? AND name = ?", arrayOf(r.location, r.name))
            insertThreat(db, r)
        }
    }

    private fun insertThreat(db: SQLiteDatabase, r: ThreatRow) {
        db.insert("threats", null, ContentValues().apply {
            put("time", r.time); put("kind", r.kind); put("title", r.title); put("location", r.location)
            put("sha256", r.sha256); put("engine", r.engine); put("name", r.name)
            put("description", r.description); put("source", r.source); put("severity", r.severity)
        })
    }

    /** Elimina le segnalazioni YARA di regole che non sono più attive; restituisce quante righe ha tolto. */
    fun removeYaraThreatsNotIn(active: Set<String>): Int {
        val stale = ArrayList<String>()
        readableDatabase.rawQuery("SELECT DISTINCT name FROM threats WHERE engine = 'YARA'", null).use { c ->
            while (c.moveToNext()) c.getString(0)?.let { if (it !in active) stale += it }
        }
        var n = 0
        for (name in stale) n += writableDatabase.delete("threats", "engine = 'YARA' AND name = ?", arrayOf(name))
        return n
    }

    fun removeThreatsAt(location: String) {
        writableDatabase.delete("threats", "location = ?", arrayOf(location))
    }

    fun threats(): List<ThreatRow> {
        val out = ArrayList<ThreatRow>()
        readableDatabase.rawQuery(
            "SELECT id, time, kind, title, location, sha256, engine, name, description, source, severity " +
                "FROM threats ORDER BY severity ASC, time DESC", null,
        ).use { c ->
            while (c.moveToNext()) {
                out += ThreatRow(
                    c.getLong(0), c.getLong(1), c.getString(2), c.getString(3), c.getString(4),
                    c.getString(5), c.getString(6), c.getString(7), c.getString(8), c.getString(9), c.getString(10),
                )
            }
        }
        return out
    }

    fun addHistory(kind: String, scanned: Int, threats: Int, durationMs: Long) {
        // Si tengono solo le ultime 200 voci.
        writableDatabase.execSQL("DELETE FROM history WHERE id NOT IN (SELECT id FROM history ORDER BY id DESC LIMIT 199)")
        writableDatabase.insert("history", null, ContentValues().apply {
            put("time", System.currentTimeMillis()); put("kind", kind)
            put("scanned", scanned); put("threats", threats); put("duration", durationMs)
        })
    }

    /** Ultima scansione completa: (ora, tipo, analizzati, minacce) oppure null. */
    fun lastHistory(): List<Long>? =
        readableDatabase.rawQuery("SELECT time, scanned, threats FROM history ORDER BY time DESC LIMIT 1", null).use { c ->
            if (c.moveToFirst()) listOf(c.getLong(0), c.getLong(1), c.getLong(2)) else null
        }

    companion object {
        private const val CACHE_TABLE =
            "CREATE TABLE IF NOT EXISTS scan_cache(pkg TEXT PRIMARY KEY, updated INTEGER, size INTEGER, sha256 TEXT, md5 TEXT, epoch TEXT)"

        @Volatile private var instance: SignatureDb? = null

        fun get(ctx: Context): SignatureDb =
            instance ?: synchronized(this) { instance ?: SignatureDb(ctx).also { instance = it } }
    }
}
