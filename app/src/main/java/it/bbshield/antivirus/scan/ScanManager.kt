package it.bbshield.antivirus.scan

import it.bbshield.antivirus.data.DiagLog
import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Environment
import android.provider.OpenableColumns
import it.bbshield.antivirus.data.Prefs
import it.bbshield.antivirus.data.RuleStore
import it.bbshield.antivirus.data.SignatureDb
import it.bbshield.antivirus.data.ThreatRow
import it.bbshield.antivirus.engine.ContentExtractor
import it.bbshield.antivirus.engine.Detection
import it.bbshield.antivirus.engine.HashEngine
import it.bbshield.antivirus.engine.IndicatorEngine
import it.bbshield.antivirus.engine.RiskEngine
import it.bbshield.antivirus.engine.Hashing
import it.bbshield.antivirus.engine.ScanEngine
import it.bbshield.antivirus.engine.ScanSubject
import it.bbshield.antivirus.engine.Scanner
import it.bbshield.antivirus.engine.Severity
import it.bbshield.antivirus.net.MalwareBazaarClient
import it.bbshield.antivirus.data.HashRecord
import java.io.File
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

/** Coordina le scansioni di app installate e file. Da chiamare sempre fuori dal thread principale. */
class ScanManager(context: Context) {

    private val app = context.applicationContext
    private val db = SignatureDb.get(app)
    private val prefs = Prefs(app)
    private val pm: PackageManager = app.packageManager

    data class Progress(val done: Int, val total: Int, val label: String)

    data class Finding(
        val kind: String,            // "app" | "file"
        val title: String,
        val location: String,
        val sha256: String,
        val detections: List<Detection>,
    ) {
        val isMalware get() = detections.any { it.severity == Severity.MALWARE }
    }

    data class Report(
        val kind: String,
        val scanned: Int,
        val findings: List<Finding>,
        val durationMs: Long,
        val cancelled: Boolean,
        val errors: Int,
        /** App non rilette perché identiche all'ultima visita (già comprese in scanned). */
        val skipped: Int = 0,
    )

    /** Va calcolato anche l'MD5? Solo se qualche firma lo usa. */
    @Volatile private var md5Needed = true

    fun scanner(): Scanner {
        md5Needed = try { db.hasMd5() } catch (e: Exception) { true }
        val store = RuleStore(app)
        val engines = mutableListOf<ScanEngine>(HashEngine(db), store.engine())
        store.indicators()?.let { engines += IndicatorEngine(it) }
        engines += RiskEngine()
        if (prefs.onlineLookup && prefs.authKey.isNotBlank()) {
            engines += OnlineHashEngine(db, MalwareBazaarClient(prefs.authKey))
        }
        return Scanner(engines)
    }

    /** Cambia quando cambiano le regole in uso: le app già visitate vanno allora rilette. */
    private fun epoch(): String = RuleStore(app).epoch() + "|" + prefs.disabledRules.sorted().joinToString(",")

    private val cacheHits = AtomicInteger(0)

    /** Inizio di ogni file ZIP/APK: serve alle regole che controllano il tipo di file. */
    private val ZIP_HEAD = byteArrayOf(0x50, 0x4b, 3, 4)

    // ------------------------------------------------------------------ app installate

    /**
     * Visita tutte le app. Per fare presto e consumare meno:
     *  - le app identiche all'ultima visita (stesso APK, stesse regole) non vengono rilette:
     *    si ricontrolla solo il loro hash contro le firme nuove;
     *  - le altre sono analizzate in parallelo su più core.
     */
    fun scanInstalledApps(cancel: AtomicBoolean, onProgress: (Progress) -> Unit): Report {
        val start = System.currentTimeMillis()
        val scanner = scanner()
        val epoch = epoch()
        val pkgs = AppInspector.installedPackages(pm, prefs.includeSystemApps, app.packageName)
        val findings = ArrayList<Finding>()
        val scanned = AtomicInteger(0)
        val errors = AtomicInteger(0)
        val done = AtomicInteger(0)
        cacheHits.set(0)
        val threads = threadCount()
        val pool = Executors.newFixedThreadPool(threads)
        try {
            val tasks = pkgs.map { pi ->
                pool.submit<Finding?> {
                    if (cancel.get()) return@submit null
                    try {
                        val f = scanPackageWith(scanner, pi.packageName, epoch)
                        scanned.incrementAndGet()
                        f
                    } catch (e: Throwable) {
                        errors.incrementAndGet()
                        DiagLog.log("scan", "Errore su ${pi.packageName}: $e")
                        null
                    } finally {
                        onProgress(Progress(done.incrementAndGet(), pkgs.size, AppInspector.label(pm, pi)))
                    }
                }
            }
            for (t in tasks) t.get()?.let { findings += it }
        } finally {
            pool.shutdown()
        }
        dropNoisyRules(findings, scanned.get())
        val report = Report(
            "app", scanned.get(), findings, System.currentTimeMillis() - start, cancel.get(), errors.get(), cacheHits.get(),
        )
        if (!report.cancelled) db.replaceThreats("app", findings.flatMap { toRows(it) })
        db.addHistory("app", report.scanned, findings.size, report.durationMs)
        DiagLog.log(
            "scan",
            "App: ${report.scanned} visitate (${report.skipped} invariate, non rilette), ${findings.size} segnalate, " +
                "${report.errors} errori, ${report.durationMs} ms, $threads thread" +
                findings.joinToString("") { "\n   ${it.location}: ${it.detections.joinToString { d -> d.name }}" },
        )
        return report
    }

    /**
     * Quanti thread: uno per core lasciandone uno libero, al massimo 4, e meno se la memoria
     * concessa all'app è poca (ogni thread tiene in memoria un file dell'APK alla volta).
     */
    private fun threadCount(): Int {
        val cores = Runtime.getRuntime().availableProcessors()
        val heapMb = Runtime.getRuntime().maxMemory() / (1024 * 1024)
        val byMemory = when {
            heapMb >= 384 -> 4
            heapMb >= 192 -> 3
            heapMb >= 128 -> 2
            else -> 1
        }
        return maxOf(1, minOf(cores - 1, byMemory, 4))
    }

    /** Scansione di una singola app (usata per le nuove installazioni). */
    fun scanPackage(pkg: String): Finding? {
        val before = cacheHits.get()
        val f = try { scanPackageWith(scanner(), pkg, epoch()) } catch (e: Throwable) {
            DiagLog.log("scan", "Errore su $pkg: $e")
            null
        }
        // Se l'app è identica a prima (capita spesso: il sistema la segnala "cambiata" senza che lo sia) non si scrive nulla.
        if (cacheHits.get() == before) {
            DiagLog.log("scan", "Nuova app $pkg: " + (f?.detections?.joinToString { it.name } ?: "nessun rilevamento"))
        }
        db.removeThreatsAt(pkg)
        if (f != null) db.addThreats(toRows(f))
        return f
    }

    private fun scanPackageWith(scanner: Scanner, pkg: String, epoch: String): Finding? {
        // Controllo veloce: l'APK è lo stesso dell'ultima visita "pulita" e le regole non sono cambiate?
        val base = try { pm.getPackageInfo(pkg, 0) } catch (e: PackageManager.NameNotFoundException) { return null }
        val apk = File(base.applicationInfo?.sourceDir ?: return null)
        if (!apk.canRead()) return null
        val cached = db.cacheGet(pkg)
        if (cached != null && cached.updated == base.lastUpdateTime && cached.size == apk.length() && cached.epoch == epoch &&
            db.find(cached.sha256, cached.md5) == null
        ) {
            cacheHits.incrementAndGet()
            return null
        }

        val (pi, meta) = AppInspector.forInstalled(pm, pkg) ?: return null
        val ai = pi.applicationInfo ?: return null
        val d = Hashing.digest(apk, md5Needed)
        if (db.isAllowed(d.sha256)) return null
        val splits = ai.splitSourceDirs?.map { File(it) }?.filter { it.canRead() } ?: emptyList()
        val subject = ScanSubject(
            displayName = meta.appName ?: pkg,
            location = pkg,
            fileSize = apk.length(),
            sha256 = d.sha256,
            md5 = d.md5,
            metadata = meta,
            fileHead = ZIP_HEAD,
        ) { (listOf(apk) + splits).asSequence().flatMap { ContentExtractor.blocks(it) } }
        val det = usable(scanner.scan(subject)).filter { IndicatorEngine.plausible(it, meta) }
        if (det.isEmpty()) {
            db.cachePut(pkg, SignatureDb.CacheRow(base.lastUpdateTime, apk.length(), d.sha256, d.md5, epoch))
            return null
        }
        db.cacheRemove(pkg)
        DiagLog.log(
            "scan",
            "Dettagli $pkg: installata da ${meta.installer ?: "sconosciuto"}, fonte attendibile ${meta.trustedSource}, " +
                "firma SHA-1 ${meta.certSha1}",
        )
        return Finding("app", subject.displayName, pkg, d.sha256, det)
    }

    /** Scarta i rilevamenti delle regole disattivate. */
    private fun usable(det: List<Detection>): List<Detection> {
        val off = prefs.disabledRules
        return if (off.isEmpty()) det else det.filterNot { it.engine != "Hash" && it.name in off }
    }

    /**
     * Rete di sicurezza contro le regole pubbliche difettose: una regola che segnala
     * più del 10% delle app (e più di 5) non può essere attendibile. Viene disattivata
     * e i suoi risultati scartati. Si può riattivare dalla Diagnostica.
     */
    private fun dropNoisyRules(findings: ArrayList<Finding>, scanned: Int) {
        val limit = maxOf(5, scanned / 10)
        val noisy = findings
            .flatMap { f -> f.detections.filter { it.engine != "Hash" }.map { it.name }.distinct() }
            .groupingBy { it }.eachCount().filter { it.value > limit }.keys
        if (noisy.isEmpty()) return
        prefs.disabledRules = prefs.disabledRules + noisy
        DiagLog.log("scan", "Regole disattivate perché segnalavano troppe app (oltre $limit su $scanned): $noisy")
        val cleaned = findings.mapNotNull { f ->
            val d = f.detections.filterNot { it.engine != "Hash" && it.name in noisy }
            if (d.isEmpty()) null else f.copy(detections = d)
        }
        findings.clear()
        findings.addAll(cleaned)
    }

    // ------------------------------------------------------------------ file

    fun hasFileAccess(): Boolean =
        if (Build.VERSION.SDK_INT >= 30) Environment.isExternalStorageManager()
        else app.checkSelfPermission(Manifest.permission.READ_EXTERNAL_STORAGE) == PackageManager.PERMISSION_GRANTED

    @Suppress("DEPRECATION")
    fun downloadDir(): File = Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS)

    fun scanDirectory(dir: File, cancel: AtomicBoolean, onProgress: (Progress) -> Unit): Report {
        val start = System.currentTimeMillis()
        val scanner = scanner()
        onProgress(Progress(0, 0, "Elenco dei file…"))
        val files = dir.walkTopDown().maxDepth(8).filter { it.isFile && it.canRead() }.toList()
        val findings = ArrayList<Finding>()
        var scanned = 0
        var errors = 0
        for ((i, f) in files.withIndex()) {
            if (cancel.get()) break
            onProgress(Progress(i, files.size, f.name))
            try {
                scanFileWith(scanner, f, f.name, f.path)?.let { findings += it }
                scanned++
            } catch (e: Throwable) {
                errors++
                DiagLog.log("scan", "Errore su ${f.path}: $e")
            }
        }
        val report = Report("file", scanned, findings, System.currentTimeMillis() - start, cancel.get(), errors)
        if (!report.cancelled) db.replaceThreats("file", findings.flatMap { toRows(it) })
        db.addHistory("file", scanned, findings.size, report.durationMs)
        DiagLog.log("scan", "File: $scanned analizzati, ${findings.size} segnalati, $errors errori, ${report.durationMs} ms" + findings.joinToString("") { "\n   ${it.location}: ${it.detections.joinToString { d -> d.name }}" })
        return report
    }

    /** Scansione di un singolo file su disco (nuovo download rilevato in tempo reale). */
    fun scanFile(file: File): Finding? {
        val f = try { scanFileWith(scanner(), file, file.name, file.path) } catch (e: Throwable) { null }
        if (f != null) db.addThreats(toRows(f))
        return f
    }

    /** Scansione di un file scelto dall'utente con il selettore di sistema (non serve alcun permesso). */
    fun scanUri(uri: Uri): Finding? {
        val name = displayName(uri) ?: "file"
        val tmp = File.createTempFile("scan", ".bin", app.cacheDir)
        try {
            app.contentResolver.openInputStream(uri)?.use { input -> tmp.outputStream().use { input.copyTo(it) } }
                ?: return null
            val f = scanFileWith(scanner(), tmp, name, name)
            if (f != null) db.addThreats(toRows(f))
            return f
        } finally {
            tmp.delete()
        }
    }

    private fun scanFileWith(scanner: Scanner, file: File, title: String, location: String): Finding? {
        val d = Hashing.digest(file, md5Needed)
        if (db.isAllowed(d.sha256)) return null
        val isZip = ContentExtractor.isZip(file)
        val meta = if (isZip) AppInspector.forArchive(pm, file.path) else null
        val analyzeContent = isZip || file.length() <= ContentExtractor.MAX_ENTRY_BYTES
        val subject = ScanSubject(title, location, file.length(), d.sha256, d.md5, meta, if (isZip) ZIP_HEAD else null) {
            if (analyzeContent) ContentExtractor.blocks(file) else emptySequence()
        }
        val det = usable(scanner.scan(subject)).filter { IndicatorEngine.plausible(it, meta) }
        return if (det.isEmpty()) null else Finding("file", title, location, d.sha256, det)
    }

    private fun displayName(uri: Uri): String? = try {
        app.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { c ->
            if (c.moveToFirst()) c.getString(0) else null
        }
    } catch (e: Exception) {
        null
    }

    private fun toRows(f: Finding): List<ThreatRow> = f.detections.map { d ->
        ThreatRow(0, System.currentTimeMillis(), f.kind, f.title, f.location, f.sha256,
            d.engine, d.name, d.description, d.source, d.severity.name)
    }

    /**
     * Verifica online: se l'hash non è nel database locale chiede a MalwareBazaar.
     * Solo per APK, per limitare le richieste. Viene inviato l'hash, mai il file.
     */
    private class OnlineHashEngine(private val db: SignatureDb, private val mb: MalwareBazaarClient) : ScanEngine {
        override val name = "Verifica online"
        override fun scan(subject: ScanSubject): List<Detection> {
            if (subject.metadata == null) return emptyList()
            if (db.find(subject.sha256, subject.md5) != null) return emptyList()
            val rec = try { mb.lookup(subject.sha256) } catch (e: Exception) { null } ?: return emptyList()
            db.insertHashes(listOf(HashRecord(rec.hash, "sha256", rec.name, "MalwareBazaar (online)")))
            return listOf(
                Detection("Hash", rec.name, "Campione malware noto, confermato online da MalwareBazaar.",
                    "MalwareBazaar (online)", Severity.MALWARE)
            )
        }
    }
}
