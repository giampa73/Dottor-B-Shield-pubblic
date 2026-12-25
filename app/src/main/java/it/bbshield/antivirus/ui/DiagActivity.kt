package it.bbshield.antivirus.ui

import android.app.Activity
import android.app.AlertDialog
import android.app.NotificationManager
import android.app.job.JobScheduler
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Intent
import android.graphics.Typeface
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.PowerManager
import android.text.InputType
import android.view.View
import android.view.ViewGroup
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.TextView
import android.widget.Toast
import it.bbshield.antivirus.BBShieldApp
import it.bbshield.antivirus.DevAccess
import it.bbshield.antivirus.data.DiagLog
import it.bbshield.antivirus.data.Prefs
import it.bbshield.antivirus.data.RuleStore
import it.bbshield.antivirus.data.SignatureDb
import it.bbshield.antivirus.engine.ContentBlock
import it.bbshield.antivirus.engine.ContentExtractor
import it.bbshield.antivirus.engine.HashEngine
import it.bbshield.antivirus.engine.HashHit
import it.bbshield.antivirus.engine.Hashing
import it.bbshield.antivirus.engine.ScanSubject
import it.bbshield.antivirus.engine.yara.YaraEngine
import it.bbshield.antivirus.net.Http
import it.bbshield.antivirus.net.MalwareBazaarClient
import it.bbshield.antivirus.scan.ScanManager
import it.bbshield.antivirus.service.RealtimeService
import java.io.File
import java.security.SecureRandom
import java.text.DateFormat
import java.util.Date
import java.util.concurrent.Executors
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.PBEKeySpec

/**
 * Area Diagnostica per lo sviluppo e il debug, protetta da password.
 * La password si sceglie al primo accesso ed è salvata solo come impronta (PBKDF2).
 * Mostra stato dell'app, registro eventi, ultimo errore e alcuni test.
 */
class DiagActivity : Activity() {

    private lateinit var p: Palette
    private lateinit var prefs: Prefs
    private var out: TextView? = null
    private val bg = Executors.newSingleThreadExecutor()
    @Volatile private var tests = ""
    @Volatile private var lastReport = ""
    private var shortPassword = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // Nella versione da distribuire la Diagnostica non esiste.
        if (DevAccess.PUBLIC_BUILD) { finish(); return }
        p = Palette(this)
        prefs = Prefs(this)
        val locked = vbox()
        locked.addView(label("🔒 Diagnostica", 26f, p.text, bold = true))
        locked.addView(label("Area protetta da password.", 14f, p.muted).margins(top = 6))
        setContentView(screen(p, locked))
        if (!DevAccess.LOCKED && prefs.diagPass.isBlank()) askNewPassword(cancelCloses = true) else askPassword()
    }

    // ------------------------------------------------------------------ password

    private fun passwordField(hint: String) = EditText(this).apply {
        this.hint = hint
        inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
        isSingleLine = true
    }

    private fun dialogBox(vararg views: View): LinearLayout = vbox().apply {
        setPadding(dp(22), dp(8), dp(22), 0)
        views.forEach { addView(it) }
    }

    /** Impronte accettate: password e codice di recupero, separate da '|'. */
    private fun storedCodes(): String =
        if (DevAccess.LOCKED) DevAccess.DEV_CODE
        else listOf(prefs.diagPass, prefs.diagRecovery).filter { it.isNotBlank() }.joinToString("|")

    private fun askPassword() {
        val field = passwordField("Password o codice di recupero")
        val d = AlertDialog.Builder(this)
            .setTitle("Password diagnostica")
            .setView(dialogBox(field))
            .setPositiveButton("Entra", null)
            .setNeutralButton("Password dimenticata", null)
            .setNegativeButton("Annulla") { _, _ -> finish() }
            .setCancelable(false)
            .create()
        d.show()
        d.getButton(AlertDialog.BUTTON_NEUTRAL).setOnClickListener {
            AlertDialog.Builder(this)
                .setTitle("Password dimenticata")
                .setMessage(
                    "Nel campo della password puoi scrivere il codice di recupero: è arrivato per email quando hai scelto la password " +
                        "(oggetto \"Dottor B Shield - codice di recupero\"). Le lineette e le maiuscole non contano.\n\n" +
                        "Se non hai neanche il codice, serve una nuova versione dell'app per scegliere un'altra password."
                )
                .setPositiveButton("OK", null).show()
        }
        val ok = d.getButton(AlertDialog.BUTTON_POSITIVE)
        ok.setOnClickListener {
            val pw = field.text.toString()
            val wait = prefs.diagWaitUntil - System.currentTimeMillis()
            if (wait > 0) {
                field.error = "Troppi tentativi sbagliati: riprova tra ${waitText(wait)}"
                return@setOnClickListener
            }
            ok.isEnabled = false
            ok.text = "Verifico…"
            // La verifica è volutamente lenta (rende difficile indovinare la password): si fa fuori dal thread dell'interfaccia.
            bg.execute {
                val codes = storedCodes()
                val byPassword = Passwords.check(pw, codes)
                val byRecovery = !byPassword && Passwords.check(Passwords.normalizeRecovery(pw), codes)
                val good = byPassword || byRecovery
                // Le password create con le prime versioni vengono riscritte nel formato più robusto.
                if (byPassword && !DevAccess.LOCKED && !Passwords.isCurrentFormat(prefs.diagPass)) prefs.diagPass = Passwords.hash(pw)
                runOnUiThread {
                    if (isFinishing || isDestroyed) return@runOnUiThread
                    if (good) {
                        prefs.diagFails = 0
                        prefs.diagWaitUntil = 0
                        shortPassword = byPassword && pw.length < 10
                        DiagLog.log("diag", if (byRecovery) "Accesso con il codice di recupero" else "Accesso con la password")
                        d.dismiss()
                        unlock()
                        if (byRecovery && !DevAccess.LOCKED) {
                            AlertDialog.Builder(this)
                                .setMessage("Sei entrato con il codice di recupero. Vuoi scegliere adesso una nuova password? Riceverai anche un nuovo codice di recupero.")
                                .setPositiveButton("Sì") { _, _ -> askNewPassword(cancelCloses = false) }
                                .setNegativeButton("Più tardi", null).show()
                        }
                    } else {
                        // Dopo 5 errori si aspetta 1 minuto, poi il doppio a ogni errore (al massimo 1 ora).
                        val fails = prefs.diagFails + 1
                        prefs.diagFails = fails
                        val waitMs = if (fails >= 5) minOf(60L, 1L shl minOf(fails - 5, 6)) * 60_000L else 0L
                        if (waitMs > 0) prefs.diagWaitUntil = System.currentTimeMillis() + waitMs
                        DiagLog.log("diag", "Password errata (tentativo $fails)")
                        ok.isEnabled = true
                        ok.text = "Entra"
                        field.setText("")
                        field.error = if (waitMs > 0) "Password o codice errati. Riprova tra ${waitText(waitMs)}" else "Password o codice errati"
                    }
                }
            }
        }
    }

    private fun waitText(ms: Long): String {
        val min = (ms + 59_999) / 60_000
        return if (min <= 1) "1 minuto" else "$min minuti"
    }

    private fun askNewPassword(cancelCloses: Boolean) {
        val a = passwordField("Nuova password (almeno 10 caratteri)")
        val b = passwordField("Ripeti la password")
        val d = AlertDialog.Builder(this)
            .setTitle("Scegli la password della diagnostica")
            .setMessage("Servirà ogni volta per entrare in quest'area. Dopo il salvataggio riceverai un codice di recupero da conservare per email.")
            .setView(dialogBox(a, b))
            .setPositiveButton("Salva", null)
            .setNegativeButton("Annulla") { _, _ -> if (cancelCloses) finish() }
            .setCancelable(false)
            .create()
        d.show()
        d.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener {
            val pw = a.text.toString()
            when {
                pw.length < 10 -> a.error = "Troppo corta: almeno 10 caratteri"
                pw != b.text.toString() -> b.error = "Le due password sono diverse"
                else -> {
                    it.isEnabled = false
                    bg.execute {
                        val recovery = Passwords.newRecoveryCode()
                        prefs.diagPass = Passwords.hash(pw)
                        prefs.diagRecovery = Passwords.hash(Passwords.normalizeRecovery(recovery))
                        DiagLog.log("diag", "Password e codice di recupero impostati")
                        runOnUiThread {
                            if (isFinishing || isDestroyed) return@runOnUiThread
                            shortPassword = false
                            d.dismiss()
                            showRecovery(recovery) { if (cancelCloses) unlock() else toast("Password cambiata") }
                        }
                    }
                }
            }
        }
    }

    /** Mostra il codice di recupero e permette di inviarlo per email: è l'unica volta che si vede in chiaro. */
    private fun showRecovery(code: String, then: () -> Unit) {
        val body = "Codice di recupero della Diagnostica di Dottor B Shield:\n\n$code\n\n" +
            "Serve se dimentichi la password: scrivilo nel campo della password. Conserva questa email e non inoltrarla."
        val d = AlertDialog.Builder(this)
            .setTitle("Codice di recupero")
            .setMessage(
                "Questo codice sostituisce la password se la dimentichi. Non verrà più mostrato: invialo adesso per email a te stesso.\n\n$code"
            )
            .setPositiveButton("Invia per email", null)
            .setNeutralButton("Copia", null)
            .setNegativeButton("Fatto", null)
            .setCancelable(false)
            .create()
        d.show()
        d.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener {
            val subject = "Dottor B Shield - codice di recupero"
            // Il destinatario non è scritto nell'app: lo sceglie chi invia.
            val uri = Uri.parse("mailto:?subject=" + Uri.encode(subject) + "&body=" + Uri.encode(body))
            val i = Intent(Intent.ACTION_SENDTO, uri)
                .putExtra(Intent.EXTRA_SUBJECT, subject)
                .putExtra(Intent.EXTRA_TEXT, body)
            try {
                startActivity(i)
                DiagLog.log("diag", "Codice di recupero aperto nell'app email")
            } catch (e: Exception) {
                toast("Nessuna app email trovata: usa Copia e invialo tu")
            }
        }
        d.getButton(AlertDialog.BUTTON_NEUTRAL).setOnClickListener {
            getSystemService(ClipboardManager::class.java).setPrimaryClip(ClipData.newPlainText("Codice di recupero", code))
            toast("Codice copiato")
        }
        d.getButton(AlertDialog.BUTTON_NEGATIVE).setOnClickListener {
            AlertDialog.Builder(this)
                .setMessage("Hai inviato o salvato il codice? Dopo non sarà più visibile.")
                .setPositiveButton("Sì, chiudi") { _, _ -> d.dismiss(); then() }
                .setNegativeButton("No, aspetta", null).show()
        }
    }

    private object Passwords {
        private const val ITERATIONS = 300_000
        private const val RECOVERY_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789" // senza 0/O e 1/I

        private fun derive(pw: String, salt: ByteArray, iterations: Int): ByteArray =
            SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
                .generateSecret(PBEKeySpec(pw.toCharArray(), salt, iterations, 256)).encoded

        private fun hex(b: ByteArray) = b.joinToString("") { "%02x".format(it) }
        private fun unhex(s: String) = ByteArray(s.length / 2) { s.substring(it * 2, it * 2 + 2).toInt(16).toByte() }

        /** Impronta nel formato "v2:iterazioni:sale:hash". */
        fun hash(pw: String): String {
            val salt = ByteArray(16).also { SecureRandom().nextBytes(it) }
            return "v2:$ITERATIONS:" + hex(salt) + ":" + hex(derive(pw, salt, ITERATIONS))
        }

        fun isCurrentFormat(stored: String) = stored.startsWith("v2:$ITERATIONS:")

        /** Codice casuale di 20 caratteri (100 bit) in gruppi da 5, es. K7QF2-M9XPA-3HTRW-ZC8DN. */
        fun newRecoveryCode(): String {
            val r = SecureRandom()
            return (0 until 4).joinToString("-") { (0 until 5).map { RECOVERY_ALPHABET[r.nextInt(RECOVERY_ALPHABET.length)] }.joinToString("") }
        }

        fun normalizeRecovery(s: String) = s.uppercase().filter { it.isLetterOrDigit() }

        /** Vero se la password corrisponde a una delle impronte (separate da '|'). Accetta anche il vecchio formato "sale:hash". */
        fun check(pw: String, stored: String): Boolean = stored.split('|').any { one ->
            try {
                val f = one.split(":")
                val (iterations, salt, expected) = if (f[0] == "v2") Triple(f[1].toInt(), f[2], f[3]) else Triple(60_000, f[0], f[1])
                java.security.MessageDigest.isEqual(derive(pw, unhex(salt), iterations), unhex(expected))
            } catch (e: Exception) {
                false
            }
        }
    }

    /** Impronte di password e codice di recupero, da inserire nel codice per riservare la Diagnostica allo sviluppatore. */
    private fun showDevCode() {
        val code = storedCodes()
        val note = when {
            prefs.diagRecovery.isBlank() -> "\n\nATTENZIONE: non c'è ancora un codice di recupero. Cambia la password (anche con la stessa) per generarlo prima di copiare questo codice."
            shortPassword -> "\n\nATTENZIONE: la password attuale è corta. Cambiala con una di almeno 10 caratteri e rigenera il codice."
            else -> ""
        }
        AlertDialog.Builder(this)
            .setTitle("Codice sviluppatore")
            .setMessage(
                "Questo codice contiene le impronte della password e del codice di recupero: non permette di risalire a nessuno dei due. " +
                    "Inserito nell'app, rende la Diagnostica accessibile solo a te, anche sulle copie date ad altri.$note\n\n$code"
            )
            .setPositiveButton("Copia") { _, _ ->
                getSystemService(ClipboardManager::class.java).setPrimaryClip(ClipData.newPlainText("Codice sviluppatore", code))
                toast("Codice copiato")
            }
            .setNegativeButton("Chiudi", null).show()
    }

    /** Salva il rapporto come file di testo nella cartella Download. */
    private fun saveReport() {
        val stamp = java.text.SimpleDateFormat("yyyyMMdd-HHmm", java.util.Locale.ITALY).format(Date())
        val name = "DottorBShield-diagnostica-${appVersion().substringBefore(' ')}-$stamp.txt"
        try {
            if (Build.VERSION.SDK_INT >= 29) {
                val values = android.content.ContentValues().apply {
                    put(android.provider.MediaStore.MediaColumns.DISPLAY_NAME, name)
                    put(android.provider.MediaStore.MediaColumns.MIME_TYPE, "text/plain")
                    put(android.provider.MediaStore.MediaColumns.RELATIVE_PATH, android.os.Environment.DIRECTORY_DOWNLOADS)
                }
                val uri = contentResolver.insert(android.provider.MediaStore.Downloads.EXTERNAL_CONTENT_URI, values)
                    ?: throw java.io.IOException("cartella Download non disponibile")
                contentResolver.openOutputStream(uri)!!.use { it.write(lastReport.toByteArray()) }
            } else {
                @Suppress("DEPRECATION")
                val dir = android.os.Environment.getExternalStoragePublicDirectory(android.os.Environment.DIRECTORY_DOWNLOADS)
                File(dir, name).writeText(lastReport)
            }
            DiagLog.log("diag", "Rapporto salvato in Download: $name")
            Toast.makeText(this, "Salvato in Download: $name", Toast.LENGTH_LONG).show()
        } catch (e: Exception) {
            Toast.makeText(this, "Non salvato: ${e.message}", Toast.LENGTH_LONG).show()
        }
    }

    // ------------------------------------------------------------------ schermata

    private fun unlock() {
        val root = vbox()
        root.addView(label("Diagnostica", 26f, p.text, bold = true))
        root.addView(label("Dottor B Shield ${appVersion()}", 14f, p.muted).margins(top = 2, bottom = 6))

        root.addView(pair(
            actionButton("Copia rapporto", p) { copyReport() },
            actionButton("Condividi", p) { shareReport() },
        ))
        root.addView(pair(
            actionButton("Salva su file", p) { saveReport() },
            actionButton("Codice sviluppatore", p, primary = false) {
                if (DevAccess.LOCKED) toast("Questa versione è già riservata allo sviluppatore") else showDevCode()
            },
        ))
        root.addView(pair(
            actionButton("Test motore", p, primary = false) { runTest("Test motore") { engineTest() } },
            actionButton("Test connessione", p, primary = false) { runTest("Test connessione") { netTest() } },
        ))
        root.addView(pair(
            actionButton("Aggiorna dati", p, primary = false) { refresh() },
            actionButton("Svuota registro", p, primary = false) { DiagLog.clear(); DiagLog.log("diag", "Registro svuotato"); tests = ""; refresh() },
        ))
        root.addView(pair(
            actionButton("Cambia password", p, primary = false) {
                if (DevAccess.LOCKED) toast("In questa versione la password è fissata dallo sviluppatore")
                else askNewPassword(cancelCloses = false)
            },
            actionButton("Riattiva regole", p, primary = false) {
                prefs.disabledRules = emptySet()
                DiagLog.log("diag", "Regole disattivate riattivate")
                refresh()
            },
        ))

        root.addView(actionButton(
            if (prefs.updateToken.isBlank()) "Token aggiornamenti (non impostato)" else "Token aggiornamenti (impostato)",
            p, primary = false,
        ) { askUpdateToken() })

        root.addView(actionButton("Dimentica le app già visitate (rilegge tutto)", p, primary = false) {
            SignatureDb.get(this).cacheClear()
            DiagLog.log("diag", "Memoria delle app visitate svuotata")
            refresh()
        })

        val box = card(p)
        (box.layoutParams as LinearLayout.LayoutParams).topMargin = dp(14)
        out = label("Raccolgo i dati…", 12f, p.text).apply {
            typeface = Typeface.MONOSPACE
            setTextIsSelectable(true)
        }
        box.addView(out)
        root.addView(box)
        setContentView(screen(p, root))
        refresh()
    }

    /** Token GitHub di sola lettura: permette all'app di scaricare i propri aggiornamenti dal repository privato. */
    private fun askUpdateToken() {
        val f = EditText(this).apply {
            hint = "github_pat_…"
            isSingleLine = true
            inputType = android.text.InputType.TYPE_CLASS_TEXT or android.text.InputType.TYPE_TEXT_VARIATION_PASSWORD
            setTextColor(p.text); setHintTextColor(p.muted)
        }
        AlertDialog.Builder(this)
            .setTitle("Token aggiornamenti")
            .setMessage(
                "Su GitHub: Settings › Developer settings › Fine-grained tokens › Generate new token. " +
                    "Repository: solo DottorBShield. Permessi: Contents in sola lettura. Incolla qui il token: resta solo su questo dispositivo." +
                    (if (prefs.updateToken.isNotBlank()) "\n\nUn token è già impostato: lascia vuoto e premi Salva per toglierlo." else "")
            )
            .setView(dialogBox(f))
            .setPositiveButton("Salva") { _, _ ->
                prefs.updateToken = f.text.toString()
                DiagLog.log("diag", if (prefs.updateToken.isBlank()) "Token aggiornamenti tolto" else "Token aggiornamenti impostato")
                unlock()
            }
            .setNegativeButton("Annulla", null).show()
    }

    private fun pair(a: View, b: View): LinearLayout = hbox().apply {
        addView(a, LinearLayout.LayoutParams(0, dp(48), 1f).apply { rightMargin = dp(10); topMargin = dp(10) })
        addView(b, LinearLayout.LayoutParams(0, dp(48), 1f).apply { topMargin = dp(10) })
        layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT)
    }

    private fun toast(m: String) = Toast.makeText(this, m, Toast.LENGTH_SHORT).show()

    private fun refresh() {
        bg.execute {
            val text = try { report() } catch (e: Throwable) { "Errore nel rapporto: $e" }
            lastReport = text
            runOnUiThread { out?.text = text }
        }
    }

    private fun runTest(name: String, block: () -> String) {
        out?.text = "$name in corso…"
        bg.execute {
            val r = try { block() } catch (e: Throwable) { "== $name ==\nErrore: $e\n" }
            DiagLog.log("test", r.trim())
            tests = r + "\n" + tests
            refresh()
        }
    }

    private fun copyReport() {
        getSystemService(ClipboardManager::class.java)
            .setPrimaryClip(ClipData.newPlainText("Diagnostica Dottor B Shield", lastReport))
        toast("Rapporto copiato")
    }

    private fun shareReport() {
        val i = Intent(Intent.ACTION_SEND).apply {
            type = "text/plain"
            putExtra(Intent.EXTRA_SUBJECT, "Diagnostica Dottor B Shield ${appVersion()}")
            putExtra(Intent.EXTRA_TEXT, lastReport)
        }
        startActivity(Intent.createChooser(i, "Condividi rapporto"))
    }

    // ------------------------------------------------------------------ rapporto

    private fun date(t: Long): String =
        if (t <= 0L) "mai" else DateFormat.getDateTimeInstance(DateFormat.SHORT, DateFormat.MEDIUM).format(Date(t))

    private fun ms(startNanos: Long) = (System.nanoTime() - startNanos) / 1_000_000

    private fun yesNo(b: Boolean) = if (b) "sì" else "no"

    private fun report(): String = buildString {
        val pm = packageManager
        val pi = pm.getPackageInfo(packageName, 0)
        val db = SignatureDb.get(this@DiagActivity)
        val scans = ScanManager(this@DiagActivity)

        append("== APP ==\n")
        append("Versione: ${appVersion()}\n")
        append("Pacchetto: $packageName\n")
        append("Prima installazione: ${date(pi.firstInstallTime)}\n")
        append("Ultimo aggiornamento app: ${date(pi.lastUpdateTime)}\n")
        val installer = try {
            if (Build.VERSION.SDK_INT >= 30) pm.getInstallSourceInfo(packageName).installingPackageName
            else @Suppress("DEPRECATION") pm.getInstallerPackageName(packageName)
        } catch (e: Exception) { null }
        append("Installata da: ${installer ?: "file APK (sconosciuto)"}\n")
        append("Dispositivo: ${Build.MANUFACTURER} ${Build.MODEL} · Android ${Build.VERSION.RELEASE} (API ${Build.VERSION.SDK_INT})\n")
        append("Patch di sicurezza: ${Build.VERSION.SECURITY_PATCH}\n")
        val rt = Runtime.getRuntime()
        append("Memoria app: ${(rt.totalMemory() - rt.freeMemory()) / 1048576} MB usati, max ${rt.maxMemory() / 1048576} MB\n")

        append("Diagnostica riservata allo sviluppatore: ${yesNo(DevAccess.LOCKED)}\n")

        append("\n== PERMESSI E SERVIZI ==\n")
        append("Notifiche consentite: ${yesNo(getSystemService(NotificationManager::class.java).areNotificationsEnabled())}\n")
        append("Accesso ai file: ${yesNo(scans.hasFileAccess())}\n")
        append("Protezione in tempo reale: impostata ${yesNo(prefs.realtime)}, servizio attivo ${yesNo(RealtimeService.running)}\n")
        append("Esente da risparmio batteria: ${yesNo(getSystemService(PowerManager::class.java).isIgnoringBatteryOptimizations(packageName))}\n")
        val jobs = getSystemService(JobScheduler::class.java).allPendingJobs
        append("Lavori programmati: ${jobs.size}\n")
        for (j in jobs) {
            append("   #${j.id} ${j.service.shortClassName.substringAfterLast('.')} ogni ${j.intervalMillis / 60000} min\n")
        }
        append("Sequenza pacchetti controllata: ${prefs.packageSequence}\n")

        append("\n== FIRME ==\n")
        val store0 = RuleStore(this@DiagActivity)
        append("Hash nel database: ${db.hashCount()} " + db.hashSources().joinToString(", ", "(", ")") { "${it.first}: ${it.second}" } + "\n")
        val ind = store0.indicators()
        append("Indicatori di app spia: " + (if (ind == null) "non scaricati" else "${ind.families} famiglie, ${ind.packages.size} pacchetti, ${ind.certificates.size} certificati, ${ind.domainCount} server") + "\n")
        append("YARA Forge scaricato: ${date(prefs.lastForgeSync)}\n")
        append("Archivio storico MalwareBazaar: ${prefs.bazaarArchive.ifBlank { "non importato" }}\n")
        val lc = it.bbshield.antivirus.data.LinkStore(this@DiagActivity).checker()
        append("Link malevoli: ${lc.domainCount} domini, ${lc.urlCount} link · elenco completo del ${date(prefs.lastPhishFull)} · URLhaus del ${date(prefs.lastUrlhaus)}\n")
        append("Controllo dei link nei messaggi: ${yesNo(it.bbshield.antivirus.service.LinkGuardService.isEnabled(this@DiagActivity))} · " +
            "notifiche controllate in questa sessione: ${it.bbshield.antivirus.service.LinkGuardService.checked}, avvisi: ${it.bbshield.antivirus.service.LinkGuardService.alerts}\n")
        val store = RuleStore(this@DiagActivity)
        val t0 = System.nanoTime()
        val engine = store.engine()
        append("File di regole: ${store.files().size} · regole attive: ${engine.ruleCount} (caricate in ${ms(t0)} ms)\n")
        val skipped = engine.report.flatMap { r -> r.skipped.map { "${r.source}: ${it.first} — ${it.second}" } }
        append("Regole saltate: ${skipped.size}\n")
        skipped.take(15).forEach { append("   $it\n") }
        append("Regole basate solo su nome/firma (non applicate alle app da store): ${engine.metadataOnlyCount}\n")
        append("Regole disattivate in automatico: ${prefs.disabledRules.ifEmpty { "nessuna" }}\n")
        append("Ultimo aggiornamento firme: ${date(prefs.lastUpdate)}\n")
        append("Esito: ${prefs.lastUpdateResult.ifBlank { "-" }}\n")
        append("Ultima sincronizzazione famiglie: ${date(prefs.lastFamilySync)}\n")

        append("\n== IMPOSTAZIONI ==\n")
        val key = prefs.authKey
        append("Auth-Key: ${if (key.isBlank()) "non impostata" else "impostata (${key.length} caratteri, finisce con …${key.takeLast(4)})"}\n")
        append("Verifica online: ${yesNo(prefs.onlineLookup)} · app di sistema: ${yesNo(prefs.includeSystemApps)} · regole predefinite: ${yesNo(prefs.useDefaultRules)}\n")
        append("Famiglie: ${prefs.families.size} · URL regole extra: ${prefs.extraRuleUrls.size} · URL hash extra: ${prefs.extraHashUrls.size}\n")

        append("\n== SCANSIONI ==\n")
        val last = db.lastHistory()
        append(if (last == null) "Nessuna scansione\n" else "Ultima: ${date(last[0])} · ${last[1]} elementi · ${last[2]} segnalati\n")
        val threats = db.threats()
        append("App pulite in memoria (non rilette se invariate): ${db.cacheCount()}\n")
        append("Minacce in elenco: ${threats.size} · elementi ignorati: ${db.allowlistCount()}\n")
        threats.take(20).forEach { append("   [${it.severity}] ${it.location}: ${it.name} (${it.source})\n") }

        if (tests.isNotBlank()) append("\n").append(tests.trimEnd()).append("\n")

        append("\n== ULTIMI ERRORI ==\n")
        val crash = BBShieldApp.crashFile(application)
        val soft = File(filesDir, "errori.txt")
        if (!crash.exists() && !soft.exists()) append("Nessuno\n")
        if (crash.exists()) append(crash.readText().take(4000)).append("\n")
        if (soft.exists()) append("(${date(soft.lastModified())})\n").append(soft.readText().take(4000)).append("\n")

        append("\n== REGISTRO (ultime 200 righe) ==\n")
        DiagLog.lastError?.let { append("ERRORE DEL REGISTRO: $it\n") }
        append(DiagLog.tail(200).ifBlank { "vuoto" })
        append("\n")
    }

    // ------------------------------------------------------------------ test

    /** Verifica che i motori funzionino su questo dispositivo e analizza l'APK dell'app stessa. */
    private fun engineTest(): String = buildString {
        append("== TEST MOTORE (${date(System.currentTimeMillis())}) ==\n")
        val t0 = System.nanoTime()
        val eng = YaraEngine.compile(
            listOf("autotest.yar" to "rule autotest { strings: \$a = \"DOTTOR_B_AUTOTEST\" nocase condition: \$a }")
        )
        val data = "xx dottor_b_autotest xx".toByteArray()
        val subject = ScanSubject("test", "test", data.size.toLong(), "0".repeat(64), "0".repeat(32), null) {
            sequenceOf(ContentBlock("x", data))
        }
        val yaraOk = eng.scan(subject).any { it.name == "autotest" }
        append("Regola YARA di prova: ${if (yaraOk) "OK" else "FALLITA"} (${ms(t0)} ms)\n")
        val hashEngine = HashEngine { sha, _ -> if (sha == subject.sha256) HashHit("Prova", "test") else null }
        append("Motore hash: ${if (hashEngine.scan(subject).size == 1) "OK" else "FALLITO"}\n")

        val apk = File(applicationInfo.sourceDir)
        val t1 = System.nanoTime()
        val d = Hashing.digest(apk)
        append("SHA-256 del mio APK: ${d.sha256}\n")
        val self = ScanSubject("self", packageName, apk.length(), d.sha256, d.md5, null) { ContentExtractor.blocks(apk) }
        val det = ScanManager(this@DiagActivity).scanner().scan(self)
        append("Scansione del mio APK (${apk.length() / 1024} KB): ${ms(t1)} ms · rilevamenti: ")
        append(if (det.isEmpty()) "nessuno" else det.joinToString { "${it.name} (${it.source})" })
        append("\n")
    }

    /** Verifica che le fonti delle firme siano raggiungibili. */
    private fun netTest(): String = buildString {
        append("== TEST CONNESSIONE (${date(System.currentTimeMillis())}) ==\n")
        fun step(name: String, block: () -> String) {
            val t = System.nanoTime()
            val r = try { "OK · " + block() } catch (e: Throwable) { "ERRORE · ${e.javaClass.simpleName}: ${e.message}" }
            append("$name: $r (${ms(t)} ms)\n")
        }
        step("YARA Forge (GitHub)") { Http.stream(RuleStore.FORGE_URL).use { "raggiungibile" } }
        step("Archivio MalwareBazaar") { it.bbshield.antivirus.net.BazaarImporter.probe(this@DiagActivity) }
        step("Domini di phishing (Phishing.Database)") {
            it.bbshield.antivirus.net.PhishingDatabase.run { open(ACTIVE) }.use { s -> val b = ByteArray(64); "risponde, inizio: " + String(b, 0, maxOf(s.read(b), 0)).lines().first() }
        }
        step("OpenPhish") { "${Http.get(it.bbshield.antivirus.net.LinkListUpdater.OPENPHISH_URL, 8 * 1024 * 1024).lines().size} righe" }
        if (prefs.authKey.isNotBlank()) step("URLhaus") {
            Http.stream(it.bbshield.antivirus.net.LinkListUpdater.urlhausUrl(prefs.authKey)).use { s ->
                val b = ByteArray(80); "risponde, inizio: " + String(b, 0, maxOf(s.read(b), 0), Charsets.ISO_8859_1).filter { c -> c.code in 32..126 }.take(50)
            }
        }
        step("Indicatori di app spia (Echap)") { "${Http.get(RuleStore.INDICATORS_URL, 8 * 1024 * 1024).length / 1024} KB" }
        if (prefs.authKey.isBlank()) append("MalwareBazaar: Auth-Key non impostata\n")
        else step("MalwareBazaar, ultimi APK") {
            "${MalwareBazaarClient(prefs.authKey).recentApks(5).size} campioni ricevuti"
        }
        for (url in prefs.extraRuleUrls + prefs.extraHashUrls) {
            step(url.substringAfterLast('/')) { "${Http.get(url, 8 * 1024 * 1024).length} caratteri" }
        }
    }

    override fun onDestroy() {
        bg.shutdown()
        super.onDestroy()
    }
}
