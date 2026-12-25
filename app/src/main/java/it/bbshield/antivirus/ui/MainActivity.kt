package it.bbshield.antivirus.ui

import android.Manifest
import android.app.Activity
import android.app.AlertDialog
import android.content.Intent
import android.content.pm.PackageManager
import android.content.res.ColorStateList
import android.graphics.Color
import android.graphics.drawable.GradientDrawable
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.Switch
import android.widget.TextView
import it.bbshield.antivirus.BBShieldApp
import it.bbshield.antivirus.DevAccess
import it.bbshield.antivirus.R
import it.bbshield.antivirus.data.Prefs
import it.bbshield.antivirus.data.RuleStore
import it.bbshield.antivirus.data.SignatureDb
import it.bbshield.antivirus.data.ThreatRow
import it.bbshield.antivirus.net.SignatureUpdater
import it.bbshield.antivirus.scan.ScanManager
import it.bbshield.antivirus.service.LinkGuardService
import it.bbshield.antivirus.service.RealtimeService
import java.io.File
import java.text.DateFormat
import java.util.Date
import java.util.concurrent.Executors

class MainActivity : Activity() {

    private lateinit var p: Palette
    private lateinit var prefs: Prefs
    private lateinit var db: SignatureDb
    private lateinit var scans: ScanManager

    private lateinit var hero: LinearLayout
    private lateinit var heroStatus: TextView
    private lateinit var heroSub: TextView
    private lateinit var statHashes: TextView
    private lateinit var statRules: TextView
    private lateinit var statUpdated: TextView
    private lateinit var updateNote: TextView
    private lateinit var keyBanner: LinearLayout
    private lateinit var progressCard: LinearLayout
    private lateinit var progressTitle: TextView
    private lateinit var progressBar: ProgressBar
    private lateinit var progressText: TextView
    private lateinit var resultCard: LinearLayout
    private lateinit var resultText: TextView
    private lateinit var realtimeSwitch: Switch
    private lateinit var fileAccessBox: LinearLayout
    private lateinit var threatTitle: TextView
    private lateinit var threatList: LinearLayout
    private lateinit var linkStatus: TextView
    private lateinit var linkEnableBox: LinearLayout
    private lateinit var actionViews: List<View>

    private val bg = Executors.newSingleThreadExecutor()
    @Volatile private var ruleCount = -1
    @Volatile private var hashCount = -1L
    private var crashMode = false
    private var shownThreats: List<ThreatRow>? = null
    private var lastVisit: List<Long>? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        p = Palette(this)
        val crash = BBShieldApp.crashFile(application)
        if (crash.exists()) { showCrash(crash); return }
        prefs = Prefs(this)
        db = SignatureDb.get(this)
        scans = ScanManager(this)
        setContentView(screen(p, build()))

        if (Build.VERSION.SDK_INT >= 33 &&
            checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), REQ_NOTIF)
        }
        // Chi aggiorna da una versione precedente ha già usato l'app: niente guida.
        if (!prefs.onboarded && (prefs.lastUpdate != 0L || prefs.authKey.isNotBlank())) prefs.onboarded = true
        if (!prefs.onboarded) startActivity(Intent(this, WelcomeActivity::class.java))
    }

    override fun onResume() {
        super.onResume()
        if (crashMode) return
        Work.listener = { render() }
        // Primo avvio: dopo la guida scarica subito le firme.
        if (prefs.onboarded && prefs.lastUpdate == 0L && Work.running == null) startUpdate()
        RealtimeService.sync(this)
        refreshCounts()
        cleanupRemovedThreats()
        render()
    }

    override fun onPause() {
        Work.listener = null
        super.onPause()
    }

    // ------------------------------------------------------------------ costruzione schermata

    private fun build(): LinearLayout {
        val root = vbox()

        // Testata: mascotte + stato di salute del dispositivo
        hero = hbox().apply {
            setPadding(dp(18), dp(18), dp(18), dp(18))
            layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT)
                .apply { bottomMargin = dp(14) }
        }
        val mascot = ImageView(this).apply {
            setImageResource(R.drawable.mascot)
            background = GradientDrawable().apply { shape = GradientDrawable.OVAL; setColor(0x33FFFFFF) }
            setPadding(dp(6), dp(6), dp(6), dp(6))
            contentDescription = "Dottor B, la scimmietta dottore"
        }
        hero.addView(mascot, LinearLayout.LayoutParams(dp(96), dp(96)).apply { rightMargin = dp(16) })
        val heroText = vbox()
        heroText.addView(label("Dottor B Shield", 14f, 0xDDFFFFFF.toInt(), bold = true))
        heroStatus = label("", 22f, Color.WHITE, bold = true).also { heroText.addView(it.margins(top = 2)) }
        heroSub = label("", 13f, 0xE6FFFFFF.toInt()).also { heroText.addView(it.margins(top = 4)) }
        hero.addView(heroText, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
        root.addView(hero)

        // Tre riquadri con i numeri delle firme
        val stats = hbox()
        statHashes = statTile(stats, "Hash malware", last = false)
        statRules = statTile(stats, "Regole e firme", last = false)
        statUpdated = statTile(stats, "Firme aggiornate", last = true)
        root.addView(stats)
        updateNote = label("", 12f, p.muted).also { root.addView(it.margins(top = 8, bottom = 14)) }

        // Avviso: manca la chiave di abuse.ch
        keyBanner = vbox(16).apply {
            background = rounded(p.tint(p.warn), 20, p.warn)
            layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT)
                .apply { bottomMargin = dp(14) }
            addView(label("Manca la Auth-Key di abuse.ch", 15f, p.text, bold = true))
            addView(label("Serve per scaricare gli hash di MalwareBazaar. È gratuita.", 13f, p.muted).margins(top = 4))
            addView(actionButton("Apri le impostazioni", p, primary = false) { openSettings() })
        }
        root.addView(keyBanner)

        // Azioni
        val bApps = actionButton("🔍  Analizza le app installate", p) { startAppScan() }
        (bApps.layoutParams as LinearLayout.LayoutParams).apply { height = dp(60); topMargin = 0 }
        bApps.textSize = 17f
        root.addView(bApps)
        val tiles = hbox()
        val tDl = actionTile(tiles, "📥", "Download", last = false) { startDownloadScan() }
        val tFile = actionTile(tiles, "📄", "Un file", last = false) { pickFile() }
        val tUpd = actionTile(tiles, "🔄", "Aggiorna firme", last = true) { startUpdate() }
        root.addView(tiles.margins(top = 10, bottom = 14))
        actionViews = listOf(bApps, tDl, tFile, tUpd)

        // Avanzamento
        progressCard = card(p).apply { visibility = View.GONE }
        progressTitle = label("", 16f, p.text, bold = true).also { progressCard.addView(it) }
        progressBar = ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal).apply {
            isIndeterminate = true
            progressTintList = ColorStateList.valueOf(p.accent)
            indeterminateTintList = ColorStateList.valueOf(p.accent)
        }
        progressCard.addView(progressBar.margins(top = 10))
        progressText = label("", 13f, p.muted).also { progressCard.addView(it.margins(top = 4)) }
        progressCard.addView(actionButton("Annulla", p, primary = false) { Work.cancel.set(true) })
        root.addView(progressCard)

        // Esito dell'ultima operazione
        resultCard = card(p).apply { visibility = View.GONE }
        resultCard.addView(label("Referto", 16f, p.text, bold = true))
        resultText = label("", 14f, p.text).also { resultCard.addView(it.margins(top = 6)) }
        root.addView(resultCard)

        // Minacce
        val th = card(p)
        threatTitle = label("Minacce rilevate", 18f, p.text, bold = true).also { th.addView(it) }
        threatList = vbox().also { th.addView(it) }
        root.addView(th)

        // Link e messaggi
        val lk = card(p)
        lk.addView(label("Link e messaggi", 18f, p.text, bold = true))
        linkStatus = label("", 13f, p.muted).also { lk.addView(it.margins(top = 6)) }
        lk.addView(actionButton("🔗  Controlla un link o un messaggio", p) { LinkCheckActivity.open(this) })
        linkEnableBox = vbox().apply {
            addView(label(
                "Attivando il controllo dei messaggi, il Dottor B legge i link nelle notifiche (SMS, WhatsApp, email…) e ti avvisa se portano a siti truffa. " +
                    "Il testo resta sul tablet: non viene salvato né inviato.",
                13f, p.muted,
            ).margins(top = 10))
            addView(actionButton("Attiva il controllo dei messaggi", p, primary = false) { askLinkGuard() })
        }
        lk.addView(linkEnableBox)
        root.addView(lk)

        // Protezione in tempo reale
        val rt = card(p)
        val row = hbox()
        row.addView(label("Protezione in tempo reale", 18f, p.text, bold = true),
            LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
        realtimeSwitch = Switch(this).apply {
            setOnCheckedChangeListener { _, on ->
                if (prefs.realtime != on) { prefs.realtime = on; RealtimeService.sync(this@MainActivity); render() }
            }
        }
        row.addView(realtimeSwitch)
        rt.addView(row)
        rt.addView(label(
            "Il Dottor B visita subito ogni app installata o aggiornata e i nuovi file in Download. " +
                "Mostra una notifica fissa. Anche se disattivata, le nuove app vengono controllate ogni 30 minuti circa.",
            13f, p.muted,
        ).margins(top = 6))
        fileAccessBox = vbox().apply {
            addView(label("Per visitare la cartella Download serve l'accesso ai file.", 13f, p.warn).margins(top = 10))
            addView(actionButton("Consenti accesso ai file", p, primary = false) { requestFileAccess() })
        }
        rt.addView(fileAccessBox)
        root.addView(rt)

        root.addView(actionButton("⚙  Impostazioni", p, primary = false) { openSettings() }.margins(top = 0))
        root.addView(label(
            "Fonti: hash di MalwareBazaar (abuse.ch), regole YARA Forge, indicatori di app spia di Echap (stalkerware-indicators). " +
                "Dottor B Shield riconosce solo minacce già catalogate: tieni attivo anche Google Play Protect.",
            12f, p.muted,
        ).margins(top = 14))
        root.addView(actionButton("⬇  Cerca aggiornamenti dell'app", p, primary = false) {
            it.bbshield.antivirus.update.AppUpdater.check(this)
        }.margins(top = 10))
        // Nelle versioni riservate allo sviluppatore l'ingresso non è indicato: servono 7 tocchi ravvicinati.
        var taps = 0
        var lastTap = 0L
        val versionText = if (DevAccess.LOCKED || DevAccess.PUBLIC_BUILD) "Versione ${appVersion()}" else "Versione ${appVersion()}  ·  🔒 Diagnostica"
        root.addView(label(versionText, 13f, if (DevAccess.LOCKED || DevAccess.PUBLIC_BUILD) p.muted else p.accent, bold = !(DevAccess.LOCKED || DevAccess.PUBLIC_BUILD)).apply {
            gravity = Gravity.CENTER
            setPadding(0, dp(14), 0, dp(14))
            setOnClickListener {
                val now = System.currentTimeMillis()
                taps = if (now - lastTap < 1500) taps + 1 else 1
                lastTap = now
                if (DevAccess.PUBLIC_BUILD) return@setOnClickListener
                if (!DevAccess.LOCKED || taps >= 7) {
                    taps = 0
                    startActivity(Intent(this@MainActivity, DiagActivity::class.java))
                }
            }
        }.margins(top = 6))
        return root
    }

    /** Riquadro con un numero grande e una didascalia; restituisce il campo del numero. */
    private fun statTile(parent: LinearLayout, caption: String, last: Boolean): TextView {
        val tile = vbox().apply {
            setPadding(dp(12), dp(12), dp(12), dp(12))
            background = rounded(p.card, 16, p.border)
        }
        val value = label("…", 18f, p.text, bold = true).apply { maxLines = 1 }
        tile.addView(value)
        tile.addView(label(caption, 12f, p.muted).apply { maxLines = 1 })
        parent.addView(tile, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
            .apply { if (!last) rightMargin = dp(10) })
        return value
    }

    /** Pulsante quadrato con icona sopra e testo sotto. */
    private fun actionTile(parent: LinearLayout, icon: String, text: String, last: Boolean, onClick: () -> Unit): View {
        val tile = vbox().apply {
            gravity = Gravity.CENTER
            setPadding(dp(8), dp(14), dp(8), dp(14))
            background = rounded(p.card, 16, p.border)
            isClickable = true
            isFocusable = true
            setOnClickListener { onClick() }
        }
        tile.addView(label(icon, 24f, p.text).apply { gravity = Gravity.CENTER })
        tile.addView(label(text, 13f, p.accent, bold = true).apply { gravity = Gravity.CENTER; maxLines = 1 }.margins(top = 4))
        parent.addView(tile, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
            .apply { if (!last) rightMargin = dp(10) })
        return tile
    }

    private fun askLinkGuard() {
        val cn = LinkGuardService.component(this)
        AlertDialog.Builder(this)
            .setTitle("Controllo dei messaggi")
            .setMessage(
                "Nella schermata che si apre, attiva \"Dottor B Shield\" e conferma.\n\n" +
                    "Se l'opzione è grigia e non si può toccare, Android la blocca per le app installate da file: " +
                    "premi \"Informazioni app\", tocca il menu ⋮ in alto a destra, scegli \"Consenti impostazioni con restrizioni\" e riprova."
            )
            .setPositiveButton("Apri") { _, _ ->
                try {
                    if (Build.VERSION.SDK_INT >= 30) {
                        startActivity(Intent(Settings.ACTION_NOTIFICATION_LISTENER_DETAIL_SETTINGS)
                            .putExtra(Settings.EXTRA_NOTIFICATION_LISTENER_COMPONENT_NAME, cn.flattenToString()))
                    } else {
                        startActivity(Intent(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS))
                    }
                } catch (e: Exception) {
                    startActivity(Intent(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS))
                }
            }
            .setNeutralButton("Informazioni app") { _, _ ->
                startActivity(Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:$packageName")))
            }
            .setNegativeButton("Annulla", null).show()
    }

    private fun openSettings() = startActivity(Intent(this, SettingsActivity::class.java))

    // ------------------------------------------------------------------ stato e lista minacce

    private fun refreshCounts() {
        bg.execute {
            hashCount = db.hashCount()
            ruleCount = try {
                // Le regole si compilano solo se servono: all'avvio basta il numero salvato.
                val store = RuleStore(this)
                val eng = store.cachedEngine() ?: if (prefs.ruleCount < 0 && store.files().isNotEmpty()) store.engine() else null
                // Toglie dall'elenco le segnalazioni di regole non più attive (scartate o disattivate).
                if (eng != null && eng.ruleCount > 0) {
                    val n = db.removeYaraThreatsNotIn(eng.ruleNames - prefs.disabledRules)
                    if (n > 0) it.bbshield.antivirus.data.DiagLog.log("scan", "Tolte $n segnalazioni di regole non più attive")
                }
                eng?.ruleCount ?: maxOf(prefs.ruleCount, 0)
            } catch (e: Exception) { 0 }
            runOnUiThread { render() }
        }
    }

    private fun dateTime(t: Long): String =
        DateFormat.getDateTimeInstance(DateFormat.SHORT, DateFormat.SHORT).format(Date(t))

    private fun ago(t: Long): String {
        if (t == 0L) return "mai"
        val min = (System.currentTimeMillis() - t) / 60000
        return when {
            min < 60 -> "ora"
            min < 24 * 60 -> "${min / 60} h fa"
            else -> "${min / (24 * 60)} g fa"
        }
    }

    private fun render() {
        if (crashMode) return
        val busy = Work.running
        actionViews.forEach { it.isEnabled = busy == null; it.alpha = if (busy == null) 1f else 0.45f }

        // Numeri delle firme
        statHashes.text = if (hashCount < 0) "…" else "%,d".format(hashCount)
        statRules.text = if (ruleCount < 0) "…" else ruleCount.toString()
        statUpdated.text = ago(prefs.lastUpdate)
        updateNote.text = prefs.lastUpdateResult
        updateNote.visibility = if (prefs.lastUpdateResult.isBlank()) View.GONE else View.VISIBLE
        keyBanner.visibility = if (prefs.authKey.isBlank()) View.VISIBLE else View.GONE

        // Avanzamento
        if (busy != null) {
            progressCard.visibility = View.VISIBLE
            progressTitle.text = busy
            val pr = Work.progress
            if (pr != null && pr.total > 0) {
                progressBar.isIndeterminate = false
                progressBar.max = pr.total
                progressBar.progress = pr.done
                progressText.text = "${minOf(pr.done + 1, pr.total)} di ${pr.total} · ${pr.label}"
            } else {
                progressBar.isIndeterminate = true
                progressText.text = Work.message ?: "Un attimo…"
            }
        } else {
            progressCard.visibility = View.GONE
        }
        resultText.text = Work.lastResult ?: ""
        resultCard.visibility = if (Work.lastResult == null || busy != null) View.GONE else View.VISIBLE

        // Protezione
        realtimeSwitch.isChecked = prefs.realtime
        val guard = LinkGuardService.isEnabled(this)
        linkStatus.text = (if (guard) "✓ Controllo dei link nei messaggi attivo" else "Controllo dei link nei messaggi non attivo") +
            (if (prefs.linkInfo.isNotBlank()) "\nElenchi: ${prefs.linkInfo}" else "\nElenchi non ancora scaricati: premi \"Aggiorna firme\"")
        linkStatus.setTextColor(if (guard) p.accent else p.muted)
        linkEnableBox.visibility = if (guard) View.GONE else View.VISIBLE
        fileAccessBox.visibility = if (scans.hasFileAccess()) View.GONE else View.VISIBLE

        // Minacce e stato generale
        // Durante una scansione la schermata si aggiorna molte volte al secondo: elenco e storico
        // si rileggono dal database solo a operazione finita.
        val threats = if (busy == null || shownThreats == null) db.threats().also {
            val visit = db.lastHistory()
            if (it != shownThreats || visit != lastVisit) { shownThreats = it; lastVisit = visit; renderThreats(it) }
        } else shownThreats!!
        val last = lastVisit
        val malware = threats.any { it.severity == "MALWARE" }
        val colors: IntArray
        when {
            malware -> {
                colors = p.heroDanger
                heroStatus.text = "Trovato malware noto"
                heroSub.text = "Guarda \"Minacce rilevate\" qui sotto e rimuovilo."
            }
            threats.isNotEmpty() -> {
                colors = p.heroWarn
                heroStatus.text = "Qualcosa da verificare"
                heroSub.text = "Ci sono elementi sospetti: controllali qui sotto."
            }
            prefs.lastUpdate == 0L || ruleCount == 0 && hashCount == 0L -> {
                colors = p.heroWarn
                heroStatus.text = "Firme da scaricare"
                heroSub.text = "Premi \"Aggiorna firme\" per cominciare."
            }
            System.currentTimeMillis() - prefs.lastUpdate > 3L * 24 * 3600 * 1000 -> {
                colors = p.heroWarn
                heroStatus.text = "Firme da aggiornare"
                heroSub.text = "Non sono aggiornate da più di 3 giorni."
            }
            else -> {
                colors = p.heroOk
                heroStatus.text = "Tutto a posto"
                heroSub.text = if (last == null) "Nessuna visita ancora: avvia una scansione."
                else "Ultima visita: ${dateTime(last[0])} · ${last[1]} elementi"
            }
        }
        hero.background = GradientDrawable(GradientDrawable.Orientation.TL_BR, colors).apply {
            cornerRadius = dp(24).toFloat()
        }
    }

    private fun renderThreats(threats: List<ThreatRow>) {
        threatList.removeAllViews()
        if (threats.isEmpty()) {
            threatTitle.text = "Minacce rilevate"
            val last = db.lastHistory()
            threatList.addView(label(
                if (last == null) "Nessuna scansione eseguita."
                else "✓ Nessuna minaccia. Ultima scansione: ${dateTime(last[0])}, ${last[1]} elementi analizzati.",
                14f, p.muted,
            ).margins(top = 6))
            return
        }
        val groups = threats.groupBy { it.location }
        threatTitle.text = "Minacce rilevate (${groups.size})"
        for ((location, rows) in groups) {
            val first = rows.first()
            val isMalware = rows.any { it.severity == "MALWARE" }
            val color = if (isMalware) p.danger else p.warn
            val box = vbox(14).apply { background = rounded(p.tint(color, 0x1F), 16, p.tint(color, 0x66)) }
            box.addView(label(if (isMalware) "MALWARE NOTO" else "SOSPETTO", 11f, color, bold = true))
            box.addView(label(first.title, 16f, p.text, bold = true).margins(top = 2))
            box.addView(label((if (first.kind == "app") "App: " else "File: ") + location, 12f, p.muted))
            for (r in rows) {
                box.addView(label("• ${r.name} (${r.engine}, ${r.source})\n  ${r.description}", 13f, p.text).margins(top = 6))
            }
            if (!isMalware) {
                box.addView(label(
                    "Le regole YARA sono euristiche: possono dare falsi positivi. Verifica l'app prima di rimuoverla.",
                    12f, p.muted,
                ).margins(top = 6))
            }
            val actions = hbox()
            val remove = actionButton(if (first.kind == "app") "Disinstalla" else "Elimina file", p) { removeThreat(first) }
            val ignore = actionButton("Ignora", p, primary = false) { ignoreThreat(first) }
            actions.addView(remove, LinearLayout.LayoutParams(0, dp(46), 1f).apply { rightMargin = dp(8); topMargin = dp(10) })
            actions.addView(ignore, LinearLayout.LayoutParams(0, dp(46), 1f).apply { topMargin = dp(10) })
            box.addView(actions)
            threatList.addView(box.margins(top = 12))
        }
    }

    /** Le app disinstallate e i file eliminati spariscono dalla lista. */
    private fun cleanupRemovedThreats() {
        for (t in db.threats()) {
            val gone = if (t.kind == "app") {
                try { packageManager.getPackageInfo(t.location, 0); false } catch (e: PackageManager.NameNotFoundException) { true }
            } else {
                t.location.startsWith("/") && !File(t.location).exists()
            }
            if (gone) db.removeThreatsAt(t.location)
        }
    }

    private fun removeThreat(t: ThreatRow) {
        if (t.kind == "app") {
            startActivity(Intent(Intent.ACTION_DELETE, Uri.parse("package:${t.location}")))
            return
        }
        val f = File(t.location)
        if (!t.location.startsWith("/") || !f.exists()) {
            AlertDialog.Builder(this)
                .setMessage("Il file \"${t.title}\" è stato scelto con il selettore: eliminalo dall'app File. Lo tolgo dalla lista?")
                .setPositiveButton("Togli") { _, _ -> db.removeThreatsAt(t.location); render() }
                .setNegativeButton("Annulla", null).show()
            return
        }
        AlertDialog.Builder(this)
            .setTitle("Eliminare il file?")
            .setMessage(t.location)
            .setPositiveButton("Elimina") { _, _ ->
                if (f.delete()) db.removeThreatsAt(t.location)
                render()
            }
            .setNegativeButton("Annulla", null).show()
    }

    private fun ignoreThreat(t: ThreatRow) {
        AlertDialog.Builder(this)
            .setTitle("Ignorare \"${t.title}\"?")
            .setMessage("Questa versione esatta non verrà più segnalata. Fallo solo se sei sicuro che sia affidabile. Puoi annullare dalle impostazioni.")
            .setPositiveButton("Ignora") { _, _ -> db.allow(t.sha256, t.title); render() }
            .setNegativeButton("Annulla", null).show()
    }

    // ------------------------------------------------------------------ azioni

    private fun startUpdate() {
        Work.start("Aggiornamento firme") {
            val r = SignatureUpdater.run(applicationContext) { Work.say(it) }
            hashCount = r.totalHashes
            ruleCount = r.rulesLoaded
            "Aggiornamento completato: " + r.summary()
        }
    }

    private fun startAppScan() {
        Work.start("Analisi delle app") {
            val r = scans.scanInstalledApps(Work.cancel) { Work.update(it) }
            describe(r, "app")
        }
    }

    private fun startDownloadScan() {
        if (!scans.hasFileAccess()) { requestFileAccess(); return }
        Work.start("Visita della cartella Download") {
            val r = scans.scanDirectory(scans.downloadDir(), Work.cancel) { Work.update(it) }
            describe(r, "file")
        }
    }

    private fun describe(r: ScanManager.Report, what: String): String = buildString {
        append(if (r.cancelled) "Scansione annullata. " else "Scansione completata. ")
        append("${r.scanned} $what analizzat${if (what == "app") "e" else "i"} in ${r.durationMs / 1000} s. ")
        append(
            when {
                r.findings.isEmpty() -> "Nessuna minaccia."
                else -> "${r.findings.size} da verificare: vedi \"Minacce rilevate\"."
            }
        )
        if (r.skipped > 0) append(" ${r.skipped} erano invariate dall'ultima visita e non sono state rilette.")
        if (r.errors > 0) append(" (${r.errors} elementi non leggibili)")
    }

    private fun pickFile() {
        val i = Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            type = "*/*"
        }
        startActivityForResult(i, REQ_PICK)
    }

    @Deprecated("API di sistema senza AndroidX")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == REQ_PICK && resultCode == RESULT_OK) {
            val uri = data?.data ?: return
            Work.start("Analisi del file") {
                val f = scans.scanUri(uri)
                if (f == null) "File analizzato: nessuna minaccia."
                else "Minaccia nel file ${f.title}: ${f.detections.joinToString { it.name }}"
            }
        }
    }

    private fun requestFileAccess() {
        if (Build.VERSION.SDK_INT >= 30) {
            try {
                startActivity(Intent(Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION, Uri.parse("package:$packageName")))
            } catch (e: Exception) {
                startActivity(Intent(Settings.ACTION_MANAGE_ALL_FILES_ACCESS_PERMISSION))
            }
        } else {
            requestPermissions(arrayOf(Manifest.permission.READ_EXTERNAL_STORAGE), REQ_FILES)
        }
    }

    override fun onRequestPermissionsResult(requestCode: Int, permissions: Array<out String>, grantResults: IntArray) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        render()
    }

    /** Mostra l'errore che ha chiuso l'app, da copiare e inviare per la correzione. */
    private fun showCrash(file: File) {
        crashMode = true
        val text = try { file.readText() } catch (e: Exception) { "Errore illeggibile" }
        val root = vbox()
        root.addView(label("Dottor B Shield si è chiuso per un errore", 20f, p.danger, bold = true))
        root.addView(label("Copia il testo qui sotto e invialo a chi ti aiuta a sviluppare l'app.", 14f, p.muted).margins(top = 6, bottom = 8))
        root.addView(actionButton("Copia errore", p) {
            val cm = getSystemService(android.content.ClipboardManager::class.java)
            cm.setPrimaryClip(android.content.ClipData.newPlainText("Errore Dottor B Shield", text))
            android.widget.Toast.makeText(this, "Copiato", android.widget.Toast.LENGTH_SHORT).show()
        })
        root.addView(actionButton("Riprova ad avviare", p, primary = false) {
            file.delete()
            recreate()
        })
        root.addView(label(text, 12f, p.text).apply { setTextIsSelectable(true) }.margins(top = 12))
        setContentView(screen(p, root))
    }

    override fun onDestroy() {
        bg.shutdown()
        super.onDestroy()
    }

    companion object {
        private const val REQ_NOTIF = 1
        private const val REQ_FILES = 2
        private const val REQ_PICK = 3
    }
}
