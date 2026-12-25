package it.bbshield.antivirus.ui

import android.app.Activity
import android.app.AlertDialog
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.text.InputType
import android.view.Gravity
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.Switch
import android.widget.TextView
import it.bbshield.antivirus.data.Prefs
import it.bbshield.antivirus.data.RuleStore
import it.bbshield.antivirus.data.SignatureDb

class SettingsActivity : Activity() {

    private companion object { const val ARCHIVE_TASK = "Archivio MalwareBazaar" }

    private lateinit var p: Palette
    private lateinit var prefs: Prefs
    private lateinit var key: EditText
    private lateinit var families: EditText
    private lateinit var ruleUrls: EditText
    private lateinit var hashUrls: EditText
    private lateinit var online: Switch
    private lateinit var system: Switch
    private lateinit var defaultRules: Switch
    private lateinit var ruleReport: TextView
    private lateinit var archiveStatus: TextView
    private lateinit var archiveUrl: EditText
    private lateinit var archiveButton: android.view.View

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        p = Palette(this)
        prefs = Prefs(this)
        setContentView(screen(p, build()))
        loadRuleReport()
    }

    private fun build(): LinearLayout {
        val root = vbox()
        root.addView(label("Impostazioni", 26f, p.text, bold = true).margins(bottom = 16))

        // MalwareBazaar
        val mb = card(p)
        mb.addView(label("MalwareBazaar (abuse.ch)", 18f, p.text, bold = true))
        mb.addView(label(
            "Serve una Auth-Key gratuita: registrati su auth.abuse.ch (anche con account Google o GitHub) e copia la chiave qui.",
            13f, p.muted,
        ).margins(top = 6))
        key = edit(prefs.authKey, "Auth-Key", singleLine = true).also { mb.addView(it) }
        mb.addView(actionButton("Come ottenere la chiave (guida)", p, primary = false) {
            startActivity(Intent(this, WelcomeActivity::class.java).putExtra(WelcomeActivity.EXTRA_KEY_PAGE, true))
        })
        mb.addView(actionButton("Apri auth.abuse.ch", p, primary = false) {
            startActivity(Intent(Intent.ACTION_VIEW, Uri.parse("https://auth.abuse.ch/")))
        })
        online = switchRow(mb, "Verifica online degli APK", prefs.onlineLookup,
            "Se un'app non è nel database locale, invia il suo hash (mai il file) a MalwareBazaar.")
        mb.addView(label("Famiglie malware da scaricare (una per riga, aggiornate ogni 7 giorni)", 13f, p.muted).margins(top = 12))
        families = edit(prefs.families.joinToString("\n"), "Nome famiglia, una per riga", singleLine = false).also { mb.addView(it) }
        root.addView(mb)

        // Regole YARA
        val yr = card(p)
        yr.addView(label("Regole", 18f, p.text, bold = true))
        defaultRules = switchRow(yr, "Regole Android di YARA Forge", prefs.useDefaultRules,
            "Raccolta curata di regole pubbliche, aggiornata ogni settimana. Gli indicatori di app spia (Echap) sono sempre attivi.")
        yr.addView(label("URL di regole aggiuntive (.yar, uno per riga, solo https)", 13f, p.muted).margins(top = 12))
        ruleUrls = edit(prefs.extraRuleUrls.joinToString("\n"), "https://…/regole.yar", singleLine = false).also { yr.addView(it) }
        ruleReport = label("Caricamento resoconto regole…", 12f, p.muted).also { yr.addView(it.margins(top = 10)) }
        root.addView(yr)

        // Liste hash aggiuntive
        val hl = card(p)
        hl.addView(label("Liste di hash aggiuntive", 18f, p.text, bold = true))
        hl.addView(label(
            "URL di file di testo con un hash per riga (SHA-256 o MD5), oppure database hash di ClamAV (.hsb / .hdb).",
            13f, p.muted,
        ).margins(top = 6))
        hashUrls = edit(prefs.extraHashUrls.joinToString("\n"), "https://…/hash.txt", singleLine = false).also { hl.addView(it) }
        root.addView(hl)

        // Archivio storico di MalwareBazaar
        val ar = card(p)
        ar.addView(label("Archivio storico MalwareBazaar", 18f, p.text, bold = true))
        ar.addView(label(
            "L'aggiornamento normale scarica solo gli ultimi APK malevoli. Qui puoi importare tutti quelli raccolti negli anni. " +
                "È un download grande, da fare una volta: usa il Wi-Fi e resta su questa schermata finché finisce.",
            13f, p.muted,
        ).margins(top = 6))
        archiveStatus = label("", 13f, p.text).also { ar.addView(it.margins(top = 8)) }
        archiveButton = actionButton("Importa l'archivio", p) { startArchive() }
        ar.addView(archiveButton)
        ar.addView(label("Indirizzo dell'archivio (facoltativo). Se l'importazione non trova il file: accedi a bazaar.abuse.ch/export, copia il link del \"Full data dump\" in CSV e incollalo qui.", 12f, p.muted).margins(top = 12))
        archiveUrl = edit(prefs.bazaarArchiveUrl, "https://mb-api.abuse.ch/v2/files/exports/…", singleLine = true).also { ar.addView(it) }
        root.addView(ar)

        // Scansione
        val sc = card(p)
        sc.addView(label("Scansione", 18f, p.text, bold = true))
        system = switchRow(sc, "Includi app di sistema", prefs.includeSystemApps,
            "Più lento. Le app di sistema aggiornate dal Play Store sono sempre incluse.")
        val allowed = SignatureDb.get(this).allowlistCount()
        sc.addView(actionButton("Svuota elenco elementi ignorati ($allowed)", p, primary = false) {
            AlertDialog.Builder(this)
                .setMessage("Gli elementi ignorati torneranno a essere segnalati alla prossima scansione.")
                .setPositiveButton("Svuota") { _, _ -> SignatureDb.get(this).clearAllowlist(); recreate() }
                .setNegativeButton("Annulla", null).show()
        })
        root.addView(sc)

        if (!it.bbshield.antivirus.DevAccess.LOCKED && !it.bbshield.antivirus.DevAccess.PUBLIC_BUILD) root.addView(actionButton("🔒  Diagnostica (versione ${appVersion()})", p, primary = false) {
            startActivity(Intent(this, DiagActivity::class.java))
        }.margins(top = 0, bottom = 14))
        root.addView(label("Le modifiche si salvano automaticamente. Premi \"Aggiorna firme\" per applicare nuove fonti.", 12f, p.muted))

        // Fonti, licenze e privacy
        val info = card(p)
        (info.layoutParams as LinearLayout.LayoutParams).topMargin = dp(14)
        info.addView(label("Fonti e licenze", 18f, p.text, bold = true))
        info.addView(label(
            "• Hash di malware: MalwareBazaar di abuse.ch\n" +
                "• Link che scaricano malware: URLhaus di abuse.ch\n" +
                "• Regole YARA: YARA Forge (YARAHQ); ogni regola mantiene autore e licenza indicati nei suoi dati, mostrati nei rilevamenti\n" +
                "• Indicatori di app spia: Echap, stalkerware-indicators, licenza Creative Commons Attribuzione 4.0\n" +
                "• Domini di phishing: Phishing.Database, licenza MIT\n" +
                "• Link di phishing: feed comunitario di OpenPhish, uso non commerciale\n" +
                "Dottor B Shield è gratuita e senza pubblicità. Le fonti non sono affiliate all'app e non la sponsorizzano.",
            13f, p.muted,
        ).margins(top = 6))
        info.addView(actionButton("Informativa sulla privacy", p, primary = false) { openUrl(PRIVACY_URL) })
        root.addView(info)
        return root
    }

    private fun edit(value: String, hint: String, singleLine: Boolean): EditText = EditText(this).apply {
        setText(value)
        this.hint = hint
        setTextColor(p.text)
        setHintTextColor(p.muted)
        textSize = 14f
        if (singleLine) {
            isSingleLine = true
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD
        } else {
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_MULTI_LINE or InputType.TYPE_TEXT_VARIATION_URI
            minLines = 2
            maxLines = 8
            gravity = Gravity.TOP or Gravity.START
        }
    }.also { it.margins(top = 6) }

    private fun switchRow(parent: LinearLayout, title: String, checked: Boolean, help: String): Switch {
        val row = hbox()
        row.addView(label(title, 15f, p.text), LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
        val sw = Switch(this).apply { isChecked = checked }
        row.addView(sw)
        parent.addView(row.margins(top = 12))
        parent.addView(label(help, 12f, p.muted))
        return sw
    }

    private fun startArchive() {
        if (prefs.authKey.isBlank() && key.text.isBlank()) {
            AlertDialog.Builder(this).setMessage("Inserisci prima la Auth-Key di abuse.ch qui sopra.").setPositiveButton("OK", null).show()
            return
        }
        prefs.authKey = key.text.toString()
        prefs.bazaarArchiveUrl = archiveUrl.text.toString()
        val go = {
            Work.start(ARCHIVE_TASK) { it.bbshield.antivirus.net.BazaarImporter.run(applicationContext) { m -> Work.say(m) } }
            updateArchive()
        }
        val cm = getSystemService(android.net.ConnectivityManager::class.java)
        if (cm != null && cm.isActiveNetworkMetered) {
            AlertDialog.Builder(this)
                .setTitle("Rete a consumo")
                .setMessage("Non sembri collegato a un Wi-Fi senza limiti e il download può superare i 100 MB. Vuoi procedere lo stesso?")
                .setPositiveButton("Scarica") { _, _ -> go() }
                .setNegativeButton("Annulla", null).show()
        } else {
            go()
        }
    }

    private fun updateArchive() {
        val busy = Work.running
        archiveButton.isEnabled = busy == null
        archiveButton.alpha = if (busy == null) 1f else 0.45f
        archiveStatus.text = when {
            busy == ARCHIVE_TASK -> Work.message ?: "In corso…"
            Work.lastResult?.startsWith("Archivio MalwareBazaar") == true -> Work.lastResult
            prefs.bazaarArchive.isBlank() -> "Non ancora importato."
            else -> "Importato: ${prefs.bazaarArchive}"
        }
    }

    override fun onResume() {
        super.onResume()
        Work.listener = { updateArchive() }
        // La chiave può essere stata inserita nella guida.
        if (key.text.toString().trim() != prefs.authKey) key.setText(prefs.authKey)
        updateArchive()
    }

    private fun loadRuleReport() {
        Thread {
            val text = try {
                val eng = RuleStore(this).engine()
                val skipped = eng.report.flatMap { r -> r.skipped.map { "${r.source}: ${it.first} — ${it.second}" } }
                buildString {
                    append("${eng.ruleCount} regole attive da ${eng.report.size} file.")
                    if (skipped.isNotEmpty()) {
                        append(" ${skipped.size} saltate (costrutti non supportati da questo motore):\n")
                        append(skipped.take(15).joinToString("\n"))
                    }
                }
            } catch (e: Exception) {
                "Resoconto non disponibile: ${e.message}"
            }
            runOnUiThread { ruleReport.text = text }
        }.start()
    }

    override fun onPause() {
        super.onPause()
        Work.listener = null
        prefs.bazaarArchiveUrl = archiveUrl.text.toString()
        prefs.authKey = key.text.toString()
        prefs.onlineLookup = online.isChecked
        prefs.includeSystemApps = system.isChecked
        prefs.useDefaultRules = defaultRules.isChecked
        val newFamilies = families.text.lines().map { it.trim() }.filter { it.isNotEmpty() }
        if (newFamilies != prefs.families) {
            prefs.families = newFamilies
            prefs.lastFamilySync = 0 // al prossimo aggiornamento si scaricano le famiglie modificate
        }
        prefs.extraRuleUrls = ruleUrls.text.lines().map { it.trim() }.filter { it.startsWith("https://") }
        prefs.extraHashUrls = hashUrls.text.lines().map { it.trim() }.filter { it.startsWith("https://") }
    }
}
