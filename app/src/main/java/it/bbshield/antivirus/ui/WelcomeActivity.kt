package it.bbshield.antivirus.ui

import android.app.Activity
import android.app.AlertDialog
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.graphics.drawable.GradientDrawable
import android.net.Uri
import android.os.Bundle
import android.text.InputType
import android.view.Gravity
import android.widget.EditText
import android.widget.ImageView
import android.widget.LinearLayout
import it.bbshield.antivirus.R
import it.bbshield.antivirus.data.Prefs

/**
 * Guida del primo avvio: spiega cosa fa l'app e come ottenere la Auth-Key gratuita di abuse.ch.
 * Ogni utente usa la propria chiave; l'app funziona anche senza.
 */
class WelcomeActivity : Activity() {

    private lateinit var p: Palette
    private lateinit var prefs: Prefs
    private var page = 0
    private var keyField: EditText? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        p = Palette(this)
        prefs = Prefs(this)
        page = savedInstanceState?.getInt("page") ?: if (intent.getBooleanExtra(EXTRA_KEY_PAGE, false)) 1 else 0
        show()
    }

    override fun onSaveInstanceState(out: Bundle) {
        super.onSaveInstanceState(out)
        out.putInt("page", page)
    }

    @Deprecated("Activity semplice senza AndroidX")
    override fun onBackPressed() {
        if (page == 1 && !intent.getBooleanExtra(EXTRA_KEY_PAGE, false)) { page = 0; show() } else done()
    }

    private fun show() {
        val root = vbox()
        if (page == 0) intro(root) else keyPage(root)
        setContentView(screen(p, root))
    }

    private fun mascot(root: LinearLayout) {
        val img = ImageView(this).apply {
            setImageResource(R.drawable.mascot)
            background = GradientDrawable().apply { shape = GradientDrawable.OVAL; setColor(p.tint(p.accent)) }
            setPadding(dp(8), dp(8), dp(8), dp(8))
            contentDescription = "Dottor B, la scimmietta dottore"
        }
        val box = LinearLayout(this).apply { gravity = Gravity.CENTER }
        box.addView(img, LinearLayout.LayoutParams(dp(120), dp(120)))
        root.addView(box.margins(top = 16, bottom = 12))
    }

    private fun intro(root: LinearLayout) {
        mascot(root)
        root.addView(label("Benvenuto in Dottor B Shield", 24f, p.text, bold = true).apply { gravity = Gravity.CENTER })
        root.addView(label("Antivirus gratuito basato su firme pubbliche", 14f, p.muted).apply { gravity = Gravity.CENTER }.margins(top = 4, bottom = 18))
        val c = card(p)
        c.addView(label("Cosa fa il Dottor B", 17f, p.text, bold = true))
        c.addView(label(
            "🔍  Analizza le app installate e i file in Download\n" +
                "🧬  Le confronta con hash di malware noti, regole YARA e indicatori di app spia\n" +
                "🔗  Controlla i link nei messaggi e ti avvisa dei siti truffa\n" +
                "🔄  Aggiorna da solo le firme ogni giorno",
            14f, p.text,
        ).margins(top = 8))
        root.addView(c)
        val c2 = card(p)
        c2.addView(label("La tua privacy", 17f, p.text, bold = true))
        c2.addView(label(
            "Le analisi avvengono sul dispositivo. Nessun file, nessun elenco di app e nessun messaggio viene inviato. " +
                "L'app scarica soltanto gli elenchi pubblici delle minacce.",
            14f, p.muted,
        ).margins(top = 6))
        c2.addView(actionButton("Leggi l'informativa sulla privacy", p, primary = false) { openUrl(PRIVACY_URL) })
        root.addView(c2)
        root.addView(actionButton("Avanti", p) { page = 1; show() })
    }

    private fun keyPage(root: LinearLayout) {
        root.addView(label("La tua Auth-Key gratuita", 22f, p.text, bold = true).margins(top = 8))
        root.addView(label(
            "Gli hash di MalwareBazaar e i link pericolosi di URLhaus sono offerti gratis da abuse.ch, " +
                "ma per scaricarli serve una chiave personale (Auth-Key). Si crea in un paio di minuti.",
            14f, p.muted,
        ).margins(top = 6, bottom = 14))

        val c = card(p)
        c.addView(label("Come ottenerla", 17f, p.text, bold = true))
        c.addView(label(
            "1.  Tocca \"Apri auth.abuse.ch\" qui sotto.\n" +
                "2.  Accedi o crea un account gratuito.\n" +
                "3.  Nella pagina del tuo profilo genera la Auth-Key e copiala.\n" +
                "4.  Torna qui, tocca \"Incolla\" e poi \"Salva e inizia\".",
            14f, p.text,
        ).margins(top = 8))
        c.addView(actionButton("Apri auth.abuse.ch", p, primary = false) {
            try { startActivity(Intent(Intent.ACTION_VIEW, Uri.parse("https://auth.abuse.ch/"))) } catch (_: Exception) { }
        })
        root.addView(c)

        val k = card(p)
        k.addView(label("La tua chiave", 17f, p.text, bold = true))
        val field = EditText(this).apply {
            setText(prefs.authKey)
            hint = "Incolla qui la Auth-Key"
            isSingleLine = true
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS or InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD
            setTextColor(p.text)
            setHintTextColor(p.muted)
            textSize = 14f
            setPadding(dp(14), dp(12), dp(14), dp(12))
            background = rounded(p.bg, 12, p.border)
        }
        keyField = field
        k.addView(field.margins(top = 10))
        k.addView(actionButton("📋  Incolla", p, primary = false) {
            val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
            val t = cm.primaryClip?.takeIf { it.itemCount > 0 }?.getItemAt(0)?.coerceToText(this)?.toString()?.trim()
            if (t.isNullOrEmpty()) toastDialog("Gli appunti sono vuoti: copia prima la chiave dalla pagina di abuse.ch.")
            else field.setText(t)
        })
        k.addView(label("La chiave resta solo su questo dispositivo e viene usata soltanto per scaricare gli elenchi da abuse.ch.", 12f, p.muted).margins(top = 10))
        root.addView(k)

        root.addView(actionButton("Salva e inizia", p) { save() })
        root.addView(actionButton("Salta, lo farò dopo", p, primary = false) { done() })
        root.addView(label(
            "Anche senza chiave il Dottor B funziona: usa le regole YARA, gli indicatori di app spia, il punteggio di rischio e gli elenchi di siti truffa. " +
                "Puoi aggiungere la chiave quando vuoi da Impostazioni.",
            12f, p.muted,
        ).margins(top = 12, bottom = 8))
    }

    private fun save() {
        val v = keyField?.text?.toString()?.trim().orEmpty()
        if (v.isEmpty()) { toastDialog("Incolla prima la chiave, oppure tocca \"Salta, lo farò dopo\"."); return }
        if (!looksLikeKey(v)) {
            AlertDialog.Builder(this)
                .setMessage("Questa non sembra una Auth-Key di abuse.ch (di solito è una lunga sequenza di lettere e numeri, senza spazi). Salvarla lo stesso?")
                .setPositiveButton("Salva") { _, _ -> prefs.authKey = v; done() }
                .setNegativeButton("Correggi", null).show()
            return
        }
        prefs.authKey = v
        done()
    }

    private fun done() {
        prefs.onboarded = true
        finish()
    }

    private fun toastDialog(m: String) {
        AlertDialog.Builder(this).setMessage(m).setPositiveButton("OK", null).show()
    }

    companion object {
        const val EXTRA_KEY_PAGE = "keyPage"
        fun looksLikeKey(v: String) = Regex("[A-Za-z0-9_-]{24,128}").matches(v)
    }
}
