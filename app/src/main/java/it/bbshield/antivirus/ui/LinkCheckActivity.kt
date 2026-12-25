package it.bbshield.antivirus.ui

import android.app.Activity
import android.content.Intent
import android.os.Bundle
import android.text.InputType
import android.view.View
import android.widget.EditText
import android.widget.LinearLayout
import it.bbshield.antivirus.data.LinkStore
import it.bbshield.antivirus.engine.links.LinkTools

/**
 * Controllo di un link o di un messaggio: si apre dal pulsante nella schermata principale,
 * da "Condividi → Dottor B Shield" in qualsiasi app, o toccando un avviso.
 */
class LinkCheckActivity : Activity() {

    private lateinit var p: Palette
    private lateinit var results: LinearLayout
    private lateinit var input: EditText

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        p = Palette(this)
        val root = vbox()
        root.addView(label("Controllo link", 26f, p.text, bold = true))
        root.addView(label(
            "Incolla un link o un intero messaggio (SMS, WhatsApp, email). Il controllo avviene sul dispositivo: nulla viene inviato.",
            13f, p.muted,
        ).margins(top = 4, bottom = 8))
        input = EditText(this).apply {
            hint = "Link o messaggio"
            setTextColor(p.text); setHintTextColor(p.muted)
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_MULTI_LINE or InputType.TYPE_TEXT_VARIATION_URI
            minLines = 2; maxLines = 6
        }
        root.addView(input)
        root.addView(actionButton("Controlla", p) { check(input.text.toString()) })
        results = vbox().also { root.addView(it.margins(top = 12)) }
        root.addView(actionButton("Chiudi", p, primary = false) { finish() })
        setContentView(screen(p, root))
        handle(intent)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handle(intent)
    }

    private fun handle(i: Intent?) {
        val text = i?.getStringExtra(Intent.EXTRA_TEXT) ?: return
        input.setText(text)
        check(text)
    }

    private fun check(text: String) {
        results.removeAllViews()
        val urls = LinkTools.extractUrls(text)
        if (urls.isEmpty()) {
            results.addView(label("Non ho trovato link in questo testo.", 14f, p.muted))
            return
        }
        Thread {
            val checker = LinkStore(this).checker()
            val verdicts = urls.map { it to checker.check(it) }
            val noLists = checker.domainCount + checker.urlCount == 0
            runOnUiThread {
                if (isFinishing) return@runOnUiThread
                for ((url, v) in verdicts) {
                    val color = when { v == null -> p.accent; v.malicious -> p.danger; else -> p.warn }
                    val box = vbox(14).apply { background = rounded(p.tint(color, 0x1F), 16, p.tint(color, 0x66)) }
                    box.addView(label(
                        when { v == null -> "NESSUN PROBLEMA NOTO"; v.malicious -> "PERICOLOSO: NON APRIRLO"; else -> "SOSPETTO" },
                        12f, color, bold = true,
                    ))
                    box.addView(label(LinkTools.host(url) ?: url, 16f, p.text, bold = true).margins(top = 2))
                    box.addView(label(url.take(200), 12f, p.muted))
                    box.addView(label(
                        v?.reason ?: "Il link non è negli elenchi di siti malevoli e non imita i marchi controllati. Non è una garanzia: se il messaggio chiede dati, codici o pagamenti, diffida comunque.",
                        13f, p.text,
                    ).margins(top = 6))
                    results.addView(box.margins(bottom = 10))
                }
                if (noLists) {
                    results.addView(label(
                        "Gli elenchi dei siti malevoli non sono ancora stati scaricati: per ora funziona solo il controllo dei marchi. Premi \"Aggiorna firme\" nella schermata principale.",
                        12f, p.warn,
                    ))
                }
            }
        }.start()
    }

    companion object {
        fun open(from: Activity, text: String? = null) {
            from.startActivity(Intent(from, LinkCheckActivity::class.java).apply { if (text != null) putExtra(Intent.EXTRA_TEXT, text) })
        }
    }
}
