package it.bbshield.antivirus.ui

import android.app.Activity
import android.content.Context
import android.content.res.Configuration
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.os.Handler
import android.os.Looper
import android.util.TypedValue
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.widget.Button
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import it.bbshield.antivirus.scan.ScanManager
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Interfaccia costruita da codice (nessun layout XML e nessuna libreria):
 * qui ci sono colori e piccoli "mattoncini" riutilizzabili.
 */
class Palette(ctx: Context) {
    val dark = (ctx.resources.configuration.uiMode and Configuration.UI_MODE_NIGHT_MASK) == Configuration.UI_MODE_NIGHT_YES
    val bg = if (dark) Color.parseColor("#0E1512") else Color.parseColor("#F3F7F5")
    val card = if (dark) Color.parseColor("#17201C") else Color.WHITE
    val text = if (dark) Color.parseColor("#E9F0EC") else Color.parseColor("#15201B")
    val muted = if (dark) Color.parseColor("#93A39B") else Color.parseColor("#5C6B64")
    val accent = if (dark) Color.parseColor("#4FD1A5") else Color.parseColor("#17896A")
    /** Colore del testo sopra i pulsanti pieni. */
    val onAccent = if (dark) Color.parseColor("#06281E") else Color.WHITE
    val danger = if (dark) Color.parseColor("#FF8177") else Color.parseColor("#C0392B")
    val warn = if (dark) Color.parseColor("#F2C14E") else Color.parseColor("#A96A12")
    val border = if (dark) Color.parseColor("#25322C") else Color.parseColor("#DFE7E3")

    /** Sfumature della testata secondo lo stato: tutto bene, attenzione, pericolo. */
    val heroOk = intArrayOf(Color.parseColor("#22A682"), Color.parseColor("#0F6F5C"))
    val heroWarn = intArrayOf(Color.parseColor("#E2A23A"), Color.parseColor("#B8700F"))
    val heroDanger = intArrayOf(Color.parseColor("#E5605A"), Color.parseColor("#A92A2A"))

    fun tint(color: Int, alpha: Int = 0x26): Int = (color and 0x00FFFFFF) or (alpha shl 24)
}

fun Context.rounded(color: Int, radiusDp: Int, strokeColor: Int? = null): GradientDrawable = GradientDrawable().apply {
    setColor(color)
    cornerRadius = dp(radiusDp).toFloat()
    if (strokeColor != null) setStroke(dp(1), strokeColor)
}

/** Informativa sulla privacy (pagina pubblica, la stessa indicata su Google Play). */
const val PRIVACY_URL = "https://claude.ai/artifact/XH2euxqxRzDQGrh3zzrRJH"

fun Context.openUrl(url: String) {
    try {
        startActivity(android.content.Intent(android.content.Intent.ACTION_VIEW, android.net.Uri.parse(url))
            .addFlags(android.content.Intent.FLAG_ACTIVITY_NEW_TASK))
    } catch (_: Exception) { }
}

/** Versione dell'app, es. "1.6 (build 7)". */
fun Context.appVersion(): String = try {
    val pi = packageManager.getPackageInfo(packageName, 0)
    @Suppress("DEPRECATION")
    "${pi.versionName} (build ${pi.versionCode})"
} catch (e: Exception) {
    "?"
}

fun Context.dp(v: Int): Int = (v * resources.displayMetrics.density).toInt()

fun Context.vbox(padding: Int = 0): LinearLayout = LinearLayout(this).apply {
    orientation = LinearLayout.VERTICAL
    if (padding > 0) setPadding(dp(padding), dp(padding), dp(padding), dp(padding))
}

fun Context.hbox(): LinearLayout = LinearLayout(this).apply {
    orientation = LinearLayout.HORIZONTAL
    gravity = Gravity.CENTER_VERTICAL
}

fun Context.label(text: CharSequence, sizeSp: Float = 15f, color: Int, bold: Boolean = false): TextView =
    TextView(this).apply {
        this.text = text
        setTextSize(TypedValue.COMPLEX_UNIT_SP, sizeSp)
        setTextColor(color)
        if (bold) typeface = Typeface.create(Typeface.DEFAULT, Typeface.BOLD)
        setLineSpacing(0f, 1.15f)
    }

fun Context.card(p: Palette): LinearLayout = vbox(18).apply {
    background = rounded(p.card, 20, p.border)
    layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT)
        .apply { bottomMargin = dp(14) }
}

fun Context.actionButton(text: String, p: Palette, primary: Boolean = true, onClick: () -> Unit): Button =
    Button(this).apply {
        this.text = text
        isAllCaps = false
        setTextSize(TypedValue.COMPLEX_UNIT_SP, 15f)
        typeface = Typeface.create(Typeface.DEFAULT, Typeface.BOLD)
        setTextColor(if (primary) p.onAccent else p.accent)
        background = if (primary) rounded(p.accent, 14) else rounded(Color.TRANSPARENT, 14, p.accent)
        stateListAnimator = null
        setOnClickListener { onClick() }
        layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(52)).apply { topMargin = dp(10) }
    }

fun View.margins(top: Int = 0, bottom: Int = 0): View {
    val lp = (layoutParams as? LinearLayout.LayoutParams)
        ?: LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT)
    lp.topMargin = context.dp(top); lp.bottomMargin = context.dp(bottom)
    layoutParams = lp
    return this
}

/** ScrollView a tutto schermo che rispetta barre di stato e navigazione (edge-to-edge di Android 15). */
fun Activity.screen(p: Palette, content: LinearLayout): ScrollView {
    val scroll = ScrollView(this).apply {
        setBackgroundColor(p.bg)
        isFillViewport = true
        addView(content)
    }
    val base = dp(16)
    scroll.setOnApplyWindowInsetsListener { v, insets ->
        @Suppress("DEPRECATION")
        // Su tablet il contenuto resta in una colonna centrale, senza allargarsi a tutto schermo.
        val side = maxOf(base, (resources.displayMetrics.widthPixels - dp(680)) / 2)
        content.setPadding(side, base + insets.systemWindowInsetTop, side, base + insets.systemWindowInsetBottom)
        insets
    }
    window.statusBarColor = p.bg
    @Suppress("DEPRECATION")
    window.navigationBarColor = p.bg
    if (!p.dark) {
        @Suppress("DEPRECATION")
        window.decorView.systemUiVisibility = View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR or View.SYSTEM_UI_FLAG_LIGHT_NAVIGATION_BAR
    }
    return scroll
}

/**
 * Esegue un'operazione lunga alla volta (scansione o aggiornamento) in background.
 * Sopravvive alla chiusura della schermata: riaprendo l'app si vede ancora l'avanzamento.
 */
object Work {
    @Volatile var running: String? = null; private set
    @Volatile var progress: ScanManager.Progress? = null
    @Volatile var message: String? = null
    @Volatile var lastResult: String? = null
    val cancel = AtomicBoolean(false)
    var listener: (() -> Unit)? = null

    private val exec = Executors.newSingleThreadExecutor()
    private val main = Handler(Looper.getMainLooper())
    @Volatile private var lastPost = 0L

    fun start(name: String, block: () -> String): Boolean {
        if (running != null) return false
        running = name
        progress = null
        message = null
        cancel.set(false)
        notifyUi()
        exec.execute {
            val result = try { block() } catch (e: Throwable) { "Errore: ${e.message ?: e.javaClass.simpleName}" }
            running = null
            progress = null
            message = null
            lastResult = result
            notifyUi(force = true)
        }
        return true
    }

    fun update(p: ScanManager.Progress) { progress = p; notifyUi() }

    fun say(m: String) { message = m; notifyUi() }

    private fun notifyUi(force: Boolean = false) {
        val now = System.currentTimeMillis()
        if (!force && now - lastPost < 120) return
        lastPost = now
        main.post { listener?.invoke() }
    }
}
