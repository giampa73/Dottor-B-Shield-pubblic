package it.bbshield.antivirus.service

import android.app.Notification
import android.app.NotificationManager
import android.content.ComponentName
import android.content.Context
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import android.service.notification.NotificationListenerService
import android.service.notification.StatusBarNotification
import it.bbshield.antivirus.data.DiagLog
import it.bbshield.antivirus.data.LinkStore
import it.bbshield.antivirus.engine.links.LinkTools
import java.util.concurrent.Executors

/**
 * Controllo dei link nei messaggi: legge il testo delle notifiche (SMS, WhatsApp, Telegram,
 * email...), cerca i link e li confronta con gli elenchi sul dispositivo. Se un link è
 * pericoloso, avvisa con una notifica. Nessun testo viene salvato o inviato: nel registro
 * finisce solo il nome del sito segnalato.
 */
class LinkGuardService : NotificationListenerService() {

    private val exec = Executors.newSingleThreadExecutor()
    /** Link già segnalati di recente, per non ripetere lo stesso avviso. */
    private val recent = object : LinkedHashMap<Long, Boolean>(64, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<Long, Boolean>?) = size > 300
    }

    override fun onListenerConnected() {
        DiagLog.log("link", "Controllo dei link nei messaggi attivo")
    }

    override fun onNotificationPosted(sbn: StatusBarNotification) {
        if (sbn.packageName == packageName) return
        val n = sbn.notification ?: return
        if (n.flags and Notification.FLAG_ONGOING_EVENT != 0) return // musica, navigatore, download...
        val text = collectText(n.extras ?: return)
        if (text.length < 4 || '.' !in text) return
        val app = sbn.packageName
        exec.execute {
            try {
                checked++
                val verdicts = LinkStore(this).checker().checkText(text)
                for (v in verdicts) {
                    val key = LinkTools.fnv64(v.url)
                    if (recent.put(key, true) != null) continue
                    alerts++
                    val label = try {
                        packageManager.getApplicationLabel(packageManager.getApplicationInfo(app, 0)).toString()
                    } catch (e: Exception) { app }
                    DiagLog.log("link", "${if (v.malicious) "Pericoloso" else "Sospetto"} in $label: ${v.host} (${v.source})")
                    Notifier.linkAlert(this, label, v)
                }
            } catch (e: Throwable) {
                DiagLog.log("link", "Errore nel controllo: $e")
            }
        }
    }

    override fun onDestroy() {
        exec.shutdown()
        super.onDestroy()
    }

    private fun collectText(x: Bundle): String {
        val sb = StringBuilder()
        fun add(cs: CharSequence?) { if (!cs.isNullOrBlank()) sb.append(cs).append('\n') }
        add(x.getCharSequence(Notification.EXTRA_TITLE))
        add(x.getCharSequence(Notification.EXTRA_TEXT))
        add(x.getCharSequence(Notification.EXTRA_BIG_TEXT))
        add(x.getCharSequence(Notification.EXTRA_SUB_TEXT))
        add(x.getCharSequence(Notification.EXTRA_SUMMARY_TEXT))
        x.getCharSequenceArray(Notification.EXTRA_TEXT_LINES)?.forEach { add(it) }
        @Suppress("DEPRECATION")
        x.getParcelableArray(Notification.EXTRA_MESSAGES)?.forEach { (it as? Bundle)?.getCharSequence("text")?.let { t -> add(t) } }
        return sb.toString().take(8000)
    }

    companion object {
        @Volatile var checked = 0
        @Volatile var alerts = 0

        fun component(ctx: Context) = ComponentName(ctx, LinkGuardService::class.java)

        fun isEnabled(ctx: Context): Boolean =
            if (Build.VERSION.SDK_INT >= 27) {
                ctx.getSystemService(NotificationManager::class.java).isNotificationListenerAccessGranted(component(ctx))
            } else {
                Settings.Secure.getString(ctx.contentResolver, "enabled_notification_listeners")
                    ?.contains(component(ctx).flattenToString()) == true
            }
    }
}
