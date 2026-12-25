package it.bbshield.antivirus.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import it.bbshield.antivirus.R
import it.bbshield.antivirus.scan.ScanManager
import it.bbshield.antivirus.ui.MainActivity

object Notifier {

    const val CH_THREATS = "minacce"
    const val CH_PROTECTION = "protezione"
    const val CH_UPDATES = "aggiornamenti"
    const val ID_REALTIME = 1

    fun createChannels(ctx: Context) {
        val nm = ctx.getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(
            NotificationChannel(CH_THREATS, "Minacce rilevate", NotificationManager.IMPORTANCE_HIGH)
        )
        nm.createNotificationChannel(
            NotificationChannel(CH_PROTECTION, "Protezione in tempo reale", NotificationManager.IMPORTANCE_LOW).apply {
                setShowBadge(false)
            }
        )
        nm.createNotificationChannel(
            NotificationChannel(CH_UPDATES, "Aggiornamento firme", NotificationManager.IMPORTANCE_LOW)
        )
    }

    private fun openApp(ctx: Context): PendingIntent = PendingIntent.getActivity(
        ctx, 0,
        Intent(ctx, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP),
        PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
    )

    fun realtime(ctx: Context, text: String = "Controllo le nuove app installate e i nuovi download"): Notification =
        Notification.Builder(ctx, CH_PROTECTION)
            .setSmallIcon(R.drawable.ic_shield)
            .setContentTitle("Dottor B Shield: protezione attiva")
            .setContentText(text)
            .setOnlyAlertOnce(true)
            .setContentIntent(openApp(ctx))
            .setOngoing(true)
            .build()

    fun threat(ctx: Context, f: ScanManager.Finding) {
        val what = if (f.kind == "app") "App" else "File"
        val level = if (f.isMalware) "malware noto" else "elementi sospetti"
        val names = f.detections.joinToString(", ") { it.name }
        val n = Notification.Builder(ctx, CH_THREATS)
            .setSmallIcon(R.drawable.ic_shield)
            .setContentTitle("$what con $level: ${f.title}")
            .setContentText(names)
            .setStyle(Notification.BigTextStyle().bigText("$names\nApri Dottor B Shield per rimuoverlo o ignorarlo."))
            .setContentIntent(openApp(ctx))
            .setAutoCancel(true)
            .setCategory(Notification.CATEGORY_ERROR)
            .build()
        post(ctx, f.location.hashCode(), n)
    }

    fun linkAlert(ctx: Context, app: String, v: it.bbshield.antivirus.engine.links.LinkVerdict) {
        val open = PendingIntent.getActivity(
            ctx, v.url.hashCode(),
            Intent(ctx, it.bbshield.antivirus.ui.LinkCheckActivity::class.java)
                .putExtra(Intent.EXTRA_TEXT, v.url)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val title = (if (v.malicious) "Link pericoloso in " else "Link sospetto in ") + app
        val n = Notification.Builder(ctx, CH_THREATS)
            .setSmallIcon(R.drawable.ic_shield)
            .setContentTitle(title)
            .setContentText("${v.host}: non aprirlo")
            .setStyle(Notification.BigTextStyle().bigText("${v.host}\n${v.reason}"))
            .setContentIntent(open)
            .setAutoCancel(true)
            .setCategory(Notification.CATEGORY_ERROR)
            .build()
        post(ctx, v.url.hashCode(), n)
    }

    /** Aggiorna la notifica fissa con l'ultimo elemento controllato (senza suoni). */
    fun realtimeChecked(ctx: Context, what: String, threat: Boolean) {
        val time = java.text.DateFormat.getTimeInstance(java.text.DateFormat.SHORT).format(java.util.Date())
        post(ctx, ID_REALTIME, realtime(ctx, (if (threat) "⚠ Minaccia in: " else "✓ Controllato: ") + "$what · $time"))
    }

    fun info(ctx: Context, title: String, text: String) {
        val n = Notification.Builder(ctx, CH_UPDATES)
            .setSmallIcon(R.drawable.ic_shield)
            .setContentTitle(title)
            .setContentText(text)
            .setStyle(Notification.BigTextStyle().bigText(text))
            .setContentIntent(openApp(ctx))
            .setAutoCancel(true)
            .build()
        post(ctx, 2, n)
    }

    private fun post(ctx: Context, id: Int, n: Notification) {
        try {
            ctx.getSystemService(NotificationManager::class.java).notify(id, n)
        } catch (e: SecurityException) {
            // Permesso notifiche non concesso (Android 13+): nulla da fare.
        }
    }
}
