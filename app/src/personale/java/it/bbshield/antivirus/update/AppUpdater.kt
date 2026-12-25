package it.bbshield.antivirus.update

import android.app.Activity
import android.app.AlertDialog
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.PackageInstaller
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.provider.Settings
import it.bbshield.antivirus.data.DiagLog
import it.bbshield.antivirus.data.Prefs
import org.json.JSONObject
import java.io.File
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest

/**
 * Versione personale: si aggiorna dalle compilazioni pubblicate sul repository privato di GitHub.
 * Serve un token GitHub di sola lettura, inserito nella Diagnostica: resta solo sul dispositivo.
 * Prima di installare si controlla che il nuovo APK sia firmato con la stessa chiave di questa app.
 */
object AppUpdater {

    private const val RELEASES = "https://api.github.com/repos/giampa73/DottorBShield/releases/latest"
    private val main by lazy { Handler(Looper.getMainLooper()) }

    fun check(act: Activity) {
        val prefs = Prefs(act)
        if (prefs.updateToken.isBlank()) {
            message(act, "Per aggiornare questa versione serve il token di GitHub: inseriscilo nella Diagnostica, alla voce \"Token aggiornamenti\".")
            return
        }
        val wait = AlertDialog.Builder(act).setTitle("Aggiornamenti").setMessage("Controllo se c'è una versione nuova…")
            .setCancelable(false).show()
        Thread {
            val result = try { find(act, prefs.updateToken) } catch (e: Exception) { Result.Error(e.message ?: e.javaClass.simpleName) }
            main.post {
                wait.dismiss()
                if (act.isFinishing) return@post
                when (result) {
                    is Result.UpToDate -> message(act, "Hai già la versione più recente (${result.current}).")
                    is Result.Error -> message(act, "Controllo non riuscito: ${result.why}")
                    is Result.Available -> AlertDialog.Builder(act)
                        .setTitle("Nuova versione ${result.version}")
                        .setMessage("È disponibile la versione ${result.version} (hai la ${currentVersion(act)}). Scaricarla e installarla ora?")
                        .setPositiveButton("Aggiorna") { _, _ -> download(act, prefs.updateToken, result) }
                        .setNegativeButton("Più tardi", null).show()
                }
            }
        }.start()
    }

    private sealed class Result {
        class UpToDate(val current: String) : Result()
        class Error(val why: String) : Result()
        class Available(val version: String, val assetUrl: String) : Result()
    }

    private fun currentVersion(ctx: Context): String =
        try { ctx.packageManager.getPackageInfo(ctx.packageName, 0).versionName ?: "?" } catch (e: Exception) { "?" }

    /** Confronta "1.27" con "1.9" numero per numero. */
    fun newer(candidate: String, current: String): Boolean {
        val a = candidate.trimStart('v').split('.').map { it.toIntOrNull() ?: 0 }
        val b = current.split('.').map { it.toIntOrNull() ?: 0 }
        for (i in 0 until maxOf(a.size, b.size)) {
            val x = a.getOrElse(i) { 0 }; val y = b.getOrElse(i) { 0 }
            if (x != y) return x > y
        }
        return false
    }

    private fun api(url: String, token: String, accept: String): HttpURLConnection =
        (URL(url).openConnection() as HttpURLConnection).apply {
            connectTimeout = 20_000; readTimeout = 60_000
            instanceFollowRedirects = false
            setRequestProperty("Authorization", "Bearer $token")
            setRequestProperty("Accept", accept)
            setRequestProperty("X-GitHub-Api-Version", "2022-11-28")
            setRequestProperty("User-Agent", "DottorBShield-Updater")
        }

    private fun find(ctx: Context, token: String): Result {
        val c = api(RELEASES, token, "application/vnd.github+json")
        val code = c.responseCode
        if (code == 401) return Result.Error("token non valido o scaduto")
        if (code == 404) return Result.Error("nessuna versione pubblicata, oppure il token non ha accesso al repository")
        if (code != 200) return Result.Error("GitHub ha risposto HTTP $code")
        val json = JSONObject(c.inputStream.bufferedReader().use { it.readText() })
        c.disconnect()
        val version = json.optString("tag_name").trimStart('v')
        val current = currentVersion(ctx)
        if (!newer(version, current)) return Result.UpToDate(current)
        val assets = json.optJSONArray("assets") ?: return Result.Error("la versione $version non contiene file")
        for (i in 0 until assets.length()) {
            val a = assets.getJSONObject(i)
            if (a.optString("name").endsWith("-personale.apk")) return Result.Available(version, a.getString("url"))
        }
        return Result.Error("la versione $version non contiene l'APK personale")
    }

    private fun download(act: Activity, token: String, r: Result.Available) {
        val pm = act.packageManager
        if (Build.VERSION.SDK_INT >= 26 && !pm.canRequestPackageInstalls()) {
            AlertDialog.Builder(act).setTitle("Un permesso da dare una volta")
                .setMessage("Per installare l'aggiornamento, Android chiede di consentire a Dottor B Shield di installare app. Nella schermata che si apre attiva \"Consenti da questa fonte\", poi torna qui e tocca di nuovo \"Cerca aggiornamenti\".")
                .setPositiveButton("Apri") { _, _ ->
                    act.startActivity(Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES, Uri.parse("package:${act.packageName}")))
                }.setNegativeButton("Annulla", null).show()
            return
        }
        val progress = AlertDialog.Builder(act).setTitle("Aggiornamento ${r.version}").setMessage("Scarico…").setCancelable(false).show()
        Thread {
            val err = try { fetchAndInstall(act.applicationContext, token, r) { m -> main.post { progress.setMessage(m) } }; null }
                catch (e: Exception) { e.message ?: e.javaClass.simpleName }
            main.post {
                progress.dismiss()
                if (err != null && !act.isFinishing) message(act, "Aggiornamento non riuscito: $err")
            }
        }.start()
    }

    private fun fetchAndInstall(ctx: Context, token: String, r: Result.Available, say: (String) -> Unit) {
        // 1) GitHub risponde con un rinvio a un indirizzo temporaneo: lì il token non va mandato.
        val c = api(r.assetUrl, token, "application/octet-stream")
        val target = when (c.responseCode) {
            301, 302, 303, 307, 308 -> c.getHeaderField("Location").also { c.disconnect() }
            200 -> null
            else -> throw IllegalStateException("download rifiutato (HTTP ${c.responseCode})")
        }
        val input = if (target == null) c.inputStream else (URL(target).openConnection() as HttpURLConnection).run {
            connectTimeout = 20_000; readTimeout = 60_000
            if (responseCode != 200) throw IllegalStateException("download non riuscito (HTTP $responseCode)")
            inputStream
        }
        val apk = File(ctx.cacheDir, "aggiornamento.apk")
        var total = 0L
        input.use { inp ->
            apk.outputStream().use { out ->
                val buf = ByteArray(1 shl 16)
                while (true) {
                    val n = inp.read(buf); if (n < 0) break
                    out.write(buf, 0, n); total += n
                    say("Scaricati ${total / 1024} KB…")
                }
            }
        }
        // 2) Stesso pacchetto e stessa firma di questa app, altrimenti non si installa nulla.
        say("Controllo la firma…")
        if (!sameSigner(ctx, apk)) { apk.delete(); throw IllegalStateException("il file scaricato non è firmato con la chiave di Dottor B Shield") }
        // 3) Installazione con il programma di installazione di Android.
        say("Installo…")
        val installer = ctx.packageManager.packageInstaller
        val params = PackageInstaller.SessionParams(PackageInstaller.SessionParams.MODE_FULL_INSTALL).apply {
            setAppPackageName(ctx.packageName)
            if (Build.VERSION.SDK_INT >= 31) setRequireUserAction(PackageInstaller.SessionParams.USER_ACTION_NOT_REQUIRED)
        }
        val id = installer.createSession(params)
        installer.openSession(id).use { s ->
            s.openWrite("app.apk", 0, apk.length()).use { out -> apk.inputStream().use { it.copyTo(out) }; s.fsync(out) }
            val flags = PendingIntent.FLAG_UPDATE_CURRENT or (if (Build.VERSION.SDK_INT >= 31) PendingIntent.FLAG_MUTABLE else 0)
            val pi = PendingIntent.getBroadcast(ctx, id, Intent(ctx, InstallResultReceiver::class.java), flags)
            s.commit(pi.intentSender)
        }
        DiagLog.log("aggiornamento", "Installazione della versione ${r.version} avviata")
    }

    private fun signerDigests(pm: PackageManager, pkgInfo: android.content.pm.PackageInfo?): Set<String> {
        val sigs = if (Build.VERSION.SDK_INT >= 28) pkgInfo?.signingInfo?.apkContentsSigners else @Suppress("DEPRECATION") pkgInfo?.signatures
        return sigs?.map { MessageDigest.getInstance("SHA-256").digest(it.toByteArray()).joinToString("") { b -> "%02x".format(b) } }?.toSet() ?: emptySet()
    }

    @Suppress("DEPRECATION")
    private fun sameSigner(ctx: Context, apk: File): Boolean {
        val pm = ctx.packageManager
        val flag = if (Build.VERSION.SDK_INT >= 28) PackageManager.GET_SIGNING_CERTIFICATES else PackageManager.GET_SIGNATURES
        val mine = signerDigests(pm, pm.getPackageInfo(ctx.packageName, flag))
        val other = pm.getPackageArchiveInfo(apk.path, flag) ?: return false
        if (other.packageName != ctx.packageName) return false
        val theirs = signerDigests(pm, other)
        return mine.isNotEmpty() && mine == theirs
    }

    private fun message(act: Activity, m: String) {
        AlertDialog.Builder(act).setTitle("Aggiornamenti").setMessage(m).setPositiveButton("OK", null).show()
    }
}

/** Esito dell'installazione: se Android chiede conferma all'utente, apre la sua finestra. */
class InstallResultReceiver : BroadcastReceiver() {
    override fun onReceive(ctx: Context, intent: Intent) {
        when (val status = intent.getIntExtra(PackageInstaller.EXTRA_STATUS, PackageInstaller.STATUS_FAILURE)) {
            PackageInstaller.STATUS_PENDING_USER_ACTION -> {
                @Suppress("DEPRECATION")
                val confirm = intent.getParcelableExtra<Intent>(Intent.EXTRA_INTENT) ?: return
                ctx.startActivity(confirm.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
            }
            PackageInstaller.STATUS_SUCCESS -> DiagLog.log("aggiornamento", "Aggiornamento installato")
            else -> {
                val m = intent.getStringExtra(PackageInstaller.EXTRA_STATUS_MESSAGE)
                DiagLog.log("aggiornamento", "Installazione non riuscita ($status): $m")
                android.widget.Toast.makeText(ctx, "Aggiornamento non installato: ${m ?: status}", android.widget.Toast.LENGTH_LONG).show()
            }
        }
    }
}
