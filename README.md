# Dottor B Shield — antivirus Android basato su firme pubbliche

App Android (Kotlin, nessuna libreria esterna) che controlla app installate e file
confrontandoli con firme di malware pubbliche e gratuite.

## Cosa fa

| Funzione | Come |
|---|---|
| Scansione app installate | SHA-256 dell'APK + regole YARA su `classes.dex`, manifest, librerie native e asset |
| Scansione cartella Download | Tutti i file; per gli APK anche i dati del manifest e del certificato |
| Analizza un file | Selettore di sistema, nessun permesso necessario |
| Nuove installazioni | In tempo reale (servizio con notifica fissa) oppure ogni ~15 minuti (`getChangedPackages`) |
| Nuovi download | In tempo reale, se è attivo l'accesso ai file |
| Aggiornamento firme | Manuale + automatico ogni 24 ore |

**Fonti e motori**
- **MalwareBazaar** (abuse.ch): hash SHA-256 degli ultimi APK malevoli a ogni aggiornamento, più le
  famiglie Android più diffuse una volta a settimana. È la fonte "fresca" principale.
- **YARA Forge** (github.com/YARAHQ/yara-forge): raccolta curata di regole pubbliche, pubblicata ogni
  settimana. Quasi tutte sono per Windows: l'app tiene solo quelle per Android (circa 25).
- **Indicatori di app spia** dell'associazione Echap (github.com/AssoEchap/stalkerware-indicators):
  nomi di pacchetto, certificati di firma e server di oltre 130 famiglie di stalkerware.
- **Punteggio di rischio**: nessuna firma. Per le app installate fuori dagli store valuta le capacità
  richieste (accessibilità, SMS, notifiche, sovrapposizione, icona nascosta...) e segnala i profili
  tipici di malware bancario e app spia.
- **Liste hash aggiuntive** (impostazioni): testo con un hash per riga o formato ClamAV `.hsb`/`.hdb`.

**Protezione dai link truffa e di phishing** (dalla 1.17)
- **Controllo dei messaggi:** con l'accesso alle notifiche, ogni link che arriva in SMS, WhatsApp, Telegram
  o email viene confrontato con gli elenchi; se è pericoloso compare un avviso. Nessun testo viene salvato o inviato.
- **Controllo manuale:** pulsante nella schermata principale, oppure "Condividi → Dottor B Shield" da qualsiasi app.
- **Fonti:** Phishing.Database (circa 390.000 domini di phishing attivi, licenza MIT, aggiornato ogni ora; scaricato
  ogni 3 giorni su Wi-Fi più i nuovi arrivi giornalieri), OpenPhish (feed comunitario, uso non commerciale),
  URLhaus di abuse.ch (link che distribuiscono malware, con la Auth-Key; una volta al giorno su Wi-Fi).
- **Controllo dei marchi:** link che usano il nome di Poste, INPS, Agenzia delle Entrate, banche o corrieri senza
  appartenere ai loro domini ufficiali vengono segnalati come sospetti anche se non sono in nessun elenco.
- **Contro i falsi allarmi:** le piattaforme condivise (Google Sites, GitHub Pages, Netlify…) non vengono mai bloccate
  per intero; sui siti violati si confronta il link preciso, non il sito.
- **Limiti:** i link accorciati (bit.ly e simili) non vengono aperti per vedere dove portano; il controllo nel browser
  richiederebbe una VPN locale, incompatibile con altre VPN già in uso (es. 1.1.1.1).

Protezioni contro i falsi allarmi: le regole troppo generiche vengono scartate; le regole basate solo
su nome/firma/permessi non valgono per le app arrivate da uno store; una regola che segnala più del
10% delle app viene disattivata da sola.

## Prima configurazione

1. Crea una **Auth-Key gratuita** su https://auth.abuse.ch/ (accesso con Google/GitHub/X/LinkedIn).
2. Apri Dottor B Shield → Impostazioni → incolla la chiave.
3. Torna indietro → **Aggiorna firme** (circa 1 minuto la prima volta).
4. Consenti **accesso ai file** se vuoi analizzare la cartella Download.
5. Attiva, se vuoi, la **protezione in tempo reale**.

## Compilare l'app

La compilazione ufficiale avviene su **GitHub Actions** (`.github/workflows/build.yml`) a ogni invio di modifiche.
Nella scheda *Actions* del repository, nell'ultima esecuzione, il pacchetto *Dottor-B-Shield* contiene:

- `Dottor-B-Shield-<versione>-personale.apk`: la copia dello sviluppatore, con la Diagnostica riservata;
- `Dottor-B-Shield-<versione>-pubblica.apk`: la versione da distribuire, senza Diagnostica;
- `Dottor-B-Shield-<versione>-playstore.aab`: la versione pubblica nel formato richiesto da Google Play.

Le due versioni differiscono solo per il file `DevAccess.kt` (`app/src/personale` e `app/src/pubblica`).
La firma usa due segreti del repository: `DOTTORB_KEYSTORE_B64` e `DOTTORB_KEYSTORE_PASSWORD`
(vedi `firma/LEGGIMI.txt`, cartella esclusa da Git). Senza segreti l'app viene firmata con una chiave di prova.

Requisiti: Android 16 (API 36) come destinazione, plugin Android 8.9.1, Gradle 8.11.1, JDK 17.
In Android Studio: *File → Open* sulla cartella, poi *Build → Generate Signed App Bundle / APK*.

## Test

I test del motore (puro JVM, nessun dispositivo necessario) sono in
`app/src/test`: `./gradlew test` oppure tasto destro → *Run* in Android Studio.

## Struttura

```
engine/            Motore puro Kotlin, testabile sul PC
  Model.kt           ScanSubject, Detection, interfaccia ScanEngine
  HashEngine.kt      Firme hash (SHA-256/MD5)
  ContentExtractor   Decomprime gli APK (anche APK annidati) un blocco alla volta
  HashListParser     Liste hash testuali e formato ClamAV .hsb/.hdb
  yara/              Parser YARA, Aho-Corasick, motore e modulo androguard
data/              SQLite (firme, minacce, elementi ignorati), impostazioni, regole
net/               HTTP, client MalwareBazaar, aggiornamento firme
scan/              Lettura app/APK con PackageManager, gestione scansioni
service/           Protezione in tempo reale, job periodici, avvio al boot, notifiche
ui/                Schermate costruite da codice
```

## Limiti onesti

- Le firme riconoscono **solo minacce già catalogate**: un malware nuovo o modificato può sfuggire.
  Tieni attivo anche Google Play Protect.
- Gli hash individuano solo file **identici** ai campioni; le regole YARA sono più flessibili ma
  **euristiche** (possibili falsi positivi: vengono segnalate come "sospetto", non come malware).
- Molte regole pubbliche per Android sono datate (2015-2018).
- Un'app non può rimuovere altre app da sola: Dottor B Shield avvia la disinstallazione, la conferma è tua.
- `QUERY_ALL_PACKAGES` e `MANAGE_EXTERNAL_STORAGE` vanno bene per uso personale; per pubblicare sul
  Play Store servirebbe una giustificazione a Google.

## Fonti valutate e scartate

- **ClamAV**: provato sui database reali. Per Android contiene quasi solo firme vecchie (database principale
  del 2021); il sito ufficiale ammette solo i propri programmi di download e la copia pubblica su GitHub è
  ferma al 2024. Rimosso.
- **Yara-Rules (cartella Android)**: regole del 2015-2018, con falsi positivi su app comuni. Sostituite da YARA Forge.
- **VirusTotal**: efficace (esito di decine di antivirus inviando solo l'hash) ma non è una fonte open. Non incluso.
