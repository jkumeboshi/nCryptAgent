# Modifiche a nCryptAgent: conferma a ogni firma

Fork di https://github.com/unreality/nCryptAgent (Apache-2.0, licenza invariata). Branch `confirm-on-sign`.

## Cosa cambia

Ogni chiave ha ora una **modalità d'uso**:

| Modalità | Comportamento |
|---|---|
| **Libero** (`free`) | Firma senza chiedere nulla. È quello che succede già oggi per le chiavi create senza PIN. |
| **Conferma** (`confirm`) | A ogni richiesta di firma compare una finestra con **Consenti una volta**, **Consenti per N s** (solo se la chiave ha una validità) e **Rifiuta**. |
| **PIN** (`pin`) | Comportamento di prima (PIN della chiave, con la cache `pinTimeout`). |

Le chiavi esistenti **non cambiano**: senza il campo `mode` una chiave senza PIN è libera e una con PIN usa il PIN.

### Finestra di conferma
- Sempre in primo piano (topmost); mostra chiave, impronta SHA256, ora, origine (Pageant, ...) e programma client (nome e PID).
- **Consenti una volta**: vale solo per questa richiesta. **Consenti per N s**: consente e fa partire la validità (N = validità impostata sulla chiave); compare solo se la validità è > 0.
- **Rifiuta** è il pulsante predefinito: **Invio**, **Esc** e la X rifiutano. I pulsanti di consenso si attivano dopo mezzo secondo, per evitare clic involontari.
- **Scorciatoie** (con Alt, per non consentire per sbaglio): **Alt+U** consenti una volta, **Alt+P** consenti per N s, **Alt+F** rifiuta (Ri**f**iuta). Alt+R non è usato: su questo PC non arrivava alla finestra (probabilmente una scorciatoia globale di un altro programma).
- Conto alla rovescia: allo scadere del **timeout di richiesta** la finestra si chiude e la firma è rifiutata.
- Una finestra alla volta: le richieste in coda aspettano il loro turno.
- Se non si può aprire la finestra, la firma è rifiutata (nessun "consenti" implicito).
- Dopo un rifiuto o un timeout il client vede "agent refused operation" e **non** viene prodotta alcuna firma.

### Validità della conferma
- Parte solo scegliendo "Consenti per N s", dal momento della conferma, e dura un tempo **fisso**: l'uso non la rinnova. "Consenti una volta" non lascia nessuna validità.
- **Revoca manuale**: pulsante "Revoca ora" nella pagina della chiave, oppure "Revoca tutte le conferme" nel menu dell'icona nella barra.
- Visibile: nella lista (🔒 conferma richiesta, 🔓 con il tempo residuo), nella pagina della chiave ("Consentita ancora 0:18") e nel suggerimento dell'icona nella barra.
- Predefinita 0 = chiede a ogni firma. Massimo 3600 s. Una validità lunga significa che, per quel tempo, chi controlla il server può usare la chiave senza altre richieste: per `sudo` conviene un valore breve.

## Come si attiva
Pagina della chiave → riga **Utilizzo** → "Conferma a ogni uso", poi **Validità** in secondi (0 = a ogni firma) → **Salva**.
Il **timeout di richiesta** (una tantum, 1-600 s, predefinito 30) è nella scheda **Config**.

## Campi del JSON (`%AppData%\nCryptAgent\config.json`)
Per chiave:
- `mode`: `"free"`, `"confirm"` o `"pin"`. Assente = come prima. **Un valore sconosciuto vale `confirm`** (si chiude, non si apre).
- `confirmValidity`: secondi di validità dopo una conferma (assente/0 = a ogni firma).

Globale: `confirmRequestTimeout`: secondi prima del rifiuto automatico (assente/0 = 30).

La conferma si può usare solo su chiavi create **senza PIN** come alternativa al PIN, oppure insieme al PIN ("Conferma + PIN") su chiavi che ce l'hanno.

## Build
`go build -ldflags "-H=windowsgui" -o build\nCryptAgent.exe .` (Go >= 1.18). Per icona e manifest serve un file `.syso`:
`go-winres make --in resources\winres.json --arch amd64 --out rsrc` (alternativa a `windres` di `build.bat`). `go.sum` generato con `go mod tidy`.

Strumento di prova: `go build -o build\pageantclient.exe .\tools\pageantclient` (elenca le chiavi e fa firmare un dato via Pageant, come PuTTY).

## Limiti noti
- **Pageant è sincrono**: mentre la finestra è aperta, il client (PuTTY/plink) resta bloccato in attesa, fino al timeout di richiesta.
- **Programma client**: per Pageant il PID si ricava dalla richiesta (finestra mittente o id del thread nel nome della memoria condivisa di PuTTY). Lo sceglie il client, quindi è **solo indicativo**. Per named pipe, WSL e Cygwin si mostra solo l'origine, non il programma.
- **Nessuna informazione sul server di destinazione**: PuTTY non invia `session-bind@openssh.com`, quindi la finestra non distingue un login da un `sudo`. Punto non implementato.
- **Un programma dello stesso utente può premere "Consenti"** (ad esempio inviando messaggi alla finestra): la conferma protegge da richieste remote inoltrate, non da codice già in esecuzione sul PC.
- La validità non viene revocata automaticamente al blocco del PC.
- **Prompt del PIN (problema noto "compare dietro le altre finestre")**: la finestra che lo ospita ora viene portata in primo piano con la stessa routine della finestra di conferma, sul thread della UI (prima usava il thread della goroutine del listener, che può cambiare), resa topmost durante il prompt e poi il focus torna alla finestra precedente. Verificato solo il percorso della finestra (con una chiave senza PIN); il prompt del PIN vero non è stato provato. Per la finestra di conferma il difetto non si è riprodotto (Blocco note massimizzato e topmost compresi).
- Una finestra in una banda superiore (ad esempio Gestione attività impostato "sempre in primo piano", o un'app a schermo intero esclusivo) può comunque stare sopra.
- Le notifiche "rifiutata / scaduta" passano dall'impostazione "Show Notifications" (spenta di default nelle nuove installazioni). La firma consentita usa il messaggio già esistente.
