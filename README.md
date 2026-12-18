# NIS Risk Assessment Scripts

**Autore: Giacomo Lensi** · versione 1.0.0 · © 2026, tutti i diritti riservati

> **© 2026 Giacomo Lensi. Tutti i diritti riservati. Questo progetto non è open source.**
> Il codice è pubblico per consultazione e per la valutazione del corso. Uso, copia, modifica,
> ridistribuzione e vendita richiedono il consenso scritto dell'autore: vedi [LICENSE](LICENSE).
> *All rights reserved. Source visible for reference and grading only.*

Script per il risk assessment tecnico di server Linux (Ubuntu e Debian), a supporto delle
verifiche **NIS2** (D.Lgs. 138/2024). Raccolgono le evidenze dalla macchina, possono lanciare
strumenti di audit riconosciuti e producono file JSON e un rapporto leggibile.

## Uso etico e autorizzato

Strumento **difensivo**: non contiene exploit e non prova password. Va usato **solo su macchine
proprie o con autorizzazione scritta del titolare**; l'accesso non autorizzato a un sistema
informatico è reato (artt. 615-ter e 615-quater c.p.). I risultati descrivono le debolezze della
macchina: vanno conservati cifrati e non vanno caricati in un repository.

## Come funziona

1. `Assessment-VM.command`, lanciato dal Mac, chiede IP privato, utente e conferma di autorizzazione.
2. Copia gli script sulla macchina via SSH, in una cartella temporanea, e li esegue con `sudo`.
3. Riporta i risultati in `Download` e cancella la cartella temporanea.

| Livello | Cosa fa | Modifiche alla macchina |
|---|---|---|
| 1 · Base | Raccoglie configurazione ed evidenze | Non installa nulla |
| 2 · Completo | Aggiunge Lynis, rkhunter, chkrootkit e ClamAV | Installa questi strumenti |

## Contenuto

| File | Funzione |
|---|---|
| `Assessment-VM.command` | Procedura guidata dal Mac |
| `collectors/collect-linux.sh` | Raccolta delle evidenze in sola lettura |
| `collectors/install-tools-ubuntu.sh` | Installa gli strumenti ed esegue l'assessment (`--assess`) o solo la raccolta base (`--base`) |
| `collectors/collect-tools-linux.sh` | Raccoglie i risultati degli strumenti di audit |
| `collectors/rapporto-txt.py` | Converte i JSON in un rapporto di testo |
| `collectors/setup-audit-user.sh` | Crea un utente dedicato all'audit, con chiave SSH vincolata a un solo comando |
| `collectors/probe-flows.sh` | Prova la raggiungibilità TCP tra zone di rete; gli indirizzi li genera NIS Sentinel |

## Uso (per chi è autorizzato)

Dal Mac:

```bash
bash Assessment-VM.command
```

Oppure direttamente sulla macchina Linux:

```bash
sudo sh collectors/collect-linux.sh -o controlli.json
python3 collectors/rapporto-txt.py controlli.json -o rapporto.txt
```

## Risultati

- `controlli.json`: evidenze di sistema
- `strumenti.json`: risultati degli strumenti di audit (solo livello completo)
- `rapporto.txt`: rapporto leggibile

I JSON si importano in [NIS Sentinel](https://github.com/lensigiacomo-lab/nis-sentinel-demo), che li
valuta rispetto ai requisiti NIS2, ISO/IEC 27001, IEC 62443 e GDPR.

## Limiti

Gli esiti sono indicazioni tecniche a supporto di un valutatore: non sono una certificazione di
conformità e non coprono gli aspetti organizzativi e documentali. Gli strumenti di terzi possono
dare falsi positivi.

## Licenza

© 2026 Giacomo Lensi. Tutti i diritti riservati. Condizioni complete in [LICENSE](LICENSE).
Lynis, rkhunter, chkrootkit e ClamAV sono progetti di terzi, non inclusi qui, con licenze proprie.
