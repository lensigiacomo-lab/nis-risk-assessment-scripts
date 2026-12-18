#!/usr/bin/env python3
"""NIS Sentinel ((c) 2026 Giacomo Lensi, tutti i diritti riservati, vedi LICENSE) - converte controlli.json e strumenti.json in un rapporto di testo leggibile.

Uso:  python3 rapporto-txt.py [controlli.json] [strumenti.json] [-o rapporto.txt]
Solo libreria standard. Legge i file, non modifica nulla.
"""
import base64, gzip, hashlib, json, os, re, sys
import xml.etree.ElementTree as ET

LINE = '=' * 78
SUB = '-' * 78


def load(path):
    if not path or not os.path.isfile(path):
        return None
    try:
        with open(path, encoding='utf-8', errors='replace') as f:
            return json.load(f)
    except (OSError, ValueError) as e:
        return {'_errore': '%s: %s' % (path, e)}


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for b in iter(lambda: f.read(65536), b''):
            h.update(b)
    return h.hexdigest()


def decode(tool):
    data = tool.get('data')
    if not data:
        return ''
    try:
        return gzip.decompress(base64.b64decode(data)).decode('utf-8', 'replace')
    except Exception as e:  # dati corrotti: lo si dichiara, non si tace
        return '[dati non decodificabili: %s]' % e


def indent(text, n=4):
    pad = ' ' * n
    return '\n'.join(pad + l for l in text.rstrip().splitlines()) or pad + '(nessun output)'


def lynis(text, out):
    kv = [l.split('=', 1) for l in text.splitlines() if '=' in l]
    get = lambda k: [v for kk, v in kv if kk == k]
    hi = get('hardening_index')
    out.append('    Hardening index: %s / 100' % (hi[0] if hi else 'n.d.'))
    for title, key in (('Avvisi (warning)', 'warning[]'), ('Suggerimenti', 'suggestion[]')):
        rows = get(key)
        out.append('    %s: %d' % (title, len(rows)))
        for r in rows:
            p = r.split('|')
            det = ' (%s)' % p[2] if len(p) > 2 and p[2] not in ('', '-') else ''
            out.append('      - [%s] %s%s' % (p[0], p[1] if len(p) > 1 else '', det))


def openscap(text, out):
    try:
        root = ET.fromstring(text)
    except ET.ParseError as e:
        out.append('    XML non leggibile: %s' % e)
        return
    titles = {}
    for el in root.iter():
        if el.tag.endswith('}Rule') and el.get('id'):
            t = next((c.text for c in el if c.tag.endswith('}title')), None)
            if t:
                titles[el.get('id')] = t.strip()
    counts, failed = {}, []
    for rr in root.iter():
        if rr.tag.endswith('}rule-result'):
            res = next((c.text for c in rr if c.tag.endswith('}result')), 'n.d.')
            counts[res] = counts.get(res, 0) + 1
            if res in ('fail', 'error'):
                rid = rr.get('idref', '?')
                failed.append('      - [%s] %s (gravita: %s)' % (res, titles.get(rid, rid), rr.get('severity', 'n.d.')))
    for el in root.iter():
        if el.tag.endswith('}score') and el.text:
            out.append('    Punteggio: %s' % el.text.strip())
            break
    out.append('    Esiti: ' + (', '.join('%s %d' % kv for kv in sorted(counts.items())) or 'nessuna regola valutata'))
    if failed:
        out.append('    Regole non superate (%d):' % len(failed))
        out.extend(failed)


def nmap(text, out):
    try:
        root = ET.fromstring(text)
    except ET.ParseError as e:
        out.append('    XML non leggibile: %s' % e)
        return
    for h in root.findall('host'):
        addr = ', '.join(a.get('addr') for a in h.findall('address') if a.get('addrtype') != 'mac')
        ports = []
        for p in h.findall('ports/port'):
            st = p.find('state')
            if st is None or st.get('state') != 'open':
                continue
            s = p.find('service')
            desc = ' '.join(x for x in ((s.get('name'), s.get('product'), s.get('version')) if s is not None else ()) if x)
            ports.append('      %s/%s  %s' % (p.get('portid'), p.get('protocol'), desc))
        out.append('    Host %s: %d porte aperte' % (addr, len(ports)))
        out.extend(ports)


def blocks(text, hit, label, out, stop=None):
    """Righe che corrispondono a `hit`, piu' le righe di dettaglio che le seguono."""
    rows, n, keep = [], 0, False
    for l in text.splitlines():
        if re.search(hit, l):
            n += 1
            keep = True
            rows.append('      - ' + l.strip())
        elif keep and l.strip() and (stop is None or not re.search(stop, l)) and (l[:1].isspace() or stop):
            rows.append('          ' + l.strip())
        else:
            keep = False
    out.append('    %s: %d' % (label, n))
    out.extend(rows)


STATI = {'ran': 'eseguito', 'timeout': 'INTERROTTO per tempo scaduto', 'absent': 'NON INSTALLATO',
         'skipped': 'saltato su richiesta', 'no_content': 'senza regole per questa versione del sistema'}


def tools_section(doc, out):
    out += [LINE, 'PARTE B - STRUMENTI DI AUDIT', LINE]
    for name, t in (doc.get('tools') or {}).items():
        out += ['', SUB, '%s  -  %s' % (name.upper(), STATI.get(t.get('status'), t.get('status'))), SUB]
        if t.get('version'):
            out.append('    Versione: %s' % t['version'])
        if t.get('command'):
            out.append('    Comando:  %s' % t['command'])
        out.append('    Inizio/fine: %s -> %s   codice uscita: %s' % (t.get('started', ''), t.get('finished', ''), t.get('rc')))
        if t.get('sha256'):
            out.append('    SHA-256 risultato originale: %s' % t['sha256'])
        text = decode(t)
        if text.startswith('[dati non'):
            out.append('    ' + text)
        elif text:
            if name == 'lynis':
                lynis(text, out)
            elif name == 'openscap':
                openscap(text, out)
            elif name == 'nmap':
                nmap(text, out)
            elif name == 'rkhunter':
                blocks(text, r'Warning:', 'Avvisi', out, stop=r'\[ ?[A-Za-z ]+ ?\]\s*$|Info:|^\S+\s+Checking')
            elif name == 'chkrootkit':
                blocks(text, r'(?<!not )INFECTED|WARNING|Vulnerable', 'Segnalazioni', out,
                       stop=r'^(Checking|Searching|ROOTDIR)')
            else:
                out.append('    Output:')
                out.append(indent(text, 6))
        elif t.get('status') == 'ran':
            out.append('    Nessun risultato prodotto.')
        if t.get('log') and name not in ('chkrootkit', 'clamav'):
            out.append('    Ultime righe del log:')
            out.append(indent(t['log'], 6))


def controls_section(doc, out):
    out += [LINE, 'PARTE A - CONTROLLI DI CONFIGURAZIONE (output dei comandi)', LINE]
    if doc.get('is_admin') is False:
        out.append('NOTA: raccolta eseguita SENZA root, alcuni dati mancano.')
    for key, it in (doc.get('items') or {}).items():
        rc = it.get('rc')
        stato = 'ok' if rc == 0 else 'codice uscita %s' % rc
        out += ['', '[%s]  (%s)' % (key, stato), indent(it.get('output') or '')]


def main(argv):
    args, outfile = [], 'rapporto.txt'
    it = iter(argv)
    for a in it:
        if a == '-o':
            outfile = next(it, outfile)
        else:
            args.append(a)
    paths = args or ['controlli.json', 'strumenti.json']
    docs = [(p, load(p)) for p in paths]
    docs = [(p, d) for p, d in docs if d is not None]
    if not docs:
        print('Nessun file JSON trovato: %s' % ', '.join(paths), file=sys.stderr)
        return 1
    first = docs[0][1]
    host = (first.get('host') or {})
    out = [LINE, 'NIS SENTINEL - RAPPORTO DI ASSESSMENT', LINE,
           'Macchina:   %s' % host.get('hostname', 'n.d.')]
    for p, d in docs:
        h = d.get('host') or {}
        if h.get('os'):
            out.append('Sistema:    %s' % h['os'])
        if h.get('ip'):
            out.append('Indirizzi:  %s' % h['ip'].strip())
    out.append('Raccolta:   %s (UTC)' % first.get('collected_at', 'n.d.'))
    out.append('')
    out.append('File di origine (l\'hash permette di verificare che non siano stati modificati):')
    for p, d in docs:
        out.append('  %s  SHA-256 %s' % (os.path.basename(p), sha256(p)))
    out.append('')
    for p, d in docs:
        if '_errore' in d:
            out += ['ERRORE nel leggere ' + d['_errore'], '']
        elif str(d.get('schema', '')).startswith('nis-sentinel-tools'):
            tools_section(d, out)
        else:
            controls_section(d, out)
        out.append('')
    out += [LINE, 'Fine del rapporto. I file JSON restano la fonte da importare in NIS Sentinel.', LINE]
    with open(outfile, 'w', encoding='utf-8') as f:
        f.write('\n'.join(out) + '\n')
    print('Rapporto di testo salvato in: %s' % outfile, file=sys.stderr)
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
