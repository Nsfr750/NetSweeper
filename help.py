"""Dialog «Guida» di NetSweeper."""

from lang.language_manager import tr

from PySide6.QtWidgets import (
    QDialog, QHBoxLayout, QPushButton, QTextBrowser, QVBoxLayout,
)


class HelpDialog(QDialog):
    """Finestra di aiuto con le istruzioni d'uso dell'applicazione."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle(tr("Guida di NetSweeper"))
        self.resize(640, 560)
        lay = QVBoxLayout(self)

        browser = QTextBrowser()
        browser.setOpenExternalLinks(True)
        browser.setHtml("""
<h2>Come usare NetSweeper</h2>
<p><b>Attenzione:</b> eseguire scansioni solo su reti e sistemi per cui si ha
un'autorizzazione esplicita.</p>

<h3>1. Bersagli</h3>
<ul>
  <li>IP singolo: <code>192.168.1.10</code></li>
  <li>Rete CIDR: <code>192.168.1.0/24</code> (max 65&nbsp;536 host)</li>
  <li>Range: <code>192.168.1.1-50</code> oppure <code>192.168.1.1-192.168.1.50</code></li>
  <li>Hostname: <code>server.local</code></li>
</ul>
<p>Più bersagli possono essere separati da virgola, spazio o punto e virgola.</p>

<h3>2. Porte</h3>
<ul>
  <li><code>top</code>: le porte più comuni (TCP) o quelle con probe dedicato (UDP)</li>
  <li>Elenchi e intervalli: <code>1-1024,3306,8080</code></li>
</ul>
<p>Per UDP vengono riportate solo le porte che rispondono al probe:
l'assenza di risposta può indicare porta chiusa, filtrata o servizio che
ignora il probe.</p>

<h3>3. Parametri</h3>
<ul>
  <li><b>Thread</b>: connessioni simultanee (1–500). Reti lente o instabili
      traggono beneficio da valori più bassi.</li>
  <li><b>Timeout</b>: secondi di attesa per connessione/risposta (0,2–10).</li>
  <li><b>Discovery</b>: se attiva, vengono scansionate solo le macchine che
      rispondono a ping o su porte comuni. Disattivarla per host che non
      rispondono al ping.</li>
</ul>

<h3>4. Regole di rilevamento</h3>
<p>Dal pulsante <b>Regole…</b> (o menu Strumenti) è possibile creare, modificare
ed eliminare regole, importarle/esportarle in JSON e ripristinare le predefinite.</p>
<p>Formato JSON:
<code>{"port_rules": [{"protocol":"tcp","port":8080,"severity":"MEDIA",
"title":"…","description":"…","remediation":"…"}],
"version_rules": [{"protocol":"any","pattern":"regex","severity":"ALTA",
"title":"…"}]}</code></p>
<p>Severità: <code>CRITICA</code> | <code>ALTA</code> | <code>MEDIA</code> |
<code>BASSA</code> | <code>INFO</code>. Protocollo: <code>tcp</code> |
<code>udp</code> | <code>any</code>.</p>

<h3>5. Risultati, export e report</h3>
<ul>
  <li><b>Host e porte</b>: albero dei servizi rilevati con banner.</li>
  <li><b>Vulnerabilità</b>: problemi ordinabili per severità.</li>
  <li><b>Log</b>: eventi della scansione (anche su file, in
      <code>logs/net_sweeper.log</code>, vedi menu Strumenti → Visualizza log).</li>
  <li><b>Esporta dati…</b>: JSON o CSV dei risultati.</li>
  <li><b>Report HTML/PDF…</b>: report professionale A4.</li>
</ul>

<h3>Note</h3>
<p>I rilevamenti basati sui banner sono euristici e possono generare falsi
positivi o negativi: verificare manualmente ogni risultato prima di intervenire.</p>
""")
        lay.addWidget(browser, 1)

        row = QHBoxLayout()
        row.addStretch()
        b_close = QPushButton(tr("Chiudi"))
        b_close.setStyleSheet("background-color:#d32f2f; color:#ffffff;")
        b_close.clicked.connect(self.accept)
        row.addWidget(b_close)
        lay.addLayout(row)
