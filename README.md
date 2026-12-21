<p align="center">
  <img src="src-tauri/icons/128x128@2x.png" width="112" alt="PellKey">
</p>

<h1 align="center">PellKey</h1>

<p align="center">
  Schlüssel und Zertifikate an einem Ort, verschlüsselt mit einem Master-Passwort.<br>
  OpenPGP, SSH und Signaturschlüssel für Windows. Ein Projekt von <b>Pellenz Connect e.V.</b>
</p>

<p align="center">
  <a href="https://github.com/Pellenz-Connect-e-V/Pellkey/releases/latest"><b>Download für Windows</b></a>
  &nbsp;·&nbsp;
  <a href="LICENSE">MIT-Lizenz</a>
</p>

<p align="center">
  <img src="docs/screenshots/02-openpgp.png" alt="PellKey mit einem OpenPGP-Schlüssel in der Detailansicht" width="900">
</p>

## Worum es geht

Wer einen Verein, ein kleines Team oder seine eigenen Server betreut, sammelt Schlüssel: OpenPGP für
E-Mails, SSH für Server, Signaturschlüssel für Software-Updates. Meist liegen sie verstreut in
Ordnern, Passwortmanagern und auf alten Laptops.

PellKey legt sie in einen **Tresor**. Der Tresor ist ein normaler Ordner voller verschlüsselter
Dateien. Er lässt sich sichern, auf einen USB-Stick kopieren oder in ein Git-Repository legen. Ohne
das Master-Passwort sieht man darin nur, wie viele Einträge es gibt.

## Funktionen

**OpenPGP**
- Schlüssel erzeugen, importieren (auch mit Passphrase) und exportieren, Widerrufszertifikat
- Gültigkeit eigener Schlüssel verlängern
- Dateien verschlüsseln, entschlüsseln, signieren und Signaturen prüfen, auch per Drag & Drop

**SSH**
- Schlüssel erzeugen (Ed25519, ECDSA, RSA), importieren (OpenSSH und PuTTY) und exportieren
- „Verbinden“: Server, Benutzer und Port eingeben, PellKey öffnet ein Terminal mit `ssh`. Ziele lassen sich beim Schlüssel merken
- Eigene SSH-Zertifizierungsstelle: Benutzer- und Host-Zertifikate ausstellen

**Text und E-Mail**
- Nachrichten verschlüsseln, signieren, entschlüsseln und prüfen, per Kopieren und Einfügen
- Passt zu Webmailern wie SOGo (mailcow): Adressen aus dem An-Feld einfügen, die passenden Schlüssel werden automatisch gewählt

**Signaturschlüssel für Updates**
- minisign-Schlüssel erzeugen und importieren, auch Schlüssel aus `tauri signer`
- Dateien signieren (`.minisig` oder `.sig` für den Tauri-Updater), öffentlichen Schlüssel für `tauri.conf.json` kopieren

**Tresor**
- Master-Passwort und Wiederherstellungscode
- Sicherung in eine verschlüsselte Datei und Wiederherstellung
- Abgleich mit einem eigenen Git-Repository auf Knopfdruck, auch von mehreren Rechnern (braucht [Git](https://git-scm.com))
- Automatische Sperre, Sperren beim Minimieren, Zwischenablage wird nach kurzer Zeit geleert
- Ordner zum Sortieren, helles und dunkles Design
- Updates werden signiert ausgeliefert und vor der Installation geprüft

## Bilder

| | |
|---|---|
| <img src="docs/screenshots/01-entsperren.png" alt="Tresor entsperren"> | <img src="docs/screenshots/04-ssh.png" alt="SSH-Schlüssel als Zertifizierungsstelle"> |
| Tresor entsperren | SSH-Schlüssel mit „Verbinden“ und eigener CA |
| <img src="docs/screenshots/05-text-email.png" alt="Text und E-Mail verschlüsseln"> | <img src="docs/screenshots/06-minisign-dunkel.png" alt="minisign-Schlüssel für den Tauri-Updater"> |
| Nachricht für SOGo verschlüsseln | Update-Signaturschlüssel, dunkles Design |

Die Bilder zeigen Beispieldaten.

## Installation

1. Unter [Releases](https://github.com/Pellenz-Connect-e-V/Pellkey/releases/latest) die Datei
   `PellKey_<Version>_x64-setup.exe` herunterladen und starten. Es sind keine Administratorrechte nötig.
2. Beim ersten Start einen leeren Ordner wählen und ein Master-Passwort festlegen (mindestens 12 Zeichen).
3. Den **Wiederherstellungscode** ausdrucken oder im Passwortmanager ablegen. Ohne Passwort und ohne
   Code lässt sich der Tresor nicht mehr öffnen, auch nicht von uns.

Neue Versionen findet PellKey selbst. Sie werden nur installiert, wenn ihre Signatur passt.

## Sicherheit

- **Master-Passwort:** Argon2id leitet daraus einen Schlüssel ab. Dieser entschlüsselt den eigentlichen,
  zufälligen Tresor-Schlüssel. Ein Passwortwechsel schreibt deshalb nur den Kopf neu.
- **Dateien:** Jeder Eintrag liegt einzeln als XChaCha20-Poly1305-verschlüsselte Datei im Tresor.
  Jede Datei ist an ihren Platz gebunden, vertauschte oder umbenannte Dateien fallen auf.
- **Im Speicher:** Alle Kryptografie läuft im Rust-Teil. Geheime Schlüssel erreichen die Oberfläche nur,
  wenn du sie exportierst oder beim Import einfügst. Geheimnisse werden nach Gebrauch überschrieben.
- **SSH „Verbinden“:** `ssh` braucht den Schlüssel als Datei. PellKey legt ihn kurz in einem Ordner ab,
  den nur dein Windows-Benutzer lesen kann, und löscht ihn wieder: beim Schließen des Terminals,
  beim Sperren, beim Beenden und beim nächsten Start.
- **Git:** Hochgeladen werden nur die verschlüsselten Dateien. Nimm trotzdem ein privates Repository: Alte
  Stände bleiben in der Historie und lassen sich mit dem damaligen Master-Passwort öffnen.
- **Protokoll:** Für die Fehlersuche schreibt PellKey Ereignisse und Fehlermeldungen nach
  `%LOCALAPPDATA%\PellKey\logs\pellkey.log` (höchstens etwa 2 MB). Argumente wie Passwörter, Schlüssel
  oder Klartext kommen nie hinein. Jede Zeile wird zusätzlich gefiltert: Schlüsselblöcke und lange
  Base64-Folgen werden entfernt, der Benutzerordner erscheint als `%USERPROFILE%`.

Verwendete Bibliotheken: [Sequoia-PGP](https://sequoia-pgp.org), [RustCrypto](https://github.com/RustCrypto)
(`ssh-key`, `argon2`, `chacha20poly1305`), [minisign](https://github.com/jedisct1/rust-minisign),
[Tauri 2](https://tauri.app), Icons von [Phosphor](https://phosphoricons.com).
Alle Lizenztexte stehen in [src/licenses.txt](src/licenses.txt) und in der App unter Einstellungen → Über PellKey.

## Tresor-Format

```
pellkey.json        Kopf: Argon2id-Parameter, Tresor-Schlüssel verpackt mit Passwort und mit Wiederherstellungscode
index.enc           verschlüsselte Liste der Einträge und Ordner
items/<uuid>.enc    ein verschlüsselter Eintrag pro Datei
```

## Entwickeln

Voraussetzungen: Windows 10 oder 11, [Rust](https://rustup.rs), [Node.js](https://nodejs.org) 20 oder neuer.

```powershell
npm install
npm run dev                  # App mit Neuladen starten
cd src-tauri; cargo test     # Tests für Tresor, OpenPGP, SSH und minisign
npm run licenses             # Lizenztexte der verwendeten Software neu sammeln
npm run icons                # icons.js und App-Icons aus icon.svg neu erzeugen
```

```
src/              Oberfläche (HTML, CSS, JavaScript ohne Framework)
src-tauri/src/    Rust: vault.rs (Tresor), git.rs (Abgleich), backup.rs, pgp.rs, ssh.rs, msign.rs, main.rs (Befehle für die Oberfläche)
scripts/          Hilfsskripte
docs/             Bilder für diese README
```

## Lizenz

[MIT](LICENSE), © 2026 Pellenz Connect e.V.
