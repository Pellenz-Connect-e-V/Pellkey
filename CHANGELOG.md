# Changelog

Alle wichtigen Änderungen an PellKey. Neue Einträge kommen oben dazu.
Die Abschnitte heißen „Neu“, „Verbessert“ und „Behoben“.

## [Unveröffentlicht]

### Neu
- Protokoll für die Fehlersuche: Ereignisse wie Entsperren, Sperren, Updates und SSH-Verbindungen sowie Fehlermeldungen landen in `%LOCALAPPDATA%\PellKey\logs\pellkey.log`. Passwörter, Schlüssel und Inhalte stehen nie darin.
- Einstellungen → Allgemein: Protokoll im Explorer zeigen.
- Einstellungen → Über PellKey: Version, Copyright, Lizenz und verwendete Software. Version und Copyright stehen auch auf dem Startbildschirm.

## [0.1.2] - 2026-12-20

### Neu
- Nach einem Update zeigt PellKey einmal „Was ist neu“ mit den Änderungen der Version.
- Einstellungen → Updates: „Was ist neu“ jederzeit aufrufen und den vollständigen Changelog auf GitHub öffnen.

### Verbessert
- Der Update-Dialog zeigt die Änderungen übersichtlich als Liste statt als Fließtext.

## [0.1.1] - 2026-12-20

### Neu
- SSH- und minisign-Schlüssel lassen sich umbenennen: Stift neben dem Namen in der Detailansicht.

### Verbessert
- Importierte minisign-Schlüssel heißen nach ihrer Datei, zum Beispiel „pellkey“ statt „minisign 9DA358B478AA3911“.
- Der Abschnitt **Tauri-Updater** erklärt, was der angezeigte Wert ist und woran man die zugehörige App erkennt.

## [0.1.0] - 2026-12-20

### Neu
- Tresor mit Master-Passwort und Wiederherstellungscode. Alle Einträge liegen einzeln verschlüsselt in einem Ordner, der auch ein Git-Repository sein kann.
- Ordner zum Sortieren, helles und dunkles Design, automatische Sperre, Zwischenablage wird nach kurzer Zeit geleert.
- **OpenPGP:** Schlüssel erzeugen, importieren und exportieren, Widerrufszertifikat. Dateien verschlüsseln, entschlüsseln, signieren und Signaturen prüfen, auch per Drag & Drop.
- **SSH:** Schlüssel erzeugen (Ed25519, ECDSA, RSA), importieren (OpenSSH, PuTTY) und exportieren. Eigene Zertifizierungsstelle für Benutzer- und Host-Zertifikate.
- **SSH „Verbinden“:** Server, Benutzer und Port eingeben, PellKey öffnet ein Terminal mit `ssh`.
- **Text und E-Mail:** Nachrichten verschlüsseln, signieren, entschlüsseln und prüfen, passend für SOGo und mailcow.
- **minisign:** Schlüssel erzeugen und importieren, auch aus `tauri signer`. Dateien signieren und Updater-Signaturen (`.sig`) erstellen.
- Signierte Updates: PellKey findet neue Versionen selbst und installiert sie nur mit gültiger Signatur.
