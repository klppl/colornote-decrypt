# ColorNote Decryptor

[![License: Lagom](https://img.shields.io/badge/license-lagom-9E2B25)](https://klppl.github.io/lagom-license/)

Recover locked notes from a [ColorNote](https://play.google.com/store/apps/details?id=com.socialnmobile.dictapps.notepad.color.note&hl=en) (Android) database backup.

## Why

ColorNote's feature list promises:

> **Locking notes**
> Lock a note with a master password. Nobody will be able to access it without the master password. Even you cannot open it if you forget the master password.

Nobody, except anyone with this script. Your master password isn't used to encrypt the note at all. Locked notes (`encrypted = 1` in the database) are encrypted with a password and salt that are hardcoded into the app and the same on every install: `ColorNote Password` and `ColorNote Fixed Salt`. The master password only decides whether the app shows you the note.

ColorNote has more than 100 million downloads on Google Play and a 4.9-star rating from almost 4 million reviews (November 2026). That's a lot of people who believe their locked notes are private.

On the bright side, if you've lost the app, the phone or the password, you can still get your notes back as long as you have `colornote.db`.

## How it works

1. Opens `colornote.db` read-only and selects every row in `notes` where `encrypted = 1`.
2. Derives the AES key with the PKCS#12 KDF (SHA-256, 20 iterations) from the password `ColorNote Password` and the salt `ColorNote Fixed Salt`.
3. Base64-decodes the `note` column and decrypts it with AES-256-CBC (zero IV, PKCS#7 padding).
4. Writes each note to its own file, `<_id>_<title>.txt`, readable only by you.

## Usage

Requires Python 3.9+ and `cryptography` (`pip install cryptography`).

The database is in the app's data directory, for example in a rooted dump:
`data/data/com.socialnmobile.dictapps.notepad.color.note/databases/colornote.db`

```sh
python colornote-decrypt.py colornote.db              # all locked notes -> ./decrypted/
python colornote-decrypt.py colornote.db -o notes/    # choose the output folder
python colornote-decrypt.py colornote.db -o -         # print to the terminal
python colornote-decrypt.py colornote.db --id 123     # just one note
```

The script won't overwrite existing files unless you pass `--force`. If a note fails to decrypt, the script reports it and moves on to the next one.
