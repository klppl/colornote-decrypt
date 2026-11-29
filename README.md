# ColorNote Decryptor

[![License: Lagom](https://img.shields.io/badge/license-lagom-9E2B25)](https://klppl.github.io/lagom-license/)

Recover locked notes from a ColorNote (Android) database backup.

## Why

ColorNote's "locked" notes (`encrypted = 1` in the database) aren't protected by your password. They are encrypted with a fixed password and salt that are the same in every copy of the app. If you have the `colornote.db` file, you can read those notes without the app or your password. That helps when the app, the phone or the password is gone.

## How it works

1. Opens `colornote.db` read-only and selects every row in `notes` where `encrypted = 1`.
2. Derives the AES key with the PKCS#12 KDF (SHA-256, 20 iterations) from the password `ColorNote Password` and the salt `ColorNote Fixed Salt`.
3. Base64-decodes the `note` column and decrypts it with AES-256-CBC (zero IV, PKCS#7 padding).
4. Writes each note to its own file, `<_id>_<title>.txt`, readable only by you.

## Usage

Requires Python 3.9+ and `cryptography` (`pip install cryptography`).

The database is in the app's data directory, for example in a rooted dump:
`data/data/com.socialmobile.dictapps.notepad.color.note/databases/colornote.db`

```sh
python decrypt_note.py colornote.db              # all locked notes -> ./decrypted/
python decrypt_note.py colornote.db -o notes/    # choose the output folder
python decrypt_note.py colornote.db -o -         # print to the terminal
python decrypt_note.py colornote.db --id 123     # just one note
```

The script won't overwrite existing files unless you pass `--force`. If a note fails to decrypt, the script reports it and moves on to the next one.
