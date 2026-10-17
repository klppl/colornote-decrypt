# ColorNote Decryptor

[![License: Lagom](https://img.shields.io/badge/license-lagom-9E2B25)](https://klppl.github.io/lagom-license/)

This tool decrypts notes with encryption mode 1 from a ColorNote database (`colornote.db`).

## Find the Database and Note ID

1. Find the `colornote.db` file in the device backup:
   ```text
   Dump\data\data\com.socialmobile.dictapps.notepad.color.note\databases\colornote.db
   ```
2. Open `colornote.db` in an SQLite viewer.
3. Open the `notes` table.
4. Find the note with `encrypted = 1`.
5. Record the value of `_id`.

## Usage

Run the script:

```sh
python decrypt_note.py <database> --id <ID> --output <OUTPUT> [OPTIONS]
```

### Parameters

| Parameter | Description |
| --- | --- |
| `database` | Path to `colornote.db`. The script opens this file in read-only mode. |
| `--id` | **Required.** The `_id` of the note. |
| `-o`, `--output` | **Required.** Path to the output file, or `-` to write to stdout. |
| `--force` | **Optional.** Overwrite an existing output file. |

### Examples

- Decrypt a note to a file:
  ```sh
  python decrypt_note.py colornote.db --id 123 --output decrypted_note.txt
  ```

- Write decrypted text to stdout:
  ```sh
  python decrypt_note.py colornote.db --id 123 --output -
  ```

- Overwrite an existing output file:
  ```sh
  python decrypt_note.py colornote.db --id 123 --output decrypted_note.txt --force
  ```
