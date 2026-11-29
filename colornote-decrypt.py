#!/usr/bin/env python3
"""Decrypt every ColorNote note with encryption mode 1.

ColorNote uses a fixed password and salt for rows where encrypted = 1.
The key derivation uses PKCS#12 SHA-256 KDF.
The cipher uses AES-256-CBC with PKCS#7 padding and a zero IV.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import os
import re
import sqlite3
import sys
from pathlib import Path

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.padding import PKCS7


FIXED_PASSWORD = "ColorNote Password"
FIXED_SALT = b"ColorNote Fixed Salt"
ITERATIONS = 20
ZERO_IV = bytes(16)


class DecryptionError(Exception):
    """Raised when decryption fails."""


def _repeat_to_multiple(value: bytes, block_size: int) -> bytes:
    """Repeat bytes until length is a multiple of block_size."""
    if not value:
        return b""
    output_size = block_size * ((len(value) + block_size - 1) // block_size)
    repetitions = (output_size + len(value) - 1) // len(value)
    return (value * repetitions)[:output_size]


def pkcs12_sha256_kdf(
    password: str,
    salt: bytes,
    iterations: int,
    output_size: int,
    purpose: int = 1,
) -> bytes:
    """Derive key bytes with PKCS#12 v1.0 KDF and SHA-256."""
    if iterations < 1:
        raise ValueError("iterations must be at least 1")
    if output_size < 1:
        raise ValueError("output_size must be at least 1")
    if purpose not in (1, 2, 3):
        raise ValueError("purpose must be 1 (key), 2 (IV), or 3 (MAC)")

    digest_size = hashlib.sha256().digest_size
    block_size = hashlib.sha256().block_size
    diversifier = bytes([purpose]) * block_size

    # Convert password to UTF-16BE bytes with null terminator
    password_bytes = password.encode("utf-16-be") + b"\x00\x00" if password else b""
    material = bytearray(
        _repeat_to_multiple(salt, block_size)
        + _repeat_to_multiple(password_bytes, block_size)
    )

    derived = bytearray()
    blocks_needed = (output_size + digest_size - 1) // digest_size
    modulus = 1 << (8 * block_size)

    for _ in range(blocks_needed):
        digest = hashlib.sha256(diversifier + material).digest()
        for _ in range(1, iterations):
            digest = hashlib.sha256(digest).digest()
        derived.extend(digest)

        repeated_digest = (digest * ((block_size + digest_size - 1) // digest_size))[
            :block_size
        ]
        addend = int.from_bytes(repeated_digest, "big")
        for offset in range(0, len(material), block_size):
            current = int.from_bytes(material[offset : offset + block_size], "big")
            material[offset : offset + block_size] = (
                (current + addend + 1) % modulus
            ).to_bytes(block_size, "big")

    return bytes(derived[:output_size])


def derive_colornote_key() -> bytes:
    """Derive the 256-bit AES key for mode 1."""
    return pkcs12_sha256_kdf(FIXED_PASSWORD, FIXED_SALT, ITERATIONS, 32)


def decrypt_locked_note(encoded_note: str) -> str:
    """Decode and decrypt note ciphertext."""
    try:
        compact = "".join(encoded_note.split())
        ciphertext = base64.b64decode(compact, validate=True)
    except (ValueError, UnicodeError) as exc:
        raise DecryptionError("the note column is not valid Base64") from exc

    if not ciphertext or len(ciphertext) % 16:
        raise DecryptionError("the decoded ciphertext is not a non-empty AES block sequence")

    decryptor = Cipher(algorithms.AES(derive_colornote_key()), modes.CBC(ZERO_IV)).decryptor()
    padded_plaintext = decryptor.update(ciphertext) + decryptor.finalize()

    try:
        unpadder = PKCS7(128).unpadder()
        plaintext = unpadder.update(padded_plaintext) + unpadder.finalize()
    except ValueError as exc:
        raise DecryptionError("invalid PKCS#7 padding; this may not be a mode-1 note") from exc

    try:
        return plaintext.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise DecryptionError("decrypted bytes are not valid UTF-8") from exc


def load_encrypted_notes(database: Path, note_id: int | None = None) -> list[sqlite3.Row]:
    """Read all mode-1 encrypted notes (optionally one _id) in read-only mode."""
    if not database.is_file():
        raise DecryptionError(f"database does not exist: {database}")

    query = "SELECT _id, title, note FROM notes WHERE encrypted = 1"
    params: tuple = ()
    if note_id is not None:
        query += " AND _id = ?"
        params = (note_id,)

    try:
        database_uri = f"{database.resolve().as_uri()}?mode=ro"
        connection = sqlite3.connect(database_uri, uri=True)
        connection.row_factory = sqlite3.Row
        try:
            return connection.execute(query + " ORDER BY _id", params).fetchall()
        finally:
            connection.close()
    except sqlite3.Error as exc:
        raise DecryptionError(f"could not read ColorNote database: {exc}") from exc


def output_filename(row: sqlite3.Row) -> str:
    """Build a safe file name like '12_My title.txt'."""
    title = re.sub(r"[^\w\- ]+", "_", row["title"] or "").strip(" _")[:60]
    return f"{row['_id']}_{title}.txt" if title else f"{row['_id']}.txt"


def write_file(destination: Path, plaintext: str, force: bool) -> None:
    try:
        with destination.open("w" if force else "x", encoding="utf-8", newline="") as stream:
            stream.write(plaintext)
        if os.name == "posix":
            destination.chmod(0o600)
    except FileExistsError as exc:
        raise DecryptionError(
            f"output already exists: {destination} (use --force to replace it)"
        ) from exc
    except OSError as exc:
        raise DecryptionError(f"could not write output: {exc}") from exc


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Decrypt all ColorNote notes with encryption mode 1."
    )
    parser.add_argument("database", type=Path, help="path to colornote.db file")
    parser.add_argument(
        "--output",
        "-o",
        default="decrypted",
        help="output directory (default: ./decrypted), or '-' for stdout",
    )
    parser.add_argument("--id", type=int, help="only decrypt the note with this _id")
    parser.add_argument(
        "--force", action="store_true", help="overwrite existing output files"
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    to_stdout = args.output == "-"

    try:
        rows = load_encrypted_notes(args.database, args.id)
        if not rows:
            which = f"_id={args.id} with encrypted=1" if args.id is not None else "notes with encrypted=1"
            raise DecryptionError(f"no {which} found")
        out_dir = Path(args.output)
        if not to_stdout:
            out_dir.mkdir(parents=True, exist_ok=True)
    except (DecryptionError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    failures = 0
    for row in rows:
        label = f"_id={row['_id']} title={row['title']!r}"
        try:
            plaintext = decrypt_locked_note(row["note"] or "")
            if to_stdout:
                sys.stdout.write(f"===== {label} =====\n{plaintext}")
                if not plaintext.endswith("\n"):
                    sys.stdout.write("\n")
                continue
            destination = out_dir / output_filename(row)
            write_file(destination, plaintext, args.force)
            print(f"decrypted {label} -> {destination}", file=sys.stderr)
        except DecryptionError as exc:
            failures += 1
            print(f"error: {label}: {exc}", file=sys.stderr)

    print(f"{len(rows) - failures}/{len(rows)} notes decrypted", file=sys.stderr)
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
