# FileMaker Encryption At Rest (EAR)

The complete scheme, reproducible offline in pure Python given the password or
the raw AES key.

## Layout

- Magic `HBAMe` at offset 0x0F. A normal (unencrypted) file is `HBAM7`.
- 4096-byte sectors. Sector 0 is plaintext: it holds the magic, the cleartext
  password hint (UTF-16LE), and the KDF salt.
- Salt: 16 bytes at sector 0, offset 0xFA.

## Sector 0 EAR metadata

| Offset | Length | Content |
|--------|--------|---------|
| 0x0F-0x13 | 5 | Magic: `HBAMe` (encrypted) or `HBAM7` (plain) |
| 0x30-0x31 | 2 | EAR tag: `02 01` (zero in unencrypted files) |
| 0xFA-0x109 | 16 | PBKDF2 KDF salt |
| 0x10A-0x12B | 34 | Key verification hash |
| 0x12C-0x14F | 36 | UTF-16LE timestamp of encryption |

## Key derivation

A single PBKDF2 call produces all key material:

    material = PBKDF2-HMAC-SHA1(password.encode("utf-16-le"), salt, 18000, dklen=74)
    aes_key  = material[0:32]      # AES-256 encryption/decryption key
               material[32:37]     # unused (PBKDF2 block boundary gap)
    hmac_key = material[37:69]     # HMAC-SHA256 integrity key

The password is UTF-16LE. 18000 iterations, 74-byte output. The 5-byte gap at
bytes 32-36 is an artifact of the storage engine's copy loop, which uses a
37-byte stride when filling two key blocks from the PBKDF2 output.

For decryption, only the AES key (first 32 bytes) is needed. The HMAC key is
needed to verify or recompute the per-sector MAC.

The derivation is one-way: given a password and salt, the key is deterministic,
but recovering the password from the key is computationally infeasible. The AES
key alone is sufficient to decrypt every sector in the file without knowledge of
the original password. This is why `--key` mode exists: if you have the raw key
from any source, you do not need the password.

## Per sector (s >= 1)

    ciphertext = sector[0:4064]
    iv         = sector[4064:4080]    # first 4 bytes = little-endian sector index
    mac        = sector[4080:4096]    # 16-byte HMAC-SHA256 (see below)
    plaintext  = AES-256-CBC-decrypt(aes_key, iv, ciphertext)

## Per-sector integrity MAC

Each sector carries a 16-byte MAC at bytes 4080-4095:

    mac = HMAC-SHA256(hmac_key, sector[0:4080])[:16]

The input is the ciphertext body (4064 bytes) concatenated with the IV (16
bytes). FileMaker verifies this MAC lazily on each sector read; a corrupted
MAC causes a "file is damaged" error. The MAC is computed by `Draco::CaculateHMAC`
(sic) in the storage engine.

## HBAM sector capacity

EAR sectors reserve 32 bytes for the IV+MAC trailer, leaving 4064 bytes per
sector (versus 4096 in an unencrypted file). The HBAM sector header stores
this capacity as a uint16 big-endian at bytes 14-15 of each sector. When
stripping EAR, this field must be increased by 32 and the trailer zeroed.

## Producing an openable unencrypted file

To convert an EAR file to a standard unencrypted fmp12 that FileMaker opens:

1. Sector 0: change magic byte at 0x13 from `0x65` ('e') to `0x37` ('7').
   Zero the EAR tag (0x30-0x31) and KDF metadata (0xFA-0x14F).
2. Each data sector: decrypt the 4064-byte ciphertext. Add 32 to the uint16 BE
   at bytes 14-15 (HBAM capacity). Zero the 32-byte IV+MAC trailer.

## Verifying a password

EAR has no up-front key check. A guess is confirmed by decrypting body sectors:

1. Entropy gate (cheap reject): a wrong key yields near-random plaintext
   (entropy ~7.95 bits/byte); a correct key yields structured fmp12 data
   (a few bits/byte). This rejects wrong guesses after one or two sectors.
2. Authority: scan the decrypted body for FileMaker's version string
   (`Pro 26.0`, `FileMaker 19.6`, etc.), which appears after XOR 0x5A only under
   the right key.

## Security note

18000 PBKDF2-HMAC-SHA1 iterations is weak by modern standards. A stolen EAR file
with a short or common password is affordably crackable offline, which is the
point of this tool for files I own.
