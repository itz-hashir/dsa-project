# File compression simulator

An educational C++17 command-line simulator for Huffman and LZ77 compression. Compare archive size and speed, check file integrity, optionally encrypt compressed files, and inspect ZIP metadata for signs of a possible zip bomb before extracting files.

The scan flags clues such as unusually high expansion ratios, suspicious names, and hidden-entry indicators. It does not extract entries or inspect file contents, so it cannot determine whether an archive contains malware.

## Build

You need GNU Make, a C++17 compiler, OpenSSL development headers, and minizip development headers. On Debian or Ubuntu, install `g++`, `make`, `libssl-dev`, and `libminizip-dev`, then run:

```sh
make
make test
```

The executable is `build/dsa`. `make clean` removes the executable and test programs.

## Commands

```sh
./build/dsa compress INPUT OUTPUT
./build/dsa compress --lz77 INPUT OUTPUT
./build/dsa compress --password INPUT OUTPUT
./build/dsa decompress INPUT OUTPUT
./build/dsa verify INPUT
./build/dsa compare INPUT
./build/dsa scan ARCHIVE.zip
./build/dsa history
./build/dsa stats
```

Compression uses Huffman coding unless you pass `--lz77`. Each compression writes a new output file; it will not overwrite an existing destination. `decompress` selects a codec from the archive header. `verify` checks a stored SHA-256 digest without creating an output file. `compare` runs both codecs on the same input and reports archive size, size ratio, and in-memory compression and decompression speed. Empty input has no meaningful ratio or speed, so those fields show `n/a`.

`scan` reads ZIP central-directory metadata. It reports declared sizes, high expansion ratios, path and hidden-entry warnings, selected filename suffix counts, and possible nested archives. It does not extract entries or inspect their contents. Treat a warning as a reason to inspect the archive further; a clean report does not establish that it is safe.

## Local activity history

The program records an attempted command after it finishes. Each row includes a UTC timestamp, command, result, total elapsed time, and codec size and timing measurements where available. A successful `compare` is one row with separate Huffman and LZ77 measurements. The log does not contain input or output paths, passwords, keys, file contents, or digests.

On Linux and other POSIX systems, the log lives at `$XDG_STATE_HOME/dsa-project/activity.log` when `XDG_STATE_HOME` is an absolute path. Otherwise it uses `$HOME/.local/state/dsa-project/activity.log`. The file is created with private permissions and capped at 16 MiB. `history` reads the newest 20 valid rows, newest first; malformed rows are reported. When the log reaches its size cap, the requested command still runs, and the program prints a warning if it cannot save that action.

`stats` uses successful `compress` commands. It groups totals by codec, shows aggregate archive-to-input size ratio, net bytes saved, and compression speed, and lists the three largest distinct savings in descending order. Negative savings are recorded; the report shows one when fewer than three larger distinct results exist. A `compare` row keeps both raw codec measurements for review, but does not enter the cumulative totals because `compress` measurements include archive wrappers. Failed actions are counted separately. Statistics reflect the records in this local log, not every run of the program on other machines.

## Data structures

The program uses each structure in a specific part of the simulator:

| Structure | Where it is used | What it does |
|---|---|---|
| Arrays | Huffman byte counts, LZ77 byte index, digests, and restore actions | Store fixed-size data and provide direct lookup. |
| Linked lists | LZ77 position chains and recent action history | Connect earlier matching positions and maintain a bounded newest-first view. |
| Stack | ZIP path components and archive restore steps | Undo path components and process integrity/decryption steps in order. |
| FIFO queue | ZIP directory walk | Visit directories in breadth-first order. |
| Basic graph | ZIP directory structure | Connect each directory to its immediate children. |
| Binary search tree (BST) | ZIP filename suffix counts | Count selected suffixes and print them in sorted order. |
| AVL tree | Compression statistics | Rank signed byte savings while keeping insertions balanced; duplicate results are counted together. |

For example, the AVL tree handles savings arriving in the order `30, 20, 10` with a right rotation, leaving `20` at the root. The other three insertion shapes exercise the remaining rotations. Its ranking reports distinct savings from largest to smallest, including negative values.

## Two short traces

For `BANANA`, the Huffman codes are `A = 0`, `B = 10`, and `N = 11`. The input becomes `10 0 11 0 11 0`, or nine bits before byte padding. The header and frequency table make this tiny sample larger on disk, which is why the simulator reports the measured archive size alongside its ratio.

For `ABABABA`, LZ77 writes the first `A` and `B` as literals. At offset 2, the earlier `A` at offset 0 starts a match with distance 2 and length 5. The decoder copies one byte at a time from the growing output, so the match restores `ABABA` after the two literals. The A-position chain ends as `6 → 4 → 2 → 0`.

## Archive formats and limits

New compressed files contain a 32-byte SHA-256 digest in a `CHK1` wrapper around one codec archive. `HUF2` stores byte frequencies and a Huffman payload. `LZ01` stores the original length followed by literal or back-reference tokens. Older raw `HUF2` and `LZ01` files can still be restored, but they have no stored digest; `verify` will not call them verified. The older `HUF1` format is incompatible with this version.

The LZ77 encoder uses a 4 KiB history window, checks up to 32 candidate positions, and records matches of 3 to 255 bytes. Both codecs keep input and output in memory. The original file must be smaller than 4 GiB. The ZIP scanner is limited to 64 MiB of archive data, 10,000 entries, 4 MiB of filename metadata, 4,096 bytes per filename, 64 path components, and 8,192 graph vertices. It also caps declared expanded size at 1 GiB; a limited scan is marked incomplete. ZIP metadata is untrusted and can be misleading.

`--password` asks for the same password twice without echoing it. Password entry requires a terminal, and the password is not accepted as a command-line argument. The archive uses AES-256-GCM with PBKDF2-HMAC-SHA256 (600,000 iterations), a random salt and nonce, and an authenticated header. Authentication finishes before decompression begins, and a failed password or tag does not create an output file. Protected inputs and checked-archive payloads are each limited to 256 MiB; wrapper overhead can make a file within the input limit too large to protect. Anyone holding the archive can try password guesses offline, so choose a long, unique password.

The SHA-256 digest detects a changed payload when the digest itself is trusted. It does not authenticate an archive if someone can replace both the data and digest. The ZIP scan is a metadata review, not an antivirus scanner, and it does not inspect nested archive contents.

## Project status

This repository currently has no `LICENSE` file, so reuse and redistribution terms have not been specified. A maintainer should add the chosen license before presenting the project as licensed open source.

The project uses a small Makefile-based build and test workflow. It has no CI/CD pipeline.
