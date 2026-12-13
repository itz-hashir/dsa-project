# dsa-project

A small Python file compression simulator focused on understanding compression and risky archives.

## Features

- Huffman byte compression and decompression
- LZ77 compression and decompression
- Side-by-side compressed size and elapsed-time comparisons
- Compression-ratio and expansion-limit checks for zip-bomb warnings
- SHA-256 integrity verification
- Optional AES-GCM password protection
- Suspicious archive-member filename checks
- JSON action logs with compression ratio and speed summaries

## Installation

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install -e ".[test,security]"
```

## Usage

The command-line interface is added in a later project increment. The codec API is available now:

```python
from compression_simulator.huffman import compress, decompress

compressed = compress(b"hello hello hello")
assert decompress(compressed) == b"hello hello hello"
```

## Tests

```bash
python3 -m pytest -q
```

No continuous-integration workflows are used; the suite is intended for local review.
