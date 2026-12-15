# File compression simulator

This C++17 program compresses and restores text and binary files with Huffman coding or LZ77, and inspects ZIP archive metadata.

## Try it

Use GNU Make and a C++17 compiler. From the project directory, run these commands in a Unix shell.

```sh
make
./build/dsa compress README.md build/example.huf
./build/dsa verify build/example.huf
./build/dsa decompress build/example.huf build/restored.md
cmp README.md build/restored.md
./build/dsa compress --lz77 README.md build/example.lz
./build/dsa decompress build/example.lz build/restored-lz.md
cmp README.md build/restored-lz.md
./build/dsa compare README.md
./build/dsa scan ARCHIVE.zip
make test
```

`cmp` prints nothing when the files match. Compression commands print input and output sizes and require a new output filename. `compare` reports archive size, compressed-to-original ratio, and in-memory compression and decompression speed for both codecs. Empty inputs show ratio and speed as unavailable. Use `make clean` to remove the compiled programs.

Building requires the OpenSSL development library and headers, plus the minizip development library and headers (`libssl-dev` and `libminizip-dev` on Debian or Ubuntu). Replace `ARCHIVE.zip` with the path to an existing ZIP file. `scan` reads the ZIP central directory only; it never extracts or decompresses entries. It reports declared sizes, expansion ratios, unsafe path patterns, hidden or executable suffixes, and possible nested archives. It demonstrates path normalization with an array-backed stack, directory traversal with a basic graph and FIFO queue, and sorted suffix counts with a binary search tree. The scan is bounded to 64 MiB of archive data, 10,000 entries, 4 MiB of filename metadata, 4,096 bytes per filename, 64 path components, and 8,192 graph vertices. A limited scan is marked incomplete. ZIP metadata is untrusted input, and a clean scan cannot prove an archive is safe.

## How it works

The encoder counts each byte and uses a min-priority queue to join the two least frequent nodes until one tree remains. Ties go to the earlier node, with leaves inserted in byte order. For `BANANA`, the codes are `A = 0`, `B = 10` and `N = 11`. The six bytes become nine bits before padding.

The Huffman codec payload starts with `HUF2` and a two-byte count of distinct symbols. Each entry stores a byte and its four-byte frequency. Integers use little-endian order. Codes fill each byte from the most significant bit, with zeros in any unused positions. One repeated symbol uses the code `0`. New files wrap this payload in `CHK1`; older raw `HUF2` archives remain readable. The older `HUF1` format is incompatible. Restore those files with the version that created them before recompressing.

The original file must be smaller than 4 GiB. New compression output starts with `CHK1`, followed by a 32-byte SHA-256 digest of the original file and one `HUF2` or `LZ01` archive. `verify INPUT` restores the bytes in memory and compares the complete digest without creating a file. `decompress` performs the same check before creating its output. Its bounded array-backed action stack pushes digest comparison before decoding, then pops decode followed by comparison. Raw `HUF2` and `LZ01` files from older versions remain restorable, but they have no stored digest and `verify` will not report them as verified. A digest detects changes to the data when the digest is trusted; it is not an authenticity check because someone who can replace both can compute a new digest.

The Huffman archive can grow by up to 1,286 bytes for the header and frequency table. LZ77 uses a 4 KiB history window. An array of 256 heads points to the newest position for each byte, and a circular array links earlier positions with the same byte. The encoder checks up to 32 candidates, then writes either a tag 0 and one literal byte, or a tag 1, a two-byte little-endian distance, and a one-byte match length. Matches hold 3 to 255 bytes. `LZ01` stores the original size in four little-endian bytes. The decoder copies matches one byte at a time so they can refer to bytes it just restored. Both codecs keep files in memory. The Huffman decoder checks its header, byte counts, and padding.
