# File compression simulator

This C++17 program compresses and restores text and binary files with Huffman coding or LZ77.

## Try it

Use GNU Make and a C++17 compiler. From the project directory, run these commands in a Unix shell.

```sh
make
./build/dsa compress README.md build/example.huf
./build/dsa decompress build/example.huf build/restored.md
cmp README.md build/restored.md
./build/dsa compress --lz77 README.md build/example.lz
./build/dsa decompress build/example.lz build/restored-lz.md
cmp README.md build/restored-lz.md
./build/dsa compare README.md
make test
```

`cmp` prints nothing when the files match. Compression commands print input and output sizes and require a new output filename. `compare` reports archive size, compressed-to-original ratio, and in-memory compression and decompression speed for both codecs. Empty inputs show ratio and speed as unavailable. Use `make clean` to remove the compiled programs.

## How it works

The encoder counts each byte and uses a min-priority queue to join the two least frequent nodes until one tree remains. Ties go to the earlier node, with leaves inserted in byte order. For `BANANA`, the codes are `A = 0`, `B = 10` and `N = 11`. The six bytes become nine bits before padding.

Each `.huf` file starts with `HUF2` and a two-byte count of distinct symbols. Each entry stores a byte and its four-byte frequency. Integers use little-endian order. Codes fill each byte from the most significant bit, with zeros in any unused positions. One repeated symbol uses the code `0`. The older `HUF1` format is incompatible. Restore those files with the version that created them before recompressing.

The original file must be smaller than 4 GiB. The Huffman archive can grow by up to 1,286 bytes for the header and frequency table. LZ77 uses a 4 KiB history window. An array of 256 heads points to the newest position for each byte, and a circular array links earlier positions with the same byte. The encoder checks up to 32 candidates, then writes either a tag 0 and one literal byte, or a tag 1, a two-byte little-endian distance, and a one-byte match length. Matches hold 3 to 255 bytes. `LZ01` stores the original size in four little-endian bytes. The decoder copies matches one byte at a time so they can refer to bytes it just restored. Both codecs keep files in memory. The Huffman decoder checks its header, byte counts, and padding. Changes that preserve its counts can go undetected.
