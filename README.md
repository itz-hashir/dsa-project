# File compression simulator

This C++17 program compresses and restores text and binary files with Huffman coding. It uses a custom `.huf` format.

## Try it

Use GNU Make and a C++17 compiler. From the project directory, run these commands in a Unix shell.

```sh
make
./build/dsa compress README.md build/example.huf
./build/dsa decompress build/example.huf build/restored.md
cmp README.md build/restored.md
make test
```

`cmp` prints nothing when the files match. Both commands print the input and output sizes and require a new output filename. Use `make clean` to remove the compiled programs.

## How it works

The encoder counts each byte and uses a min-priority queue to join the two least frequent nodes until one tree remains. Ties go to the earlier node, with leaves inserted in byte order. For `BANANA`, the codes are `A = 0`, `B = 10` and `N = 11`. The six bytes become nine bits before padding.

Each `.huf` file starts with `HUF2` and a two-byte count of distinct symbols. Each entry stores a byte and its four-byte frequency. Integers use little-endian order. Codes fill each byte from the most significant bit, with zeros in any unused positions. One repeated symbol uses the code `0`. The older `HUF1` format is incompatible. Restore those files with the version that created them before recompressing.

The original file must be smaller than 4 GiB. The archive can grow by up to 1,286 bytes for the header and frequency table. Both files must fit in memory. The decoder checks the header, byte counts, and padding. Changes that preserve the counts can go undetected.
