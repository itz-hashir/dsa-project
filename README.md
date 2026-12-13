# File compression simulator

This C++17 simulator uses Huffman coding to compress text and binary data. Run the tests with `make test` using GNU Make and a C++17 compiler.

The encoder counts each byte and uses a min-priority queue to join the two least frequent nodes until one tree remains. Ties go to the earlier node, with leaves inserted in byte order. For `BANANA`, the codes are `A = 0`, `B = 10` and `N = 11`. The six bytes become nine bits before padding.

Each `.huf` file starts with `HUF1` and a two-byte count of distinct symbols. Each entry stores a byte and its four-byte frequency. Integers use little-endian order. Codes fill each byte from the most significant bit, with zeros in any unused positions. One repeated symbol uses the code `0`. Small files can grow because the decoder needs the frequency table.
