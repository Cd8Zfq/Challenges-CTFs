# HEIF Heist — heap overflow in the IOVL alpha path

A complete, self-contained pwn challenge built around a real bug in
`libheif`'s overlay compositing code (`HeifPixelImage::overlay()`), the one
used in the "hacking OpenAI through Discourse" chain.

The service is a tiny image converter: it accepts a `MHIF` container (a
deliberately simplified, pedagogical stand-in for HEIF/ISOBMFF), composites
an overlay on top of a canvas, and returns a PAM image. One crafted file
moves the decode context's post-processing callback to `win_postprocess()`
and prints the flag.

```
$ make && ./solve.sh
[*] win_postprocess = 0x4053a0
[+] GCDxGLORY{h34p_0v3rfl0w_1n_h31f_10v1_0v3rly}
```

---

## Why this bug

`libheif` represents a derived `iovl` (image overlay) item as
"draw image *B* on image *A* at offset (*dx*, *dy*), optionally with an
8-bit alpha plane". The clipping code mixed signed offsets with unsigned
widths:

```c
/* vulnerable */
if (dx < 0) { in_x0 = -dx; out_x0 = 0; in_w -= in_x0; }
...
if ((uint32_t)dx + in_w > out_w)   /* negative dx -> huge unsigned value */
  in_w = out_w - (uint32_t)dx;     /* 128 - (-11) == 139, pas 128 */
```

With the alpha blending path the destination index is not normalized by
`in_x0`:

```c
for (uint32_t x = in_x0; x < in_w; x++)
  blend(dst_row + (out_x0 + x) * bpp, ...);   /* x already starts at in_x0 */
```

so the last row is written `|dx|` pixels past the end of the canvas. On the
challenge instance `dx = -11`, `bpp = 3` → **33 bytes of heap overflow**.
The opaque path uses a `memcpy` bounded by `in_w - in_x0` and is safe, which
is why only files that carry an alpha plane trigger the bug.

Upstream fixed it in commit
`85e21ad44eba931314337300a2376b8d28f085ae`
("simplify overlay overlap area computation", 2025-05-05) **without a CVE**.
Debian shipped `DSA-6417-1` on 2026-08-08 for `libheif` 1.19.7/1.19.8.

The two source documents that inspired the challenge are part of the
repository:

| Source | Local copy |
| --- | --- |
| LiveOverflow, *How an Image Causes a Heap Buffer Overflow // libheif* — <https://www.youtube.com/watch?v=IsQ-OuoxlUk> | [`docs/sources/video-transcript.md`](docs/sources/video-transcript.md) |
| Hacktron, *Hacking OpenAI* — <https://www.hacktron.ai/blog/hacking-openai> | [`docs/sources/article-hacking-openai.md`](docs/sources/article-hacking-openai.md) |

---

## Quick start

Requirements: a C compiler (`cc`), `make`, `python3` (stdlib only). Docker is
optional.

```sh
make                 # build/heifd (non-PIE) + build/offsets.json
make test            # parser + model + overlay guard + PoC mapping + ASan

make solve           # build, then run the reference exploit locally
make e2e             # run the reference exploit three times

make dist            # dist/heifd, dist/mhif.h, dist/sample.mhif
docker compose up --build          # service on tcp/1337
python3 exploit/exploit.py --remote 127.0.0.1:1337
```

Manual play:

```sh
./build/heifd --version            # prints win_postprocess address
./build/heifd --selftest           # checks the glibc heap layout
./build/heifd --file in.mhif out.pam
./build/heifd --serve              # framed protocol on stdin/stdout
python3 tools/mhifgen.py sample sample.mhif
python3 tools/mhifgen.py inspect sample.mhif
```

---

## Repository layout

```
include/            public headers (MHIF format, overlay, decoder, server)
src/                vulnerable decoder + overlay implementation
  overlay.c         the bug, bug-for-bug; -DPATCHED builds the fixed version
  decoder.c         heap layout, decode context, post-processing callback
  server.c          length-prefixed request/response loop
tools/
  mhifgen.py        MHIF builder/inspector, sample generator, PoC generator
  gen_offsets.py    nm/readelf -> build/offsets.json
exploit/exploit.py  reference exploit (stdlib only, local or remote)
tests/              parser tests, Python model, runtime canary, e2e
docs/               background, vulnerability, format, exploitation, hints
docs/sources/       the two source documents
solutions/WRITEUP.md full solution
```

---

## The MHIF format in one screen

Little endian, 16-byte header, then 40-byte item records, then payloads:

```
offset 0   char[4]  "MHIF"
offset 4   u16      version = 1
offset 6   u16      flags
offset 8   u32      item_count (1..64)
offset 12  u32      reserved
```

Each record: `id, kind, channels, width, height, data_offset, data_size,
alpha_offset, alpha_size, base_id, overlay_id, dx, dy, blend, reserved[7]`.
`kind` is `1` (image) or `2` (IOVL), `blend` is `0` (opaque) or `1` (alpha).
Item id `1` is the primary IOVL item. Offsets are absolute file offsets.

The challenge instance is:

| Item | Geometry | Payload |
| --- | --- | --- |
| id 1, IOVL | 128×8 | `dx=-11`, `dy=0`, alpha blend |
| id 2, image | 128×8×3 | canvas, 3072 bytes |
| id 3, image | 160×8×3 | overlay, 3840 bytes + 1280-byte alpha plane |

Total file size: 16 + 3×40 + 3072 + 3840 + 1280 = **8328 bytes**.

See [`docs/03-format-mhif.md`](docs/03-format-mhif.md) for the full tables.

---

## Protocol

```
client -> server    u32 length (LE) | length bytes of MHIF
server -> client    u32 status     | u32 length | payload
```

`status 0` means success and the payload is a PAM (`P7`) image; `status 1/2`
means a framing/decode error and the payload is a text message.

The server keeps the decoded buffers alive between requests on purpose
(a bump-allocator-like heap), so the layout of the canvas and of the decode
context is deterministic from request to request.

---

## Goal

The flag is not in any file you can read from the service. It is readable
only by `win_postprocess()`, which the decoder calls through
`ctx->postprocess`. Your file must overwrite that pointer with a single
33-byte overflow.

Start with [`docs/01-heif-background.md`](docs/01-heif-background.md);
if you get stuck, [`docs/05-hints.md`](docs/05-hints.md) has progressive
hints and [`solutions/WRITEUP.md`](solutions/WRITEUP.md) has the full
walkthrough.

---

## Notes and limitations

* The heap layout assumed by the exploit is glibc's: `malloc(3072)` gets a
  3088-byte chunk, `malloc(48)` gets a 64-byte chunk, and the second object
  therefore starts 3088 bytes after the first. The `--selftest` mode checks
  this and the test-suite is expected to run on Linux/glibc (CI: Ubuntu
  24.04, container: Debian 12). On Windows or musl the arithmetic differs;
  the source is still buildable, but `make test`/`make e2e` are not
  meaningful there.
* `MHIF` is not ISO BMFF. It keeps only the semantics needed to reproduce
  the overlay logic; real `.heic` files are out of scope.
* The binary is built non-PIE so that `win_postprocess` has a stable
  absolute address — this is a deliberate simplification for a teaching
  challenge, not a claim about real deployments.

## License

MIT — see [`LICENSE`](LICENSE).
