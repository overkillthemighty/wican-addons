# meshtastic: design notes

How the add-on is built, for people changing it. For using it, see [README.md](README.md).

The add-on is a port to Berry of `mesh_link`, a C component that was built into the
overkillthemighty WiCAN firmware fork until 6.0.0-beta.1927. The C code
(`components/mesh_link` in the meatpi-components fork, in the history of the `volt-build`
branch) was the reference. The differential tests below ran both versions side by side.

## Files

| File | Global | Ported from |
|---|---|---|
| `stream.be` | `ml_stream` | `mesh_link_pb.c` framing and sync guard |
| `proto.be` | `ml_proto` | `mesh_link_pb.c` FromRadio decode, ToRadio encode |
| `nodecfg.be` | `ml_nodecfg` | `mesh_link_nodecfg.c`, `mesh_link_node.c` |
| `pki.be` | `ml_pki` | `mesh_link_pki.c` |
| `chal.be` | `ml_chal` | `mesh_link_chal.c` |
| `gate.be` | `ml_gate` | `mesh_link_auth.c` |
| `report.be` | `ml_report` | `mesh_link_report.c` |
| `cfg.be` | `ml_cfg` | `mesh_link_settings.c`, with allow1..allow4 |
| `main.be` | | `mesh_link.c`, `mesh_link_events.c`, `mesh_link_report_send.c`, `mesh_link_port.c` |

## Rules every module follows

- **One global per file**, named in the table, and the file ends with `return <it>`. `main.be`
  does `load("x.be")`. A test does `harness.source("x.be")`. No other top-level names, so
  nothing shadows a binding or a Berry builtin.
- **Pure modules** (all but `main.be`) call no add-on binding except the helpers that exist
  in both VMs: `wire`, `crc`, `ct_equal`. Time and randomness come in as arguments, as in
  the C (`now_us`, `epoch`, `clock_valid`, an `rng` function returning 0..2^32-1).
- **C names and meanings.** A C function `ml_chal_request(c, ...)` becomes
  `ml_chal.request(c, ...)`. Constants keep their C names (`ml_chal.TTL_S`). A C struct
  becomes an instance of a small class (`ml_chal.state()`), with the C field names.
  Verdicts and results are the C enum's words in lower case as strings (`"accept"`,
  `"stranger"`; `ml_verdict_word()` gives the same words). Out-parameters become a
  returned list or map. This keeps the differential tests against the C simple.
- **Integers** are 64-bit in the firmware's Berry, so `int64_t` microseconds and `uint32_t`
  node ids fit as they are. Mask with `& 0xFFFFFFFF` where the C relies on 32-bit wrap.
- **Packets** (`ml_packet_t`) are maps with the C field names: `from`, `to`, `id`, `channel`,
  `rx_time`, `hop_limit`, `hop_start`, `transport`, `want_ack`, `pki`, `pubkey` (bytes, or nil),
  `decoded`, `portnum`, `payload` (bytes), `request_id`. A decoded frame
  (`ml_fromradio_t`) is `{"kind": "packet"|"my_info"|"config_complete"|"rebooted"|"other",
  "value": int, "pkt": map}`.
- **Bytes in, bytes out.** Frames are `bytes`. Texts are Berry strings (UTF-8).
- **Bounded work.** Every loop is bounded by the input size or a C constant. A hostile frame
  must not cost more than a well-formed one of the same size.
- **No exceptions on bad input.** A malformed frame returns nil or false as in the C. Only a
  programming error (a wrong argument type) may raise.

## Tests

`test/*.be`, run by `harness/run.sh` (the PC harness, not published yet). Each C host test (`mesh_link/host_test/main/test_*.c`)
is ported case by case into `test/<module>.be`, with the same vectors.

The differential tests run the Berry modules and the C `mesh_link` side by side on random
input, when the harness is built with the C (`harness.has_oracle()`):

- `test/diff_gate.be`: 24 runs of 300 random DMs through `gate.check` and the C
  `ml_auth_check`, with random settings. Every step compares the verdict, the command, the
  reply text, the RNG calls and the whole gate state. Every verdict must come up.
- `test/diff_codec.be`: 6000 random and mutated FromRadio bodies through `proto.decode`;
  random streams of frames, junk, gaps and losses through `stream.be`; 2500 random report
  lists and readings through `report.be`; 2000 random config frames through `nodecfg.be`.

One known difference: a report resolution outside `report.be`'s exact path (more than 18
digits, or an exponent past 22, such as `1e40`) is read by Berry's `real()`, which can be
one bit off `strtod()`. The test allows 1e-15; the frames built from it are still equal.

`test/handshake.be` measures a 1.7 KB handshake (45 frames). The engine hands `on_data` at
most 1 KB a call. At the prices measured on the car (`harness/device_costs.txt`, 2026-12-28)
that call costs about 59 ms: 1 KB in allocates about 80 KB (decoding copies), with a
collection on top. That is past `cpu: "low"`'s 50 ms, so the add-on is `cpu: "normal"`
(200 ms a call, 20 % of 10 s). The tests hold the busiest call under 100 ms and the share
under 10 %, half the limits, because the prices can read half the device's time for this
kind of work. Cutting the decoder's copying would let it go back to `low`.

`rx.be` queues what the port delivers and decodes at most 6 frames or 40 ms a call, the
rest from a 100 ms timer: the busiest handshake call is about 41 ms at the measured prices,
down from 179 ms, and a handshake takes about a second instead of one call. The order of a
loss, a gap and data is kept, so the sync guard holds. Costs of the queue: it holds 4 KB, and
a node that sends faster than about 60 frames a second overflows it; each overflow counts as
a loss (`desyncs`, held DMs voided), so `desyncs` can then mean the add-on was slow, not the
line. An internal error anywhere (a report or an action included) also clears the queue.

`test/session_edge.be` covers the session's edge cases: a replayed command in the second
after the clock becomes valid or steps (refused as `before_boot`), unplug and replug back
to ready, a node reboot, lost bytes, more than 4 DMs in a burst, report ACK / NAK / retries /
PKI refusal, and the busiest call: 4 held commands of the longest accepted size released
together with 1 KB of new frames, about 19,700 instructions (13 ms).

## Choices that differ from the C (review, 2026-12-27)

- `track_clock()` runs before every gate check, not only in the 1 s tick, so `boot_epoch`
  is current as in the C.
- `want_config` waits for the first quiet gap after the port opens. The engine's gap clock
  starts at the open, so a reply sent at once would arrive with no gap and be discarded by
  the unsynced stream (the C has the same loss and retries after 10 s). The 10 s retry
  still sends at once.
- A new handshake (a node reboot) voids the held DMs.
- Every callback catches errors: counted in `faults`, logged once a minute with the error's
  type only. A restart would clear the gate's lockouts and seen ring. The firmware's time
  limit cannot be caught (it uses `be_exit`).
- The firmware allows 16 values and 47 characters per text. Decode errors count in
  `desyncs`; voided and dropped DMs in `dms_lost`; settings errors show in `warnings`;
  report retries and skips are not shown.

## Size: the installed copy is stripped (2026-12-27)

The engine allows 96 KB of source per add-on, comments included. The commented modules
alone pass 85 KB. Without comments and indentation they are about 48 KB. So the files here
stay readable, and `tools/pack.py` writes the installable copy: comments and indentation
removed, every line break kept, so a line number in an error on the device is the line here
(about 60 KB). `harness/run.sh` checks and tests the packed copy, so what is tested is what
is installed. Do not strip by hand.

## Memory: the add-on collects its own garbage (2026-12-27)

On firmware 1915, a collection forced by a refused block (the add-on at its `psram_kb`) runs
no destructors, so the buffers of dead `bytes()` leak until the add-on runs out of memory.
Berry's own collection starts only at twice the live memory, which for this add-on is past
its cap. So `main.be` calls `gc.collect()` itself above 70 % of the cap (`ml_session.tidy()`,
in the 1 s tick, in the serial callback and after each frame: 1 KB of handshake frames in
one call reached the cap without the last). `test/handshake.be` fails above 90 % of the cap.
