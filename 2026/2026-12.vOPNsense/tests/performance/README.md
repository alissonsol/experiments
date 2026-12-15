<!-- COPYRIGHT (c) 2026 by Alisson Sol et al. · GUID 4285b36c-5568-44b6-9f6f-6178e1254cad -->
# Performance (`vop-loadgen`)

Spec Section 18 (TEST-P01 to P05, PERF-001 to 003); design section 24.2. These trials need controlled physical WAN-side and LAN-side peers, dual-stack, and both proxy access paths. No appliance performance trial has been executed. Without the qualification network every trial reports `blocked`, never `pass`.

## Measurement rules (TEST-P05, implemented in `src/goodput.rs`)

- goodput = 8 × unique, correct body bytes delivered inside the measured window ÷ window length. A conformant trial has a 300 s window after at least 30 s of warm-up.
- Only completed responses count, and only if their status, length and SHA-256 match the origin's `/hash`. Failed, truncated or unverified responses count zero.
- A response that spans the window end counts only its in-window bytes, and only after it has completed and verified. Bytes delivered during warm-up never count.
- Each response is counted once. No response counts for more than its body length.
- Each trial is compared with 1,000,000,000 bit/s using exact integer arithmetic. A `blocked` trial also records when its goodput was below the target, so a shortfall is never hidden.
- Every trial is reported. A cell passes only if trials 1 to 3 are present and all of them pass. There is no averaging. A window that is not conformant gives `blocked`.

## Every attempt stays on record

Each execution of a trial gets its own write-once attempt directory. Files are created exclusively and never replaced, so re-running `iperf-trial` or `http-trial` with the same `--trial` adds attempt 2 next to attempt 1:

- any failed attempt makes the cell `fail`;
- a trial number with more than one attempt is never a pass (record the cell again in a new run);
- an attempt that started but wrote no evidence (an interrupted run) shows as `blocked`.

## Profiles

- **TEST-P01:** `iperf3 -c <peer> -P 8 -t 300 -O 30 -J` with `-4`/`-6`, plus `-R` for downstream. iperf3 runs the 30 s omit period in addition to `-t` and leaves it out of the final sums. Goodput is the receiver's payload bytes × 8 ÷ max(300 s, reported seconds).
- **TEST-P01 reports (no threshold):** for each family and mode, one `--bidir` run (`iperf-trial --direction bidirectional`) and UDP loss upstream and downstream (`iperf-udp`: `iperf3 -u -b <rate> -t 300 -O 30 -J`). The UDP report records lost/total datagrams, loss percent and jitter. `matrix` stays `blocked` until each of these 12 reports exists.
- **TEST-P02 and P03:** 8 flows download unique 32 MiB objects through the appliance. The origin log must show one complete delivery *to the appliance* for each counted response, meaning the request carried `Via` or came from an `--appliance-source` address. Responses without such a delivery are excluded, including those delivered straight to the client (a bypass).
- **TEST-P04:** `prepopulate` downloads and verifies the objects. With `--origin-admin` it then fetches each object again and checks that the origin served no body bytes (residency). With `--evidence-root`/`--run-id` it records the result under `TEST-P04/prepopulation/`. An `http-trial --profile p04` is `blocked` unless the run holds a passing prepopulation record for the same objects. During the trial, any object the origin served body bytes for is excluded as "not a cache hit". Validation requests without a body are recorded separately.

## The client setup must match the cell

`http-trial` records a trial as `blocked` when the client setup does not exercise the cell:

- P02 needs an `http://` `--base`; P03/P04 need `https://`;
- `explicit` needs `--proxy`, and `transparent` must not have one;
- P03/P04 need `--ca` (the inspection CA) and `--origin-ca` (the origin's own test CA), and the two must not share a certificate;
- P03/P04 need a reference for the origin's own certificate, either `--origin-cert server.pem` or an `https://` `--hash-base`.

The `/hash` client goes directly to the origin, without the proxy, and trusts only `--origin-ca`. The download client trusts only `--ca`. Every HTTPS response records the SHA-256 of the TLS leaf certificate the client saw. For P03/P04, a response without a certificate, or with the origin's own certificate (from `--origin-cert`, or as seen by the `/hash` client), is an encrypted tunnel, splice or bypass and is excluded.

## Inspection evidence

`--inspection-evidence <file>` must hold a document from the appliance-side exporter:

```json
{
  "schema": "vop-loadgen/inspection/v1",
  "run_id": "run-2026-12-13",
  "cell": "TEST-P03/downstream/ipv4/ips/explicit",
  "trial": 1,
  "from": "2026-12-13T10:00:00Z",
  "to": "2026-12-13T10:06:00Z",
  "objects": [{ "object": "33554432/<seed>", "antivirus": "complete", "ids": "complete" }]
}
```

The trial is `blocked` unless the file parses and names this run, cell and trial, and unless its span covers the whole trial. A counted response whose object lacks `complete` antivirus and IDS/IPS results is excluded. The file is read after the trial; `--inspection-wait-secs` waits for the exporter to write it.

## Commands

```bash
vop-loadgen iperf-command --server 2001:db8::10 --family ipv6 --direction downstream
vop-loadgen iperf-trial   --server 198.51.100.10 --family ipv4 --direction upstream \
  --mode ids --trial 1 --evidence-root "$EVIDENCE" --run-id run-2026-12-13
vop-loadgen iperf-udp     --server 198.51.100.10 --family ipv4 --direction downstream --bitrate 1000M \
  --mode ids --trial 1 --evidence-root "$EVIDENCE" --run-id run-2026-12-13
vop-loadgen prepopulate   --base https://origin.test:8443 --ca inspection-ca.pem --origin-ca origin-ca.pem \
  --proxy http://192.0.2.1:3128 --origin-admin http://198.51.100.10:9090 \
  --evidence-root "$EVIDENCE" --run-id run-2026-12-13
vop-loadgen http-trial    --profile p03 --family ipv4 --access explicit --mode ips --trial 1 \
  --base https://origin.test:8443 --hash-base https://198.51.100.10:8443 \
  --ca inspection-ca.pem --origin-ca origin-ca.pem --origin-cert server.pem \
  --proxy http://192.0.2.1:3128 --origin-admin http://198.51.100.10:9090 --appliance-source 198.51.100.1 \
  --inspection-evidence ./scan-evidence.json --inspection-wait-secs 120 \
  --evidence-root "$EVIDENCE" --run-id run-2026-12-13
vop-loadgen matrix --evidence-root "$EVIDENCE" --run-id run-2026-12-13
```

Exit codes: 0 pass, 3 fail, 4 blocked, 2 usage or runtime error.

Evidence files go under `<evidence-root>/<run-id>/`:

- `TEST-Pxx/<cell>/trial-<n>/attempt-<k>/attempt.json`: written when the attempt starts.
- `.../attempt-<k>/raw.json`: the raw iperf3 output, or the per-response byte timelines with leaf certificate fingerprints.
- `.../attempt-<k>/evidence.json`: the QUAL-003 fields and the verdict.
- `TEST-P04/prepopulation/*.json`: prepopulation and residency records.
- `matrix.json` and `manifest.json`: the matrix verdict, and the SHA-256 of every file. These are the only files that are rewritten.
