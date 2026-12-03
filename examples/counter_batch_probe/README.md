# Durable counter qualification

The benchmark uses the bounded `fetch_add` HTTP operation with `Flush`. Each of
21 randomized blocks contains a width-one and width-25 pair on one hot counter
and a second pair on distinct counters. All arms process 500 ready units on the
same preconnected pool. Resets, cap refusals, receipt replay probes and readback
run outside the measured bursts. The default pool has four connections.
The private resident retains up to 32,768 receipts, enough for all 21,840
mutations. This keeps receipt eviction writes out of the measured series.

Build the probe on Windows with the native toolchain required by Membus. Pass the
full source commit and the `librocksdb-sys` crate archive matching that commit's
`Cargo.lock`. The preparation command checks the crate checksum and stages the
sources and probes in a new directory.

```powershell
New-Item -ItemType Directory -Force target,.bench
python -B examples/counter_batch_probe/prepare.py $Revision target/counter-probe --rocksdb-crate $RocksDbCrate
Push-Location target/counter-probe
cargo build --release --locked --offline --bin membus
Pop-Location
python -B examples/counter_batch_bench.py --revision $Revision --binary target/counter-probe/target/release/membus.exe --state-dir .bench/counters
```

Save stdout to keep the JSON report. The runner starts a private resident on an
OS-assigned loopback port and writes the raw trace into the state directory. A
successful report contains all pair makespans and differences (width 25 minus
width one), each arm's first acknowledgement and useful units/s, status and
replay counts, final values, stripe holds, native group widths and OS WAL sync
calls. Process exit 2 means the run was invalid and no timings were scored.

The probe build adds observations to the pinned source. It associates receipt
versions with members of the RocksDB WriteThread group, times holds on the
resident's monotonic clock and counts the actual Windows `FlushFileBuffers`
calls on WAL files. It labels background, replay and other calls separately.
The report hashes the instrumented binary. The instrumentation can affect timing,
and the comparison covers durable counter arithmetic only.

Run the scorer and receipt validation tests with
`python -B -m unittest scripts/test_counter_batch_bench.py`.
