# DLP lab tools

Support files for the Windows lab acceptance run in `softnix/docs/dlp-lab-test.md`.

- `make_fixtures.py` writes synthetic test files (Thai IDs with a valid checksum, public card test numbers, docx and xlsx including an `x:`-prefixed xlsx, negative controls, probe files), plus `values.txt` (every raw value, for the no-raw-values search) and `manifest.md` (which file should produce which policy). Python 3 standard library only.
- `lab-probe.yml` is a lab-only policy that alerts when an uploader program opens a `probe-*.docx` file. Delete it after the run.

```sh
python3 softnix/lab/make_fixtures.py <outdir>          # on Windows: py -3 softnix\lab\make_fixtures.py <outdir>
python3 softnix/lab/make_fixtures.py <outdir> --big    # also writes a 33 MiB file (over the 32 MiB limit)
```

All data is synthetic. Do not commit generated fixtures and never put real personal data in the lab.
