# Engineering journal

## Verified v1 failure — HTTP smoke test

Initial Ubuntu run [49457230026](https://github.com/Vivekp088/soc-detection-lab/actions/runs/49457230026) passed ten tests and failed one. The test searched for contiguous bytes that the HTML markup split between nodes.

Before:
```python
self.assertIn(b"SOC WORKBENCH", response.read())
```
After:
```python
self.assertIn(b"<title>SOC Workbench | Vivek Patel</title>", response.read())
```
Fix commit [8c22005](https://github.com/Vivekp088/soc-detection-lab/commit/8c220056b1ba8cb53aed3b1f0b87820376f55486); subsequent cross-platform run [49457682275](https://github.com/Vivekp088/soc-detection-lab/actions/runs/49457682275) succeeded. This was a test assertion defect, not evidence of a failed detector.

## v2 planned failure experiments
See engineering-v2.md and test_pipeline.py. These are intentional regression scenarios, not claims that a real incident occurred. Record new CI run links and outcomes only once observed.

## Public evidence and accessibility regression

The first public-evidence validation run [49567264900](https://github.com/Vivekp088/soc-detection-lab/actions/runs/49567264900) passed on Linux but failed on Windows because Git checkout converted the canonical LF dataset to CRLF. Set an explicit LF checkout attribute on the hashed normalized JSONL. This preserves the exact byte digest rather than weakening verification.

The first axe run [49567519757](https://github.com/Vivekp088/soc-detection-lab/actions/runs/49567519757) found non-focusable scrollable code regions in the guide on Chromium, Firefox and WebKit. Added named focusable regions and a visible focus outline. Rerun acceptance required.

That same run independently reproduced the pinned Loghub excerpt and reported 518 events, zero review signals and zero quality findings. The measured synthetic pipeline results (wall time with tracemalloc, peak traced Python allocations): 100 events 0.026651 s / 2,102,100 bytes; 1,000 events 0.112256 s / 2,102,100 bytes; 8,000 events 0.515899 s / 10,848,249 bytes. See the evidence-and-benchmark artifact and job logs. These are single CI-run measurements, not throughput guarantees or attack accuracy.
