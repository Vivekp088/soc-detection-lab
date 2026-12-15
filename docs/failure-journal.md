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
