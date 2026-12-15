# Guided demo · analyst shift

Run `python workbench.py` and open http://127.0.0.1:8765.

1. Load the reference scenario. The expected queue is 8 events: 2 review, 3 clear, 3 unknown.
2. Compare the baseline and revised rule. The expected labeled agreement is 3/8 versus 8/8.
3. Filter Review and select A01. Mark Investigating and save a note describing independent evidence needed before escalation.
4. Filter Unknown and select A05. Record the missing category as a collection-quality issue rather than a benign verdict.
5. Try closing without a rationale; the browser must reject the action. Add a rationale and save.
6. Export the JSON review. Inspect cases, validation and the separate reviews array.
7. Import the unlabeled file [custom.jsonl](../examples/custom.jsonl). Confirm the application asks before replacing saved reviews and displays validation as unavailable.
8. Run `python -m unittest -v` from the repository root. These checks cover rule logic, reference data, import limits and HTTP behavior. The browser walkthrough is a separate manual check.

All data is synthetic. Do not import raw production records.
