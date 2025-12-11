Input Validation Fuzzer
-----------------------
Simple, safe fuzzing of web forms. Sends payloads and reports reflection / error indicators.

Send crafted payloads into form parameters to discover input validation weaknesses (reflections, error messages). Non-destructive fuzzing only; use only on authorized targets.

Installation:
cd fuzzer
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt

# run
python fuzzer.py https://example.com/login


Important:
 - Only test systems you own or have permission to test.
 - This tool is for discovery and learning, not exploitation.
