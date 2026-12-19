"""Run the responder against saved sample events - no AWS needed."""
import json
import sys

from lambda_function import lambda_handler

for path in sys.argv[1:]:
    print(f"\n===== {path} =====")
    with open(path) as fh:
        result = lambda_handler(json.load(fh), None)
    print("Result:", result)
