#!/usr/bin/env python3
import subprocess
import os

core = os.path.join(os.path.dirname(os.path.abspath(__file__)), "rex_core.exe")
sample = os.path.join(os.path.dirname(os.path.abspath(__file__)), "tests", "samples", "plain.bin")

print(f"Core: {core}")
print(f"Sample: {sample}")
print(f"Core exists: {os.path.isfile(core)}")

if os.path.isfile(core):
    p = subprocess.run([core, sample, "--json"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    print(f"returncode: {p.returncode}")
    print(f"stdout: '{p.stdout}'")
    print(f"stderr: '{p.stderr}'")
    # Check if stdout is valid JSON
    try:
        import json
        d = json.loads(p.stdout)
        print("JSON is valid!")
    except Exception as e:
        print(f"JSON is invalid: {e}")
else:
    print("rex_core.exe not found")