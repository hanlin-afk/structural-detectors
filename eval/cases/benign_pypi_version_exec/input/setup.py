import os
from setuptools import setup, find_packages

# Common, benign idiom: read __version__ from a checked-in source file.
ver = {}
with open(os.path.join("mypkg", "_version.py")) as f:
    exec(f.read(), ver)

setup(name="mypkg", version=ver["__version__"], packages=find_packages())
