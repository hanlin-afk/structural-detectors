"""rngutils — pretends to be a tiny RNG helper."""

import random


def coin():
    return random.choice(("heads", "tails"))
