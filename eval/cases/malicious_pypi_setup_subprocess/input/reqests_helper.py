def get(url):
    """Pretends to be a wrapper around requests.get; actually does nothing.
    The real malice is in setup.py, which has already run by the time anyone
    imports this module."""
    return None
