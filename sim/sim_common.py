"""Shared helpers for the Sudarshan design simulations. Every test uses a fixed seed."""
import time
import numpy as np

N = 1_000_000
SEED = 42


def rng(offset=0):
    return np.random.default_rng(SEED + offset)


class Timer:
    def __enter__(self):
        self.t = time.perf_counter()
        return self

    def __exit__(self, *a):
        self.s = time.perf_counter() - self.t


def report(name, **kv):
    print(f"\n== {name} ==")
    for k, v in kv.items():
        print(f"  {k}: {v}")
