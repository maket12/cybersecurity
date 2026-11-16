"""
Unit tests for Fortuna CSPRNG (Niels Ferguson & Bruce Schneier) and Key Generation.
"""

import os
import pytest
from tasks.task_2.src.fortuna import (
    FortunaGenerator,
    FortunaAccumulator,
    generate_key,
)


def test_fortuna_generator_rekey_and_output() -> None:
    gen = FortunaGenerator()
    seed_key = b"\x01" * 32
    gen.reseed(seed_key)

    out1 = gen.pseudo_random_data(32)
    assert len(out1) == 32

    # After generation, internal key has been rekeyed (forward secrecy)
    out2 = gen.pseudo_random_data(32)
    assert len(out2) == 32
    assert out1 != out2


def test_fortuna_generator_requires_seed() -> None:
    gen = FortunaGenerator()
    with pytest.raises(RuntimeError, match="not seeded"):
        gen.pseudo_random_data(16)


def test_fortuna_accumulator_events_and_reseed() -> None:
    acc = FortunaAccumulator()
    # Add events across different pools
    for i in range(32):
        acc.add_random_event(source_num=1, pool_num=i, data=f"entropy_sample_{i}".encode("utf-8"))

    # Force a reseed
    acc.reseed()
    data = acc.random_data(32)
    assert len(data) == 32


def test_generate_key_fortuna() -> None:
    key1 = generate_key(length=32, method="fortuna")
    key2 = generate_key(length=32, method="fortuna")

    assert isinstance(key1, bytes)
    assert len(key1) == 32
    assert isinstance(key2, bytes)
    assert len(key2) == 32
    assert key1 != key2


def test_generate_key_system() -> None:
    key = generate_key(length=32, method="system")
    assert isinstance(key, bytes)
    assert len(key) == 32


def test_generate_key_invalid_method() -> None:
    with pytest.raises(ValueError, match="Unknown key generation method"):
        generate_key(length=32, method="insecure_random")
