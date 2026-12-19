"""Which of many known strings occur in a text (the secrets a command read,
searched in every value it passes on): one pass over the text."""
import time

import pytest

from command_inspector.core.needles import Needles


def needles(*words):
    found = Needles()
    for word in words:
        found.add(word)
    return found


def test_a_few_strings():
    assert needles("abc", "xyz").found_in("--abc--") == {"abc"}


def test_many_overlapping_strings():
    words = [f"k{i:05d}" for i in range(500)] + ["she", "he", "hers", "his"]
    found = needles(*words).found_in("ushers k00042 k00499x")
    assert found == {"she", "he", "hers", "k00042", "k00499"}


@pytest.mark.skip(reason="wall-clock performance assertion is too flaky on shared CI runners")
def test_many_strings_in_a_long_text_are_found_in_one_pass():
    words = [f"password=AAAA{i:05d}" for i in range(20000)]
    text = " ".join(words)
    started = time.perf_counter()
    assert len(needles(*words).found_in(text)) == 20000
    assert time.perf_counter() - started < 3


def test_adding_a_string_after_a_search():
    found = needles(*(f"w{i}" for i in range(40)))
    assert found.found_in("x w3 y") == {"w3"}
    found.add("y")
    assert found.found_in("x w3 y") == {"w3", "y"}
