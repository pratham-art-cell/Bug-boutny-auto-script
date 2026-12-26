"""Small helpers without any dependency, for the offline tests too."""

from typing import TypeVar

T = TypeVar("T")


def must(value: T | None) -> T:
    """`value`, or a failed test when there is none.

    Many functions answer None for "nothing found". Where a test expects something, this
    gives a clear failure (and tells the editor that the value is not None)."""
    if value is None:
        raise AssertionError("a value was expected here, but the function returned None")
    return value
