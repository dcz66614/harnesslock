"""Errors raised by harnesslock."""


class HarnessError(Exception):
    """Base error for harnesslock operations."""


class ParseError(HarnessError):
    """Input could not be parsed."""


class LockError(HarnessError):
    """The lock could not be read, validated, or written."""
