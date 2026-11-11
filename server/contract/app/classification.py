"""Detectors run inside the server; the tests ask it."""

from harness import hook


def valid_iin(value):
    return hook("call", {"fn": "valid_iin", "value": value})["result"]


def valid_iban(value):
    return hook("call", {"fn": "valid_iban", "value": value})["result"]


def classify(text):
    return hook("call", {"fn": "classify", "value": text})["result"]
