"""Compatibility shim. No trained or validated ML model ships with this project."""


def predict_risk(*args, **kwargs):
    raise RuntimeError("Synthetic ML scoring was removed. Use quantum_validator's evidence-based policy.")
