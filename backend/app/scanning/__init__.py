"""The ReconAI scanning engine.

A modular reconnaissance pipeline (design doc §2, §4). Each recon *module* is a
thin wrapper around a battle-tested tool that emits findings against one
normalized JSON schema (:mod:`app.scanning.schema`). The :mod:`app.scanning.pipeline`
orders modules by their declared dependencies, runs the ones that apply to the
target, and collects their results; the worker (:mod:`app.worker`) persists them.
"""
