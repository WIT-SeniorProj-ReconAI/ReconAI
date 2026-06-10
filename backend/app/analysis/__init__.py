"""LLM analysis layer (PoC).

Takes the raw recon findings of a completed scan and asks a model (via
OpenRouter, so any model can be swapped in) to turn them into a prioritized,
plain-English assessment. Deliberately small and synchronous — a starting point
for the design doc's §3 analysis layer, not the final pipeline.
"""
