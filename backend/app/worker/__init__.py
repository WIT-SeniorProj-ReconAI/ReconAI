"""The scan worker: claims queued scans and runs them through the pipeline.

Run with ``python -m app.worker.worker``. Uses PostgreSQL ``SELECT ... FOR
UPDATE SKIP LOCKED`` so multiple worker processes can share the ``scan`` table
as a job queue without double-claiming (design doc §6).
"""
