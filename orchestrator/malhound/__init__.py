"""MALHOUND orchestration layer.

Owns analysis-job management, static-analysis orchestration on top of the
C core, disassembly, evidence normalization, behavioral correlation,
dynamic-analysis control (isolated VM only), and report generation.

The orchestrator never executes a sample: import is a pure read, and dynamic
execution exists only behind the verified-VM gate in malhound.dynamic.
"""

__version__ = "0.1.1"
