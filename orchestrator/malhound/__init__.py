"""MALHOUND orchestration layer.

Owns job management, static analysis on top of the C core, disassembly,
evidence normalization, correlation, dynamic-analysis control and report
generation. Import reads bytes only; the one path that executes a sample
is the verified-VM gate in malhound.dynamic.
"""

__version__ = "0.2.5"
