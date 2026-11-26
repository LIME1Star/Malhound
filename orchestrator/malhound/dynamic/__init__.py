"""Dynamic analysis: isolated-VM execution control and Frida instrumentation.

Safety model (PRD section 10): a sample may execute only after the analysis
VM's isolation is verified. If any isolation check fails or cannot be
verified, launch is refused. This package contains no path that executes a
sample on the host.
"""
