"""Release OS v1 — verdict-gated release check.

Checks a named release configuration against fresh Witness OS
verdicts it observes itself, and reports whether the release is
cleared for human approval. It never approves anything by itself,
never performs a release action, and never produces a verdict of
its own. See DESIGN.md.
"""

__version__ = "1.0.0"
__checker__ = "release-os v1"
