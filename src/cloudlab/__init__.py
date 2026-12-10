"""cloudlab: break it, catch it, fix it automatically.

Keep this module import-free: the remediation Lambda ships only
``cloudlab/__init__.py``, ``cloudlab/iam_policy.py``, ``cloudlab/fixes`` and
``cloudlab/remediator``, so nothing here may pull in scanner-only dependencies.
"""

__version__ = "0.1.0"
