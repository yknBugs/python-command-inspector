"""Explain what a proposed shell command would do, without running it."""
from .api import Analyzer, InputError, Trace
from .config import AnalyzerConfig, ConfigurationError, load_config
from .core.effects import Action, Effect, Reach
from .core.evidence import Effort, LocalEvidence, MemoryEvidence
from .core.limits import Limits
from .rules import Finding, Level, Report, catalog

__all__ = ["Analyzer", "AnalyzerConfig", "ConfigurationError", "InputError", "Trace", "load_config",
           "Action", "Effect", "Reach", "Effort", "LocalEvidence", "MemoryEvidence", "Limits",
           "Finding", "Level", "Report", "catalog"]
