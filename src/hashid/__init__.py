"""hashid: identify unknown hash strings by format with confidence scoring."""

from .classifier import Candidate, classify
from .rules import RULES, Rule

__all__ = ["Candidate", "Rule", "RULES", "classify"]
__version__ = "0.1.0"
