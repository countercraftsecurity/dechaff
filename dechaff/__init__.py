"""dechaff: detect and strip anti-AI layers from binaries (decoys, analyser-exhaustion padding, text written to an
AI analyst). Static only, standard library only. BLA (github.com/qybaihe/bla) is removed exactly; other anti-AI
tricks are flagged with their location."""
__version__ = "0.1.0"

from .core import analyse  # noqa: E402,F401
