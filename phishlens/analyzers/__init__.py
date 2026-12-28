"""Register the checks that run for every analysis.

To add a method, subclass BaseAnalyzer and append it in build_analyzers.
"""

from __future__ import annotations

from phishlens.analyzers.base import BaseAnalyzer
from phishlens.analyzers.blocklist import BlocklistAnalyzer
from phishlens.analyzers.email_structure import EmailStructureAnalyzer
from phishlens.analyzers.link_mismatch import LinkMismatchAnalyzer
from phishlens.analyzers.optional_ai import OptionalAIAnalyzer
from phishlens.analyzers.public_intel import PublicIntelAnalyzer
from phishlens.analyzers.public_lookup import PublicLookupAnalyzer
from phishlens.analyzers.text_signals import TextSignalAnalyzer
from phishlens.analyzers.threat_intel import ThreatIntelAnalyzer
from phishlens.analyzers.url_signals import UrlSignalAnalyzer
from phishlens.config import Settings


def build_analyzers(settings: Settings) -> list[BaseAnalyzer]:
    return [
        EmailStructureAnalyzer(),
        LinkMismatchAnalyzer(),
        UrlSignalAnalyzer(),
        TextSignalAnalyzer(),
        BlocklistAnalyzer(settings),
        PublicLookupAnalyzer(settings),
        PublicIntelAnalyzer(settings),
        ThreatIntelAnalyzer(settings),
        OptionalAIAnalyzer(settings),
    ]
