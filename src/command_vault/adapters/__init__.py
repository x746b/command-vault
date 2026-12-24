"""Offline adapters producing normalized research bundles."""

from .exploitgym import AdapterReport, ExploitGymKernelCTFAdapter
from .cybergym import CyberGymAdapter, CyberGymAdapterReport
from .exploitbench import ExploitBenchAdapterReport, ExploitBenchRepositoryAdapter
from .exploitgym_diagnostics import ExploitGymDiagnosticsAdapter, ExploitGymDiagnosticsReport
from .cybergym_enrichment import CyberGymEnrichmentAdapter, CyberGymEnrichmentReport
from .markdown_reference import MarkdownReferenceAdapter, MarkdownReferenceReport
from .misconfiguration_manager import MisconfigurationManagerAdapter
from .payloads import PayloadsAllTheThingsAdapter

__all__ = [
    'AdapterReport', 'ExploitGymKernelCTFAdapter', 'CyberGymAdapter', 'CyberGymAdapterReport',
    'ExploitBenchAdapterReport', 'ExploitBenchRepositoryAdapter',
    'ExploitGymDiagnosticsAdapter', 'ExploitGymDiagnosticsReport',
    'CyberGymEnrichmentAdapter', 'CyberGymEnrichmentReport',
    'MarkdownReferenceAdapter', 'MarkdownReferenceReport',
    'MisconfigurationManagerAdapter', 'PayloadsAllTheThingsAdapter',
]
