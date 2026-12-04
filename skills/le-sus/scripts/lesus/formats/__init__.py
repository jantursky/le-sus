"""Documents and images: formats that hide things in structures a text scan cannot see.

Each reader takes bytes already in memory, adds findings to `notes` and returns the text it
pulled out, so that scripts and macros go through the same analyzers as any other source.
Nothing is rendered, opened or executed.
"""
from typing import List

from ..model import Coverage, Finding, Source
from . import images, office, pdf, rtf
from .common import MAX_BINARY

# Formats that are often larger than a source file and are worth reading anyway.
LARGE = (".pdf", ".doc", ".docx", ".docm", ".dot", ".dotx", ".dotm", ".xls", ".xlsx", ".xlsm", ".xlsb", ".xlam", ".xltm", ".xltx",
         ".msg", ".ppt", ".pptx", ".pptm", ".ppsx", ".ppsm", ".potm", ".ppam", ".rtf", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp")
# The names under which each kind of content is expected.
NAMES = {"pdf": (".pdf",), "ooxml": office.EXTENSIONS, "ole": office.EXTENSIONS + (".doc", ".dot", ".xls", ".xlt", ".xla", ".ppt", ".pps", ".pot", ".msg", ".bin", ".vsd"),
         "image": (".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp"), "rtf": (".rtf", ".doc")}
READERS = {"pdf": pdf.inspect, "ooxml": office.inspect_package, "ole": office.inspect_compound, "image": images.inspect, "rtf": rtf.inspect}


def kind(data: bytes, name: str) -> str:
    """Which reader the content calls for, or "". The content decides; a name alone never does."""
    lower = name.lower()
    if data.startswith(b"%PDF-") or (lower.endswith(".pdf") and b"%PDF-" in data[:1024]):
        return "pdf"
    if data.startswith(office.COMPOUND):
        return "ole"
    if data.startswith(b"PK") and office.is_package(data, lower):
        return "ooxml"
    if images.recognise(data, lower):
        return "image"
    if data.startswith(b"{\\rt"):
        return "rtf"
    return ""


def inspect(found: str, data: bytes, path: str, coverage: Coverage, notes: List[Finding]) -> List[Source]:
    try:
        return READERS[found](data, path, coverage, notes)
    except Exception as error:  # a crafted file must not end the whole investigation
        coverage.skip("damaged or unsupported document or image (%s)" % type(error).__name__, path, incomplete=True)
        return []


__all__ = ["LARGE", "MAX_BINARY", "NAMES", "inspect", "kind"]
