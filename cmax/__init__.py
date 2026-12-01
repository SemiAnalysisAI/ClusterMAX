"""ClusterMAX command-line interface."""

from importlib.metadata import PackageNotFoundError, version

from cmax._version import __version__

# Show a local version label, such as 0.3.0+build.1, from the installed metadata.
try:
    _installed = version("clustermax")
except PackageNotFoundError:
    _installed = ""
if _installed.split("+")[0] == __version__:
    __version__ = _installed

__all__ = ["__version__"]
