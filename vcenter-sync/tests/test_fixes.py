"""vcenter-sync: MODE aliases, power-state filter, REST port, FOLDER_TO_LABEL default.

Run from the repo root:
    python -m pytest vcenter-sync/tests
"""

import importlib.util
import os
import sys
import types

HERE = os.path.dirname(__file__)
MAIN = os.path.join(HERE, "..", "main.py")


def _stub(name, **attrs):
    """Stand in for a third-party module that is not installed (no network is used here)."""
    try:
        __import__(name)
    except ImportError:
        module = types.ModuleType(name)
        for key, value in attrs.items():
            setattr(module, key, value)
        sys.modules[name] = module


_stub("illumio", PolicyComputeEngine=object)
_stub("pyVim")
_stub("pyVim.connect", SmartConnect=None, Disconnect=None)
_stub("pyVmomi", vim=types.SimpleNamespace(Folder=object, Datacenter=object, VirtualMachine=object))


def load_main(**env):
    """Import main.py as a fresh module with the given environment."""
    names = ("MODE", "FOLDER_TO_LABEL", "POWER_STATE_FILTER", "VCENTER_SSL_VERIFY")
    saved = {k: os.environ.get(k) for k in names}
    for k in names:
        os.environ.pop(k, None)
    os.environ.update(env)
    try:
        spec = importlib.util.spec_from_file_location("vcenter_sync_main", MAIN)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module
    finally:
        for k, v in saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v


def test_mode_names_and_aliases():
    m = load_main()
    assert m.MODE == "analytics"
    assert m.normalize_mode("import") == "import"
    assert m.normalize_mode("vcenter-to-illumio") == "import"
    assert m.normalize_mode("Illumio-To-vCenter") == "export"
    assert m.normalize_mode("bidirectional") == "bidirectional"
    assert m.normalize_mode("sync") == "analytics"  # unknown -> nothing is written
    assert load_main(MODE="vcenter-to-illumio").MODE == "import"


def test_power_state_filter_ignores_case():
    m = load_main()
    assert m.power_state_matches("poweredOn", "all")
    assert m.power_state_matches("poweredOn", "poweredOn")
    assert m.power_state_matches("poweredOn", "poweredon")
    assert m.power_state_matches("poweredOff", "PoweredOff")
    assert not m.power_state_matches("poweredOff", "poweredOn")
    assert not m.power_state_matches("suspended", "poweredOn")


def test_rest_client_uses_vcenter_port():
    m = load_main()
    assert m.VCenterRESTClient("vc.example.com", "u", "p").base_url == "https://vc.example.com"
    assert m.VCenterRESTClient("vc.example.com", "u", "p", 8443).base_url == "https://vc.example.com:8443"


def test_defaults_match_the_manifest():
    m = load_main()
    assert m.FOLDER_TO_LABEL is False
    assert m.VCENTER_SSL_VERIFY is False
    assert load_main(FOLDER_TO_LABEL="true").FOLDER_TO_LABEL is True
    assert load_main(VCENTER_SSL_VERIFY="true").VCENTER_SSL_VERIFY is True
