import contextlib
import os
import platform
import sys
import threading
from pathlib import Path


# RLock (not Lock): the lock is held for the full `with` body so concurrent
# callers serialize, and RLock additionally lets the same thread re-enter
# no_history() recursively (e.g. a QApplication.processEvents() inside a
# probe loop dispatching an event that itself wraps its work in
# no_history()). A non-reentrant Lock would self-deadlock in that case.
_HISTORY_LOCK = threading.RLock()
_HISTORY_UNSET = object()


@contextlib.contextmanager
def no_history():
    """
    Temporarily set IDA_NO_HISTORY=1 for the duration of the `with` block
    and restore the exact prior state (value or unset) on exit.

    Thread-safe: the lock is held for the full body, which serializes all
    concurrent callers in the same process. Nested calls on the same
    thread are safe (RLock) and correctly LIFO: each enter saves what it
    sees now, each exit restores that snapshot.

    If the body raises, the env is still restored via the try/finally.
    """
    with _HISTORY_LOCK:
        prev = os.environ.get('IDA_NO_HISTORY', _HISTORY_UNSET)
        os.environ['IDA_NO_HISTORY'] = '1'
        try:
            yield
        finally:
            if prev is _HISTORY_UNSET:
                # pop() with default is a no-op if the key somehow
                # vanished — never raises.
                os.environ.pop('IDA_NO_HISTORY', None)
            else:
                os.environ['IDA_NO_HISTORY'] = prev


def get_user_config_path():
    system = platform.system()

    if system == 'Windows':
        # On Windows, use the %APPDATA%\Hex-Rays\IDA Pro directory
        config_dir = Path(os.getenv('APPDATA')) / 'Hex-Rays' / 'IDA Pro'
    else:
        # On macOS and Linux, use ~/.idapro
        config_dir = Path.home() / '.idapro'
    return config_dir


PLUGIN_DIR = Path(__file__).resolve().parent.parent
CACHE_DIR = os.path.join(get_user_config_path(), '.cache')
IDB_PATH = ''

# get the right python interpreter path
# first check sys.executable (set under venv and standalone execution)
interpfn = os.path.basename(sys.executable) if sys.executable else ''
if interpfn.startswith('python'):  # python[.exe] or python3
    SYS_INTERPRETER_PATH = sys.executable
else:
    # IDAPython sets sys.executable to ida[.exe] so look in base_exec_prefix.
    # Note that when using a .venv with IDA, this only works if sourcing the venv
    # activate script but not when using idapythonrc.py to automatically activate.
    platform_str = platform.system()
    if platform_str == 'Windows':
        SYS_INTERPRETER_PATH = os.path.join(sys.base_exec_prefix, 'python')
    elif platform_str == 'Linux':
        SYS_INTERPRETER_PATH = os.path.join(sys.base_exec_prefix, 'bin', 'python3')
    elif platform_str == 'Darwin':
        SYS_INTERPRETER_PATH = os.path.join(sys.base_exec_prefix, 'bin', 'python3')
    else:
        raise ImportError(f'Unknown platform {platform_str}')

# Number of parallel probe workers. os.cpu_count() may return None on
# exotic kernels / restrictive sandboxes, so coalesce to 1. Cap at 8 to
# avoid spawning a full idalib interpreter per CPU on many-core hosts.
WORKER_COUNT = max(1, min(os.cpu_count() or 1, 8))
