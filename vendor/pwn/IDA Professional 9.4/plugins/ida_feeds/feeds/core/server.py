import os
import signal
import sys
from pathlib import Path

import rpyc
from rpyc.utils.server import OneShotServer

try:
    import idapro
except ImportError as e:
    # idapro package may not be installed, try to locate the idalib module using IDADIR
    ida_dir = os.environ.get('IDADIR', None)
    if ida_dir is None:
        # Nothing to do, raise the error
        raise e
    # Add the $IDADIR/idalib/python folder to the sys path and try again
    sys.path.append(str(Path(ida_dir) / 'idalib' / 'python'))
    import idapro

from feeds.core import logger
from feeds.core.idahelper import IDA as wrapper
from feeds.env import no_history


class FeedsService(rpyc.Service):
    def on_connect(self, conn):
        sys.stdout.write = conn.root.stdout_write
        sys.stderr.write = conn.root.stderr_write
        logger.info(f'Client connected to worker on port {self.port}')

    def on_disconnect(self, conn):
        sys.stdout = sys.__stdout__
        sys.stderr = sys.__stderr__

    def exposed_open_database(self, path):
        with no_history():
            return idapro.open_database(path, True)

    def exposed_close_database(self):
        with no_history():
            idapro.close_database(False)

    def exposed_apply_signature(self, path):
        with no_history():
            return wrapper.apply_sig_file(path)

    def exposed_create_undo(self):
        with no_history():
            wrapper.create_undo()

    def exposed_perform_undo(self):
        with no_history():
            wrapper.perform_undo()


def signal_handler(sig, frame):
    logger.debug('Shutting down...')
    server.close()


if __name__ == '__main__':
    idapro.enable_console_messages(False)
    port = int(sys.argv[1])
    logger.debug(f'Started server on port {port}')

    service = FeedsService()
    service.port = port

    server = OneShotServer(
        service,
        hostname='127.0.0.1',
        port=port,
        protocol_config={'sync_request_timeout': 240},
    )

    signal.signal(signal.SIGTERM, signal_handler)
    signal.signal(signal.SIGINT, signal_handler)

    # IDA_NO_HISTORY is already set to '1' in the env we inherited from
    # the parent (see feeds/core/parallel.py sysenv setup). Every
    # exposed_* method additionally scopes its own no_history() block
    # for explicitness. Do NOT wrap server.start() itself — it dispatches
    # exposed_* calls on this same thread, and no_history()'s lock is
    # non-reentrant, so that would deadlock on the first RPC request.
    server.start()
    logger.debug(f'Stopped server on port {port}')
