import os
import platform
import shutil
import socket
import subprocess

import ida_diskio
import idc
from PySide6.QtCore import QRunnable, QThreadPool
from PySide6.QtWidgets import QApplication

from feeds.core.client import RpcClient
from feeds.core.idahelper import IDA
from feeds.core.signals import WorkerSignals, probe_signals
from feeds.env import (
    CACHE_DIR,
    PLUGIN_DIR,
    SYS_INTERPRETER_PATH,
    WORKER_COUNT,
    no_history,
)

from . import logger

socket.setdefaulttimeout(10)
sysenv = os.environ.copy()
# Allow IDALIB to load when running the plugin
sysenv['IDA_IS_INTERACTIVE'] = '0'
sysenv['IDA_NO_HISTORY'] = '1'
if 'PYTHONPATH' in sysenv:
    sysenv['PYTHONPATH'] += os.pathsep + str(PLUGIN_DIR)
else:
    sysenv['PYTHONPATH'] = str(PLUGIN_DIR)
# Set the IDADIR env just to make sure idalib will be able to locate
# the IDA installation folder in case the library is not yet configured
if sysenv.get('IDADIR', None) is None:
    sysenv['IDADIR'] = ida_diskio.idadir(None)


def start_process(port):
    try:
        _sysenv = sysenv.copy()
        _sysenv['LIBIDALOGFILE'] = str(os.path.join(CACHE_DIR, 'procs', f'{port}', 'idalib.log'))
        if platform.system() == 'Windows':
            process = subprocess.Popen(
                [SYS_INTERPRETER_PATH, '-m', 'feeds.core.server', str(port)],
                env=_sysenv,
                creationflags=subprocess.CREATE_NO_WINDOW,
            )
        else:
            process = subprocess.Popen(
                [SYS_INTERPRETER_PATH, '-m', 'feeds.core.server', str(port)],
                env=_sysenv,
            )
    except Exception as e:
        logger.error(e)
        process = None
    return process


class WorkerStartError(RuntimeError):
    """RpcPipe could not bring up its idalib worker subprocess."""


class RpcPipe(QRunnable):
    def __init__(self, host='localhost'):
        super(RpcPipe, self).__init__()

        self.host = host
        # Reserve a free loopback port by binding port=0 and letting the
        # OS assign one. The socket is closed immediately — there is a
        # tiny TOCTOU window before the child re-binds, but any other
        # process grabbing it first only causes this worker to fail to
        # start (surfaced via probe_signals.error), not a security issue.
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as _probe:
            _probe.bind(('127.0.0.1', 0))
            self.port = _probe.getsockname()[1]
        self.server = None
        self.client = None
        self.sig_list = []
        self.signals = WorkerSignals()
        self.dir = os.path.join(CACHE_DIR, 'procs', f'{self.port}')
        self.idb = os.path.join(self.dir, os.path.basename(idc.get_idb_path()))

    def start(self):
        self.server = start_process(str(self.port))
        if self.server is None:
            raise WorkerStartError(
                f'start_process returned None for port {self.port}'
            )
        self.client = RpcClient(self.host, self.port)
        try:
            self.client.connect(os.path.join(self.dir, 'server.log'))
        except ConnectionError as e:
            # Subprocess is alive but unreachable — tear it down eagerly
            # so run()'s finally doesn't have to time out on server.wait().
            try:
                self.server.terminate()
            except Exception:
                pass
            raise WorkerStartError(
                f'RpcClient.connect failed for port {self.port}'
            ) from e
        return self

    def stop(self):
        if self.client is not None:
            try:
                self.client.disconnect()
            except Exception as e:
                logger.debug(f'client.disconnect on port {self.port} raised: {e}')
        if self.server is not None:
            try:
                self.server.wait(timeout=10)
            except subprocess.TimeoutExpired:
                logger.warning(
                    f'Worker on port {self.port} did not exit in 10s; terminating'
                )
                try:
                    self.server.terminate()
                    self.server.wait(timeout=5)
                except Exception as e:
                    logger.error(f'Failed to terminate worker on port {self.port}: {e}')

    def prepare(self):
        try:
            if not os.path.exists(self.dir):
                os.makedirs(self.dir)
            with no_history():
                IDA.save_idb_copy(self.idb)
        except Exception as e:
            logger.exception(f'RpcPipe.prepare failed on port {self.port}: {e}')

    def run(self):
        items_done = 0
        try:
            # start() raises WorkerStartError on subprocess spawn failure
            # or retry-exhausted connect; no defensive sentinel needed here.
            self.start()

            self.client.request('open_database', self.idb)
            for item in self.sig_list:
                path = item['path']
                row = item['row']
                self.client.request('create_undo')
                response = self.client.request('apply_signature', path)
                # Materialize the remote dict without pickle: response is a
                # rpyc netref to the dict built by apply_sig_file. When
                # apply_sig_file aborts early it returns None; guard that.
                if response is None:
                    result = {'signature': path, 'matches': 0, 'matched_functions': []}
                else:
                    result = {
                        'signature': str(response['signature']),
                        'matches': int(response['matches']),
                        'matched_functions': [
                            str(s) for s in response['matched_functions']
                        ],
                    }
                probe_signals.result.emit(result, row)
                self.client.request('perform_undo')
                probe_signals.update.emit(1)
                items_done += 1

            self.client.request('close_database')
        except Exception as e:
            logger.exception(f'RpcPipe.run failed on port {self.port}')
            probe_signals.error.emit(e)
        finally:
            # Keep the Manager.on_process_update counter aligned with
            # job_total_units so the UI's finish/hide logic runs even if
            # some items errored. Each un-processed item emits one update.
            remaining = len(self.sig_list) - items_done
            for _ in range(remaining):
                probe_signals.update.emit(1)
            # Always tear down the subprocess + rpyc connection.
            try:
                self.stop()
            except Exception as e:
                logger.debug(f'stop on port {self.port} raised: {e}')

    def process(self, thread_pool, sig_list):
        self.sig_list = sig_list
        thread_pool.start(self)

    def cleanup(self):
        try:
            shutil.rmtree(self.dir)
        except Exception:
            pass


class SignatureProbe:
    def __init__(self):
        self.workers = WORKER_COUNT
        self.thread_pool = QThreadPool.globalInstance()

    def process(self, signatures):
        probe_signals.start.emit(len(signatures))

        def split_list(lst, n):
            # Initialize and distribute items across sub-lists
            slists = [[] for _ in range(n)]
            for i, item in enumerate(lst):
                slists[i % n].append(item)

            return slists

        sig_lists = split_list(signatures, self.workers)
        try:
            QApplication.processEvents()
            for sig_sublist in sig_lists:
                if len(sig_sublist) > 0:
                    rpc_pipe = RpcPipe()
                    # keep 'prepare' on the main thread
                    rpc_pipe.cleanup()
                    rpc_pipe.prepare()
                    rpc_pipe.process(thread_pool=self.thread_pool, sig_list=sig_sublist)
        except Exception as e:
            probe_signals.error.emit(e)
        finally:
            pass

    def label(self):
        return 'Run probe'
