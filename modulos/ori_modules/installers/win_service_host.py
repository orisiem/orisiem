"""Host de Serviço do Windows do ORI SIEM — apenas biblioteca padrão (ctypes).

Registrado como binário do serviço pelo instalador:
    python.exe ori-service-host.py --root <pasta> --log <arquivo> -- <comando...>

Implementa o protocolo do SCM (StartServiceCtrlDispatcherW /
RegisterServiceCtrlHandlerW / SetServiceStatus) e supervisiona o processo filho.
"""
from __future__ import annotations

import argparse
import ctypes
import ctypes.wintypes as wt
import os
import subprocess
import sys
import threading
import time

SERVICE_WIN32_OWN_PROCESS = 0x10
SERVICE_START_PENDING = 2
SERVICE_STOP_PENDING = 3
SERVICE_RUNNING = 4
SERVICE_STOPPED = 1
SERVICE_ACCEPT_STOP = 0x1
SERVICE_ACCEPT_SHUTDOWN = 0x4
SERVICE_CONTROL_STOP = 1
SERVICE_CONTROL_SHUTDOWN = 5


class SERVICE_STATUS(ctypes.Structure):
    _fields_ = [
        ("dwServiceType", wt.DWORD),
        ("dwCurrentState", wt.DWORD),
        ("dwControlsAccepted", wt.DWORD),
        ("dwWin32ExitCode", wt.DWORD),
        ("dwServiceSpecificExitCode", wt.DWORD),
        ("dwCheckPoint", wt.DWORD),
        ("dwWaitHint", wt.DWORD),
    ]


class SERVICE_TABLE_ENTRYW(ctypes.Structure):
    _fields_ = [("lpServiceName", wt.LPWSTR), ("lpServiceProc", ctypes.c_void_p)]


SERVICE_MAIN_FUNCTIONW = ctypes.WINFUNCTYPE(None, wt.DWORD, ctypes.POINTER(wt.LPWSTR))
HANDLER_FUNCTION = ctypes.WINFUNCTYPE(None, wt.DWORD)

advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
advapi32.StartServiceCtrlDispatcherW.argtypes = [ctypes.POINTER(SERVICE_TABLE_ENTRYW)]
advapi32.StartServiceCtrlDispatcherW.restype = wt.BOOL
advapi32.RegisterServiceCtrlHandlerW.argtypes = [wt.LPCWSTR, HANDLER_FUNCTION]
advapi32.RegisterServiceCtrlHandlerW.restype = wt.HANDLE
advapi32.SetServiceStatus.argtypes = [wt.HANDLE, ctypes.POINTER(SERVICE_STATUS)]
advapi32.SetServiceStatus.restype = wt.BOOL


class ServiceHost:
    def __init__(self, name: str, command: list, log_path: str) -> None:
        self.name = name
        self.command = command
        self.log_path = log_path
        self.status_handle = None
        self.status = SERVICE_STATUS()
        self.child = None
        self._lock = threading.Lock()
        self._stopping = threading.Event()
        self._service_main = SERVICE_MAIN_FUNCTIONW(self._service_main_cb)
        self._handler = HANDLER_FUNCTION(self._handler_cb)

    def log(self, message: str) -> None:
        linha = f"{time.strftime('%Y-%m-%d %H:%M:%S')} [{self.name}] {message}"
        try:
            with open(self.log_path, "a", encoding="utf-8") as arquivo:
                arquivo.write(linha + "\n")
        except OSError:
            pass

    def _report(self, state: int, controls: int = 0, exit_code: int = 0, wait_hint: int = 0) -> None:
        self.status.dwServiceType = SERVICE_WIN32_OWN_PROCESS
        self.status.dwCurrentState = state
        self.status.dwControlsAccepted = controls
        self.status.dwWin32ExitCode = exit_code
        self.status.dwServiceSpecificExitCode = 0
        self.status.dwCheckPoint = 0
        self.status.dwWaitHint = wait_hint
        if self.status_handle:
            advapi32.SetServiceStatus(self.status_handle, ctypes.byref(self.status))

    def _service_main_cb(self, argc, argv) -> None:
        self.status_handle = advapi32.RegisterServiceCtrlHandlerW(self.name, self._handler)
        self._report(SERVICE_START_PENDING, 0, 0, 3000)
        self.log("serviço iniciando")
        self._report(SERVICE_RUNNING, SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN)
        threading.Thread(target=self._supervise, daemon=True).start()
        while not self._stopping.wait(0.5):
            pass
        self._report(SERVICE_STOPPED)
        self.log("serviço encerrado")

    def _handler_cb(self, control: int) -> None:
        if control in (SERVICE_CONTROL_STOP, SERVICE_CONTROL_SHUTDOWN):
            self._report(SERVICE_STOP_PENDING, 0, 0, 5000)
            self.log("parada solicitada pelo SCM")
            self._stopping.set()
            self._stop_child()

    def _stop_child(self) -> None:
        with self._lock:
            child = self.child
        if child is not None and child.poll() is None:
            try:
                child.terminate()
                try:
                    child.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    child.kill()
            except OSError:
                pass

    def _supervise(self) -> None:
        while not self._stopping.is_set():
            try:
                self.log("iniciando processo: " + " ".join(self.command))
                cwd = os.path.dirname(self.command[0]) or None
                with self._lock:
                    self.child = subprocess.Popen(self.command, cwd=cwd)
                codigo = self.child.wait()
                self.log(f"processo encerrou com código {codigo}")
            except Exception as exc:  # noqa: BLE001
                self.log(f"falha ao iniciar processo: {exc}")
            if self._stopping.is_set():
                break
            time.sleep(5)

    def run(self) -> int:
        tabela = (SERVICE_TABLE_ENTRYW * 2)()
        tabela[0].lpServiceName = self.name
        tabela[0].lpServiceProc = ctypes.cast(self._service_main, ctypes.c_void_p)
        tabela[1].lpServiceName = None
        tabela[1].lpServiceProc = None
        if not advapi32.StartServiceCtrlDispatcherW(tabela):
            self.log(f"StartServiceCtrlDispatcher falhou: {ctypes.get_last_error()}")
            return ctypes.get_last_error() or 1
        return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="ori-service-host")
    parser.add_argument("--name", default="ORISiem")
    parser.add_argument("--root", required=True)
    parser.add_argument("--log", required=True)
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args(argv)
    command = list(args.command)
    if command and command[0] == "--":
        command = command[1:]
    if not command:
        print("comando do serviço ausente", file=sys.stderr)
        return 2
    return ServiceHost(args.name, command, args.log).run()


if __name__ == "__main__":
    raise SystemExit(main())