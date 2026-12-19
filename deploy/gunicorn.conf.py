"""Gunicorn configuration: show friendly process names in top/ps without changing behaviour."""
import ctypes

proc_name = "mochi-forward-panel"


def _set_comm(name: bytes) -> None:
    try:
        libc = ctypes.CDLL(None)
        libc.prctl.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong]
        libc.prctl(15, name, 0, 0, 0)  # PR_SET_NAME: /proc/<pid>/comm (max 15 bytes)
    except Exception:
        pass


def _rename() -> None:
    _set_comm(b"mochi-forward-p")
    try:
        import setproctitle
        setproctitle.setproctitle("mochi-forward-panel")
    except Exception:
        pass


# Gunicorn itself sets "master [wsgi:app]" / "worker [wsgi:app]" after our hooks;
# wrap util._setproctitle so those automatic titles become the panel name too.
try:
    import gunicorn.util as _gu
    _orig_spt = _gu._setproctitle

    def _forced(title=None, *args, **kwargs):
        _rename()
        return None

    _gu._setproctitle = _forced
except Exception:
    pass


def on_starting(server):
    _rename()


def post_worker_init(worker):
    _rename()


def when_ready(server):
    _rename()
