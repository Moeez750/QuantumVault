"""Best-effort protection of secrets while a vault is open (drawback: "the data is decrypted in memory").

Python can never promise to erase a secret (strings are immutable and the garbage collector copies things), but these
steps shrink the exposure. Every function is safe to call on any system: if the operating system does not offer a feature
it simply returns False.

  wipe(buf)        overwrite a bytearray with zeros (used for the vault keys and the key file when the vault locks)
  secure(data)     put a secret into a bytearray and ask the OS not to write that memory to the swap file
  no_core_dumps()  no crash dump of this process, and (Linux, macOS) other programs cannot attach to read its memory
"""
import ctypes
import sys


def wipe(buf):
    """Zero a bytearray in place (a bytes object cannot be changed, so those are ignored). Also lets the OS swap it again."""
    if isinstance(buf, bytearray) and len(buf):
        unlock_pages(buf)
        buf[:] = bytes(len(buf))
        return True
    return False


def _address(buf):
    return ctypes.addressof((ctypes.c_char * len(buf)).from_buffer(buf))


def lock_pages(buf):
    """Ask the OS to keep this buffer in RAM (never in the swap file). Returns True if it worked."""
    if not isinstance(buf, bytearray) or not len(buf):
        return False
    try:
        if sys.platform == "win32":
            return bool(ctypes.windll.kernel32.VirtualLock(ctypes.c_void_p(_address(buf)), ctypes.c_size_t(len(buf))))
        libc = ctypes.CDLL(None, use_errno=True)
        return libc.mlock(ctypes.c_void_p(_address(buf)), ctypes.c_size_t(len(buf))) == 0
    except Exception:
        return False


def unlock_pages(buf):
    try:
        if sys.platform == "win32":
            return bool(ctypes.windll.kernel32.VirtualUnlock(ctypes.c_void_p(_address(buf)), ctypes.c_size_t(len(buf))))
        libc = ctypes.CDLL(None, use_errno=True)
        return libc.munlock(ctypes.c_void_p(_address(buf)), ctypes.c_size_t(len(buf))) == 0
    except Exception:
        return False


def secure(data):
    """Returns the secret as a bytearray (so it can be wiped later), locked in RAM when the OS allows it."""
    buf = bytearray(data)
    lock_pages(buf)
    return buf


def no_core_dumps():
    """Returns a dict saying which protections are active, e.g. {"core_dumps_off": True, "attach_blocked": True}."""
    done = {"core_dumps_off": False, "attach_blocked": False}
    try:
        import resource
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))              # a crash must not write the memory to disk
        done["core_dumps_off"] = True
    except Exception:
        pass
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        if sys.platform.startswith("linux"):
            done["attach_blocked"] = libc.prctl(4, 0, 0, 0, 0) == 0   # PR_SET_DUMPABLE = 0: no ptrace / /proc/PID/mem by others
        elif sys.platform == "darwin":
            done["attach_blocked"] = libc.ptrace(31, 0, 0, 0) == 0    # PT_DENY_ATTACH
    except Exception:
        pass
    return done
