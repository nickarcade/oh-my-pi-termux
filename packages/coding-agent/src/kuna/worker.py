"""omp Kuna worker: wraps the standalone `kuna` CLI over the disasm NDJSON socket protocol.

Launched as `worker.py --socket PATH` (Unix socket) or `worker.py --port-file PATH` (loopback TCP;
the bound port is written to PATH). The omp daemon connects, sends `{"token": $OMP_DISASM_WORKER_TOKEN}`
as its first line, then speaks:

Request:   {"id": int, "method": str, "params": dict}
Response:  {"id", "ok": true, "result", "dirty"} | {"id", "ok": false, "error": {"type", "message"}}
Interrupt: SIGINT, or `{"interrupt": id}` where the daemon cannot signal one process

User edits (`rename`, `comment`, `set_type`, `make_function`) are persisted in an overlay JSON file
(`omp.kuna.json`) inside the managed store directory and replayed via `--define-function` and `--assert`
on subsequent `kuna` invocations.
"""

import _thread
import ast
import collections
import copy
import hashlib
import io
import json
import os
import re
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
import traceback


# ---------------------------------------------------------------------------
# Socket protocol (matches binja/worker.py)
# ---------------------------------------------------------------------------


def _listen(args):
    if len(args) == 2 and args[0] == "--socket":
        try:
            os.unlink(args[1])
        except FileNotFoundError:
            pass
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.bind(args[1])
        sock.listen(4)
        return sock
    if len(args) == 2 and args[0] == "--port-file":
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.bind(("127.0.0.1", 0))
        sock.listen(4)
        tmp = args[1] + ".tmp"
        with open(tmp, "w") as f:
            f.write(str(sock.getsockname()[1]))
        os.replace(tmp, args[1])
        return sock
    raise SystemExit("usage: worker.py --socket PATH | --port-file PATH")


def _error(e):
    message = "interrupted" if isinstance(e, KeyboardInterrupt) else str(e) or type(e).__name__
    return {"type": type(e).__name__, "message": message}


def _encode(frame):
    return (json.dumps(frame, ensure_ascii=False, default=str) + "\n").encode("utf-8", "backslashreplace")


class _Request:
    __slots__ = ("id", "method", "params", "problem")

    def __init__(self, frame):
        self.id = None
        self.method = None
        self.params = {}
        self.problem = None
        if isinstance(frame, dict):
            self.id = frame.get("id")
            self.method = frame.get("method")
            params = frame.get("params")
            if isinstance(params, dict):
                self.params = params
        else:
            self.problem = frame if isinstance(frame, Exception) else ValueError("request must be a JSON object")


_IDLE = "idle"
_STARTING = "starting"
_RUNNING = "running"
_HELD = "held"
_INTERRUPTED = "interrupted"
_FINISHING = "finishing"


class _Transport:
    ORPHAN_S = 600.0

    def __init__(self, args):
        self._token = os.environ.pop("OMP_DISASM_WORKER_TOKEN", "")
        self._listener = _listen(args)
        self._terminate = False
        self._requests = collections.deque()
        self._arrived = threading.Event()
        self._stage = _IDLE
        self._early = False
        self._held = False
        self._running_lock = threading.Lock()
        self._running_id = None
        self._interrupt_scheduled = False
        self._cancelled_id = None
        self._conn_lock = threading.Lock()
        self._conn = None
        self._disconnected_at = time.monotonic()
        self._methods = {}
        self._close = None
        self._dirty = None
        signal.signal(signal.SIGINT, self._on_sigint)
        signal.signal(signal.SIGTERM, self._on_sigterm)

    def _on_sigterm(self, signum, frame):
        self._terminate = True

    def _on_sigint(self, signum, frame):
        stage = self._stage
        if stage == _RUNNING:
            self._stage = _INTERRUPTED
            raise KeyboardInterrupt
        if stage == _HELD:
            self._held = True
        elif stage == _STARTING or (stage == _IDLE and self._requests):
            self._early = True

    def hold(self):
        if self._stage == _RUNNING:
            self._held = False
            self._stage = _HELD

    def release(self):
        if self._stage != _HELD:
            return
        self._stage = _RUNNING
        if self._held:
            self._stage = _INTERRUPTED
            raise KeyboardInterrupt

    def finish(self):
        self._stage = _FINISHING

    def serve(self, methods, close, dirty):
        self._methods = methods
        self._close = close
        self._dirty = dirty
        threading.Thread(target=self._accept_connections, name="omp-disasm-accept", daemon=True).start()
        while not self._terminate:
            if self._requests:
                self._answer()
                continue
            self._arrived.clear()
            if self._requests or self._arrived.wait(1.0):
                continue
            with self._conn_lock:
                orphaned = self._conn is None and time.monotonic() - self._disconnected_at > self.ORPHAN_S
            if orphaned:
                break
        ok, _ = self._run_close(True)
        sys.exit(0 if ok else 1)

    def _accept_connections(self):
        while True:
            try:
                conn, _ = self._listener.accept()
            except OSError:
                traceback.print_exc()
                return
            threading.Thread(target=self._read_requests, args=(conn,), name="omp-disasm-conn", daemon=True).start()

    def _read_requests(self, conn):
        authenticated = False
        try:
            for line in conn.makefile("r", encoding="utf-8", newline="\n"):
                try:
                    frame = json.loads(line)
                except ValueError as e:
                    frame = e
                if not authenticated:
                    if not isinstance(frame, dict) or frame.get("token") != self._token:
                        break
                    authenticated = True
                    with self._conn_lock:
                        previous, self._conn = self._conn, conn
                    if previous is not None:
                        try:
                            previous.shutdown(socket.SHUT_RDWR)
                        except OSError:
                            pass
                    continue
                if isinstance(frame, dict) and "interrupt" in frame:
                    self._interrupt(frame["interrupt"])
                    continue
                if line.strip():
                    self._requests.append(_Request(frame))
                    self._arrived.set()
        except (OSError, ValueError):
            pass
        with self._conn_lock:
            if self._conn is conn:
                self._conn = None
                self._disconnected_at = time.monotonic()
        conn.close()

    def _interrupt(self, req_id):
        with self._running_lock:
            if self._running_id is None or self._running_id != req_id:
                self._cancelled_id = req_id
                return
            if self._interrupt_scheduled:
                return
            self._interrupt_scheduled = True
            _thread.interrupt_main()

    def _send(self, frame):
        data = _encode(frame)
        with self._conn_lock:
            conn = self._conn
        if conn is None:
            return
        try:
            conn.sendall(data)
        except OSError:
            traceback.print_exc()

    def _answer(self):
        self._stage = _STARTING
        request = self._requests.popleft()
        with self._running_lock:
            self._running_id = request.id
            self._interrupt_scheduled = False
            if request.id is not None and self._cancelled_id == request.id:
                self._early = True
        closing = request.problem is None and request.method == "close"
        if request.problem is not None:
            ok, value = False, request.problem
        elif closing:
            save = bool(request.params.get("save"))
            ok, value = self._run_close(save)
            if ok:
                value = {"closed": True, "saved": save}
        else:
            ok, value = self._run(request)
        self._stage = _FINISHING
        with self._running_lock:
            self._running_id = None
        if ok:
            frame = {"id": request.id, "ok": True, "result": value}
            try:
                frame["dirty"] = False if closing else bool(self._dirty())
                self._send(frame)
            except Exception as e:
                traceback.print_exc()
                ok, value = False, e
        if not ok:
            self._send({"id": request.id, "ok": False, "error": _error(value)})
        if closing:
            sys.exit(0 if ok else 1)
        self._early = False
        self._stage = _IDLE

    def _run(self, request):
        handler = self._methods.get(request.method)
        if handler is None:
            return False, ValueError(f"unknown method: {request.method}")
        try:
            self._stage = _RUNNING
            if self._early:
                self._stage = _INTERRUPTED
                raise KeyboardInterrupt
            try:
                outcome = True, handler(request.params)
            except Exception as e:
                outcome = False, e
            self._stage = _FINISHING
        except KeyboardInterrupt as e:
            outcome = False, e
        return outcome

    def _run_close(self, save):
        try:
            self._close(save)
        except Exception as e:
            traceback.print_exc()
            return False, e
        return True, None


transport = _Transport(sys.argv[1:])

# ---------------------------------------------------------------------------
# Worker state & Kuna CLI runner
# ---------------------------------------------------------------------------

KUNA_BIN = os.environ.get("KUNA_BIN") or "kuna"
KUNA_MODE = os.environ.get("KUNA_MODE") or "auto"
_EXEC_FILE = "<kuna-exec>"
_OVERVIEW_ENTRY_LIMIT = 50
_SCHEMA_VERSION = 1

_BINARY_PATH = None
_DATABASE_PATH = None
_META = None
_STATE = None
_FUNCS_CACHE = None
_STRINGS_CACHE = None
_DIRTY = False
_EXEC_SINCE_SAVE = False
_DIGESTS = None
NS = {}


def _empty_state():
    return {
        "schema": _SCHEMA_VERSION,
        "defined_functions": {},  # "0xaddr": {"name": str | None, "end": int | None}
        "renames": {},            # "0xaddr": str
        "comments": {},           # "0xaddr": {"text": str, "func": int | None}
        "types": {},              # "0xaddr": {"decl": str, "is_func": bool}
    }


def _require_open():
    if _BINARY_PATH is None or _STATE is None:
        raise RuntimeError("no Kuna database open")


def _hex(ea):
    return f"0x{ea:x}"


def _text(lines):
    return "\n".join(str(line).expandtabs(4) for line in lines)


def _regex(pattern):
    return re.compile(pattern, re.IGNORECASE) if pattern else None


def _run_kuna_json(args, allow_nonzero=False):
    cmd = [KUNA_BIN, *args]
    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    try:
        stdout, stderr = proc.communicate()
    except KeyboardInterrupt:
        try:
            proc.kill()
        except OSError:
            pass
        proc.wait()
        raise
    stdout = stdout.strip()
    if proc.returncode != 0 and not (allow_nonzero and stdout.startswith("{")):
        detail = stderr.strip() or stdout or f"exit {proc.returncode}"
        raise RuntimeError(f"kuna failed ({' '.join(args[:2])}): {detail}")
    try:
        return json.loads(stdout)
    except ValueError as e:
        raise RuntimeError(f"kuna returned invalid JSON for {' '.join(args[:2])}: {e}") from None


def _define_function_args():
    args = []
    for ea_hex, entry in sorted(_STATE["defined_functions"].items(), key=lambda kv: int(kv[0], 16)):
        spec = ea_hex
        if entry.get("end") is not None:
            spec = f"{spec}-{_hex(int(entry['end']))}"
        name = entry.get("name") or _STATE["renames"].get(ea_hex)
        if name:
            spec = f"{spec}={name}"
        args.extend(["--define-function", spec])
    for ea_hex, name in sorted(_STATE["renames"].items(), key=lambda kv: int(kv[0], 16)):
        if ea_hex not in _STATE["defined_functions"] and _is_known_func_start(int(ea_hex, 16)):
            args.extend(["--define-function", f"{ea_hex}={name}"])
    return args


def _assert_args(target_func_ea=None):
    args = []
    for ea_hex, info in sorted(_STATE["types"].items(), key=lambda kv: int(kv[0], 16)):
        decl = info["decl"].strip().rstrip(";")
        kind = "prototype" if info.get("is_func") else "data"
        args.extend(["--assert", f"{kind} {ea_hex} {decl}"])
    for ea_hex, info in sorted(_STATE["comments"].items(), key=lambda kv: int(kv[0], 16)):
        text = " ".join(str(info["text"]).splitlines()).strip()
        if not text:
            continue
        func_ea = info.get("func")
        if target_func_ea is not None and func_ea is not None and func_ea != target_func_ea:
            continue
        args.extend(["--assert", f"comment {ea_hex} {text}"])
    return args


# ---------------------------------------------------------------------------
# Lightweight binary metadata (ELF32/64 + PE/Mach-O magic fallback)
# ---------------------------------------------------------------------------

_ELF_MACHINES = {
    3: ("x86", 32),
    40: ("arm", 32),
    62: ("x86_64", 64),
    183: ("aarch64", 64),
    243: ("riscv", 64),
    8: ("mips", 32),
}


def _read_cstr(blob, offset):
    if offset < 0 or offset >= len(blob):
        return ""
    end = blob.find(b"\x00", offset)
    if end < 0:
        end = len(blob)
    return blob[offset:end].decode("utf-8", "replace")


def _parse_elf(path):
    with open(path, "rb") as f:
        data = f.read()
    is_64 = data[4] == 2
    endian = "<" if data[5] == 1 else ">"
    bitness = 64 if is_64 else 32
    if is_64:
        _, e_machine, _, e_entry, e_phoff, e_shoff, _, _, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(
            endian + "HHIQQQIHHHHHH", data, 16
        )
    else:
        _, e_machine, _, e_entry, e_phoff, e_shoff, _, _, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(
            endian + "HHIIIIIHHHHHH", data, 16
        )
    arch, _ = _ELF_MACHINES.get(e_machine, (f"em_{e_machine}", bitness))
    sections = []
    if e_shoff and e_shnum and e_shentsize:
        for i in range(e_shnum):
            off = e_shoff + i * e_shentsize
            if is_64:
                fields = struct.unpack_from(endian + "IIQQQQIIQQ", data, off)
                sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, _, _, sh_entsize = fields
            else:
                fields = struct.unpack_from(endian + "IIIIIIIIII", data, off)
                sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, _, _, sh_entsize = fields
            sections.append((sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_entsize))

    shstr = b""
    if 0 <= e_shstrndx < len(sections):
        _, _, _, _, so, ss, _, _ = sections[e_shstrndx]
        shstr = data[so : so + ss]

    segments = []
    for sh_name, _, sh_flags, sh_addr, _, sh_size, _, _ in sections:
        if (sh_flags & 0x2) and sh_size > 0:  # SHF_ALLOC
            perm = "r" + ("w" if sh_flags & 0x1 else "-") + ("x" if sh_flags & 0x4 else "-")
            sclass = "CODE" if (sh_flags & 0x4) else ("DATA" if (sh_flags & 0x1) else "CONST")
            segments.append((_read_cstr(shstr, sh_name) or f"sec_{len(segments)}", sh_addr, sh_addr + sh_size, perm, sclass))

    if not segments and e_phoff and e_phnum and e_phentsize:
        for i in range(e_phnum):
            off = e_phoff + i * e_phentsize
            if is_64:
                p_type, p_flags, _, p_vaddr, _, p_filesz, p_memsz, _ = struct.unpack_from(endian + "IIQQQQQQ", data, off)
            else:
                p_type, _, p_vaddr, _, p_filesz, p_memsz, p_flags, _ = struct.unpack_from(endian + "IIIIIIII", data, off)
            if p_type == 1 and max(p_filesz, p_memsz) > 0:  # PT_LOAD
                perm = ("r" if p_flags & 4 else "-") + ("w" if p_flags & 2 else "-") + ("x" if p_flags & 1 else "-")
                segments.append((f"LOAD{i}", p_vaddr, p_vaddr + max(p_filesz, p_memsz), perm, "CODE" if p_flags & 1 else "DATA"))

    imports_map = {}
    exports_map = {}
    for _, sh_type, _, _, sh_offset, sh_size, sh_link, sh_entsize in sections:
        if sh_type not in (2, 11) or not sh_entsize or sh_link >= len(sections):  # SHT_SYMTAB, SHT_DYNSYM
            continue
        _, _, _, _, str_off, str_sz, _, _ = sections[sh_link]
        strtab = data[str_off : str_off + str_sz]
        for off in range(sh_offset, sh_offset + sh_size - sh_entsize + 1, sh_entsize):
            if is_64:
                st_name, st_info, _, st_shndx, st_value, _ = struct.unpack_from(endian + "IBBHQQ", data, off)
            else:
                st_name, st_value, _, st_info, _, st_shndx = struct.unpack_from(endian + "IIIBBH", data, off)
            if st_name == 0:
                continue
            name = _read_cstr(strtab, st_name)
            if not name:
                continue
            bind = st_info >> 4
            if st_shndx == 0:
                imports_map.setdefault(name, st_value)
            elif bind in (1, 2) and st_value != 0:  # STB_GLOBAL, STB_WEAK
                exports_map.setdefault(st_value, name)

    base = min((s[1] for s in segments if s[1] > 0), default=0)
    end = max((s[2] for s in segments), default=len(data))
    return {
        "module": os.path.basename(path),
        "format": "ELF",
        "arch": arch,
        "bitness": bitness,
        "base": base,
        "entry": e_entry,
        "end": end,
        "segments": segments,
        "imports": sorted((ea, "", name) for name, ea in imports_map.items()),
        "exports": sorted(exports_map.items()),
    }


def _parse_metadata(path):
    with open(path, "rb") as f:
        magic = f.read(64)
    if magic[:4] == b"\x7fELF" and len(magic) >= 56:
        try:
            return _parse_elf(path)
        except Exception:
            pass
    if magic[:2] == b"MZ":
        return {"module": os.path.basename(path), "format": "PE", "arch": "unknown", "bitness": 64, "base": 0, "entry": 0, "end": 0, "segments": [], "imports": [], "exports": []}
    if magic[:4] in (b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe"):
        return {"module": os.path.basename(path), "format": "Mach-O", "arch": "arm64" if magic[:4] == b"\xcf\xfa\xed\xfe" else "unknown", "bitness": 64, "base": 0, "entry": 0, "end": 0, "segments": [], "imports": [], "exports": []}
    return {"module": os.path.basename(path), "format": "raw", "arch": "unknown", "bitness": 64, "base": 0, "entry": 0, "end": 0, "segments": [], "imports": [], "exports": []}


def _digest_line():
    global _DIGESTS
    if _DIGESTS is None:
        md5 = hashlib.md5()
        sha256 = hashlib.sha256()
        with open(_BINARY_PATH, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                md5.update(chunk)
                sha256.update(chunk)
        _DIGESTS = (md5.hexdigest(), sha256.hexdigest())
    return f"md5 {_DIGESTS[0]} sha256 {_DIGESTS[1]}"


# ---------------------------------------------------------------------------
# Cached Kuna queries
# ---------------------------------------------------------------------------


def _load_funcs(force=False):
    global _FUNCS_CACHE
    _require_open()
    if _FUNCS_CACHE is None or force:
        args = ["functions", _BINARY_PATH, "--json", "--mode", KUNA_MODE, *_define_function_args()]
        doc = _run_kuna_json(args, allow_nonzero=True)
        items = doc.get("functions") or []
        _FUNCS_CACHE = sorted(items, key=lambda f: f["address"])
    return _FUNCS_CACHE


def _is_known_func_start(ea):
    if _FUNCS_CACHE is None:
        return False
    return any(f["address"] == ea for f in _FUNCS_CACHE)


def _load_strings():
    global _STRINGS_CACHE
    _require_open()
    if _STRINGS_CACHE is None:
        doc = _run_kuna_json(["strings", _BINARY_PATH, "--json"])
        _STRINGS_CACHE = [(int(item["address"]), item["text"]) for item in (doc.get("strings") or [])]
    return _STRINGS_CACHE


def _display_name(ea, default_name):
    return _STATE["renames"].get(_hex(ea), default_name)


def _func_entry(t):
    ea = resolve(t)
    funcs = _load_funcs()
    for f in funcs:
        start = f["address"]
        size = max(int(f.get("size") or 0), 1)
        if start <= ea < start + size:
            return f
    return None


# ---------------------------------------------------------------------------
# Preloaded exec helpers (dsm API contract)
# ---------------------------------------------------------------------------


def resolve(t):
    """Resolve a symbol name, '0x' address string, or int address to an int address."""
    _require_open()
    if isinstance(t, bool):
        raise TypeError(f"invalid target: {t!r}")
    if isinstance(t, int):
        return t
    if not isinstance(t, str):
        raise TypeError(f"invalid target: {t!r}")
    s = t.strip()
    if s[:2].lower() == "0x":
        try:
            return int(s, 16)
        except ValueError:
            raise LookupError(f"unknown symbol or address: {s}") from None
    candidates = (s, "_" + s)
    for ea_hex, rname in _STATE["renames"].items():
        if rname in candidates:
            return int(ea_hex, 16)
    for f in _load_funcs():
        names = [f["name"], *(f.get("aliases") or [])]
        if any(n in candidates for n in names):
            return f["address"]
    for ea, name in _META["exports"]:
        if name in candidates:
            return ea
    for ea, _, name in _META["imports"]:
        if name in candidates:
            return ea
    raise LookupError(f"unknown symbol or address: {s}")


def func(t):
    """Return the Kuna function dict containing the target."""
    f = _func_entry(t)
    if f is None:
        raise LookupError(f"no function at {_hex(resolve(t))}")
    return f


def name_of(ea):
    """Display name at int address, or its hex address when unnamed."""
    ea_i = int(ea)
    ea_hex = _hex(ea_i)
    if ea_hex in _STATE["renames"]:
        return _STATE["renames"][ea_hex]
    for f in _load_funcs():
        if f["address"] == ea_i:
            return f["name"]
    for exp_ea, name in _META["exports"]:
        if exp_ea == ea_i:
            return name
    return ea_hex


def _target_cli(t):
    ea = resolve(t)
    return [_hex(ea), "--addr"]


def asm(t):
    """Disassembly of the function or address target via `kuna disassemble`."""
    args = ["disassemble", _BINARY_PATH, *_target_cli(t), "--json", "--mode", KUNA_MODE, *_define_function_args()]
    doc = _run_kuna_json(args)
    return _text(f"0x{ins['address']:x}  {ins['text']}" for ins in (doc.get("instructions") or []))


def pseudocode(t):
    """Decompiled C of the target via `kuna decompile`, falling back to disassembly on failure."""
    f = _func_entry(t)
    ea = f["address"] if f is not None else resolve(t)
    title = _display_name(ea, f["name"] if f is not None else _hex(ea))
    end = ea + (int(f.get("size") or 0) if f is not None else 0)
    header = f"// {title} @ 0x{ea:x}-0x{end:x}" if end > ea else f"// {title} @ 0x{ea:x}"
    try:
        args = [
            "decompile",
            _BINARY_PATH,
            _hex(ea),
            "--addr",
            "--json",
            "--mode",
            KUNA_MODE,
            *_define_function_args(),
            *_assert_args(target_func_ea=ea),
        ]
        doc = _run_kuna_json(args, allow_nonzero=True)
        funcs = doc.get("functions") or []
        if funcs and not funcs[0].get("error") and funcs[0].get("code"):
            return _text([header, funcs[0]["code"].rstrip()])
        err = (funcs[0].get("error") if funcs else None) or doc.get("error") or "empty output"
        return _text([header, f"// decompilation unavailable: {err}; showing disassembly", asm(ea)])
    except KeyboardInterrupt:
        raise
    except Exception as e:
        return _text([header, f"// decompilation failed: {e}; showing disassembly", asm(ea)])


def _map_xref_kind(raw_kind):
    k = str(raw_kind or "").lower()
    if k == "call":
        return "CALL"
    if k in ("jump", "branch", "code"):
        return "CODE"
    return "DATA"


def xrefs_to(t):
    """Cross-references to target: [{'from', 'type', 'func'}]."""
    ea = resolve(t)
    doc = _run_kuna_json(["xrefs", _BINARY_PATH, "--to", _hex(ea), "--json", "--mode", KUNA_MODE])
    out = []
    for ref in doc.get("xrefs") or []:
        src_fn = ref.get("from_function")
        out.append({
            "from": int(ref["from_address"]),
            "type": _map_xref_kind(ref.get("kind")),
            "func": _display_name(int(src_fn["address"]), src_fn["name"]) if src_fn else None,
        })
    return sorted(out, key=lambda r: r["from"])


def xrefs_from(t):
    """Cross-references from target: [{'to', 'type', 'func'}]."""
    ea = resolve(t)
    doc = _run_kuna_json(["xrefs", _BINARY_PATH, "--from", _hex(ea), "--json", "--mode", KUNA_MODE])
    out = []
    for ref in doc.get("xrefs") or []:
        dst_fn = ref.get("to_function")
        out.append({
            "to": int(ref["to_address"]),
            "type": _map_xref_kind(ref.get("kind")),
            "func": _display_name(int(dst_fn["address"]), dst_fn["name"]) if dst_fn else None,
        })
    return sorted(out, key=lambda r: r["to"])


def callers(t):
    """Unique names of functions with CALL/CODE references to target."""
    return list(dict.fromkeys(r["func"] for r in xrefs_to(t) if r["func"] and r["type"] in ("CALL", "CODE")))


def callees(t):
    """Unique names of functions called/jumped to from target."""
    return list(dict.fromkeys(r["func"] for r in xrefs_from(t) if r["func"] and r["type"] in ("CALL", "CODE")))


def functions(pattern=None):
    """[(ea, name)] of all discovered functions, optionally filtered by case-insensitive regex."""
    rx = _regex(pattern)
    out = []
    for f in _load_funcs():
        ea = int(f["address"])
        name = _display_name(ea, f["name"])
        if rx is None or rx.search(name):
            out.append((ea, name))
    return out


def strings(pattern=None):
    """[(ea, text)] of all strings, optionally filtered by case-insensitive regex."""
    rx = _regex(pattern)
    return [(ea, s) for ea, s in _load_strings() if rx is None or rx.search(s)]


def imports(pattern=None):
    """[(ea, module, name)] of ELF dynamic/undefined symbols."""
    rx = _regex(pattern)
    return [(ea, mod, name) for ea, mod, name in _META["imports"] if rx is None or rx.search(f"{mod}!{name}")]


def read_bytes(t, size):
    """Raw bytes at target via `kuna read`."""
    ea = resolve(t)
    n = int(size)
    if n <= 0:
        return b""
    doc = _run_kuna_json(["read", _BINARY_PATH, _hex(ea), "--addr", "--bytes", str(n), "--json"])
    return bytes.fromhex(doc.get("hex") or "")


def hexdump(t, size=64):
    """Classic 16-bytes-per-line hex dump at target."""
    ea = resolve(t)
    data = read_bytes(ea, size)
    lines = []
    for off in range(0, len(data), 16):
        chunk = data[off : off + 16]
        hexpart = " ".join(f"{b:02x}" for b in chunk)
        ascii_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"0x{ea + off:x}  {hexpart:<47}  |{ascii_part}|")
    return _text(lines)


def _mark_dirty():
    global _DIRTY, _FUNCS_CACHE
    _DIRTY = True
    _FUNCS_CACHE = None


def rename(t, name):
    """Rename a function or address in the Kuna overlay; returns {'ea', 'old', 'new'}."""
    clean = str(name or "").strip()
    if not clean:
        raise ValueError("rename requires a non-empty name")
    ea = resolve(t)
    ea_hex = _hex(ea)
    old = name_of(ea)
    _STATE["renames"][ea_hex] = clean
    if ea_hex in _STATE["defined_functions"]:
        _STATE["defined_functions"][ea_hex]["name"] = clean
    _mark_dirty()
    return {"ea": ea_hex, "old": old, "new": clean}


def comment(t, text, repeatable=False):
    """Record a comment rendered via `--assert comment`; `repeatable` is accepted and ignored."""
    ea = resolve(t)
    owner = _func_entry(ea)
    _STATE["comments"][_hex(ea)] = {
        "text": str(text),
        "func": int(owner["address"]) if owner is not None else None,
    }
    _mark_dirty()
    return {"ea": _hex(ea)}


def set_type(t, decl):
    """Apply a C prototype (at function entry) or data type via `--assert`; returns {'ea', 'type'}."""
    clean = str(decl or "").strip().rstrip(";")
    if not clean:
        raise ValueError("set_type requires a non-empty C declaration")
    ea = resolve(t)
    owner = _func_entry(ea)
    is_func = owner is not None and int(owner["address"]) == ea
    _STATE["types"][_hex(ea)] = {"decl": clean, "is_func": is_func}
    _mark_dirty()
    return {"ea": _hex(ea), "type": clean}


def make_function(t):
    """Declare a function entry via `--define-function`; returns {'ea', 'name'}."""
    ea = resolve(t)
    ea_hex = _hex(ea)
    existing = _STATE["defined_functions"].get(ea_hex) or {}
    name = existing.get("name") or _STATE["renames"].get(ea_hex) or f"sub_{ea:x}"
    _STATE["defined_functions"][ea_hex] = {"name": name, "end": existing.get("end")}
    _mark_dirty()
    return {"ea": ea_hex, "name": name}


def help_kuna():
    """One line per preloaded helper."""
    return "\n".join(
        [
            f"kuna_bin: {KUNA_BIN} (mode={KUNA_MODE}); overlay state stored in {_DATABASE_PATH}",
            "Edits are replayed on decompile/disassemble via --define-function and --assert; failing exec rolls back overlay edits.",
            *(f"{h.__name__}{_signature(h)}: {h.__doc__}" for h in _HELPERS),
        ]
    )


def _signature(fn):
    code = fn.__code__
    names = code.co_varnames[: code.co_argcount]
    defaults = fn.__defaults__ or ()
    first_default = len(names) - len(defaults)
    parts = [n if i < first_default else f"{n}={defaults[i - first_default]!r}" for i, n in enumerate(names)]
    return f"({', '.join(parts)})"


_HELPERS = (
    resolve,
    func,
    pseudocode,
    asm,
    xrefs_to,
    xrefs_from,
    callers,
    callees,
    functions,
    strings,
    imports,
    name_of,
    hexdump,
    read_bytes,
    rename,
    comment,
    set_type,
    make_function,
    help_kuna,
)


# ---------------------------------------------------------------------------
# Views
# ---------------------------------------------------------------------------


def _view_overview():
    funcs = _load_funcs()
    entries = _META["exports"]
    if _META["entry"] and all(ea != _META["entry"] for ea, _ in entries):
        entries = [(_META["entry"], name_of(_META["entry"])), *entries]
    lines = [
        f"{_META['module']} — {_META['format']}, {_META['arch']} {_META['bitness']}-bit (Kuna)",
        f"base 0x{_META['base']:x} entry 0x{_META['entry']:x} range 0x{_META['base']:x}-0x{_META['end']:x}",
        _digest_line(),
        f"segments ({len(_META['segments'])}):",
    ]
    for name, start, end, perm, sclass in _META["segments"]:
        lines.append(f"  {name} 0x{start:x}-0x{end:x} {perm} {sclass}")
    lines.append(f"entry points ({len(entries)}):")
    for ea, name in entries[:_OVERVIEW_ENTRY_LIMIT]:
        lines.append(f"  0x{ea:x} {name}")
    if len(entries) > _OVERVIEW_ENTRY_LIMIT:
        lines.append(f"  … {len(entries) - _OVERVIEW_ENTRY_LIMIT} more (:exports)")
    lines.append(
        f"counts: {len(funcs)} functions, {len(_META['imports'])} imports, {len(entries)} exports, {len(_load_strings())} strings"
    )
    lines.append(f"functions ({len(funcs)}):")
    for f in funcs:
        ea = int(f["address"])
        lines.append(f"  0x{ea:x}  {int(f.get('size') or 0):>6}  {_display_name(ea, f['name'])}")
    return _text(lines)


def _view_imports():
    return _text(f"0x{ea:x}  {mod}!{name}" if mod else f"0x{ea:x}  {name}" for ea, mod, name in _META["imports"])


def _view_exports():
    return _text(f"0x{ea:x}  {name}" for ea, name in _META["exports"])


def _view_strings():
    return _text(f"0x{ea:x}  {json.dumps(s, ensure_ascii=False)}" for ea, s in _load_strings())


def _view_xrefs(target):
    ea = resolve(target)
    refs = xrefs_to(ea)
    lines = [f"xrefs to {name_of(ea)} (0x{ea:x}): {len(refs)}"]
    for ref in refs:
        lines.append(f"0x{ref['from']:x}  {ref['type']}  in {ref['func'] or '-'}")
    return _text(lines)


_TARGET_VIEWS = {"pseudocode": pseudocode, "asm": asm, "xrefs": _view_xrefs}
_PLAIN_VIEWS = {
    "overview": _view_overview,
    "imports": _view_imports,
    "exports": _view_exports,
    "strings": _view_strings,
}


# ---------------------------------------------------------------------------
# Persistence & RPC handlers
# ---------------------------------------------------------------------------


def _save_state():
    global _DIRTY, _EXEC_SINCE_SAVE
    tmp = _DATABASE_PATH + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(_STATE, f, indent=2, sort_keys=True)
        f.write("\n")
    os.replace(tmp, _DATABASE_PATH)
    _DIRTY = False
    _EXEC_SINCE_SAVE = False


def _open_info():
    _require_open()
    return {
        "idb": _DATABASE_PATH,
        "module": _META["module"],
        "format": _META["format"],
        "arch": _META["arch"],
        "bitness": _META["bitness"],
    }


def _rpc_open(params):
    global _BINARY_PATH, _DATABASE_PATH, _META, _STATE, _FUNCS_CACHE, _STRINGS_CACHE, _DIRTY, _EXEC_SINCE_SAVE, _DIGESTS
    if _BINARY_PATH is not None:
        raise RuntimeError("a database is already open in this worker")
    binary = params.get("binary") or params["path"]
    if not os.path.isfile(binary):
        raise FileNotFoundError(f"binary not found: {binary}")
    db_path = params["path"] if not params.get("new") else os.path.join(params["project"], "omp.kuna.json")
    if not params.get("new") and os.path.isfile(db_path):
        with open(db_path, "r", encoding="utf-8") as f:
            state = json.load(f)
    else:
        state = _empty_state()
    _BINARY_PATH = binary
    _DATABASE_PATH = db_path
    _META = _parse_metadata(binary)
    _STATE = state
    _FUNCS_CACHE = None
    _STRINGS_CACHE = None
    _DIGESTS = None
    _DIRTY = False
    _EXEC_SINCE_SAVE = False
    # Probe Kuna once on open so missing/broken binaries fail immediately.
    _load_funcs(force=True)
    if params.get("new"):
        _save_state()
    NS.clear()
    NS.update({"__name__": "__kuna_exec__", "__builtins__": __builtins__, "kuna_bin": KUNA_BIN, "kuna_mode": KUNA_MODE})
    NS.update({h.__name__: h for h in _HELPERS})
    return _open_info()


def _rpc_status(params):
    if _BINARY_PATH is None:
        return {"open": False}
    return {"open": True, **_open_info()}


def _rpc_view(params):
    kind = params.get("kind") or "overview"
    if kind in _PLAIN_VIEWS:
        return {"text": _PLAIN_VIEWS[kind]()}
    if kind in _TARGET_VIEWS:
        target = params.get("target")
        if target is None or (isinstance(target, str) and not target.strip()):
            raise ValueError(f"view {kind} needs a target")
        return {"text": _TARGET_VIEWS[kind](target)}
    raise ValueError(f"unknown view: {kind}")


def _with_rollback(body):
    global _STATE, _DIRTY, _FUNCS_CACHE
    snapshot = copy.deepcopy(_STATE)
    was_dirty = _DIRTY
    try:
        return body()
    except BaseException:
        _STATE = snapshot
        _DIRTY = was_dirty
        _FUNCS_CACHE = None
        raise


def _rpc_exec(params):
    global _EXEC_SINCE_SAVE
    _require_open()
    _EXEC_SINCE_SAVE = True
    code = params.get("code") or ""
    buf = io.StringIO()
    value = None
    error = None

    def run():
        tree = ast.parse(code, _EXEC_FILE, "exec")
        last = None
        if tree.body and isinstance(tree.body[-1], ast.Expr):
            last = ast.Expression(tree.body.pop().value)
        sys.stdout = sys.stderr = buf
        if tree.body:
            exec(compile(tree, _EXEC_FILE, "exec"), NS)
        if last is not None:
            v = eval(compile(last, _EXEC_FILE, "eval"), NS)
            if v is not None:
                return repr(v)
        return None

    streams = sys.stdout, sys.stderr
    try:
        value = _with_rollback(run)
    except KeyboardInterrupt:
        error = "KeyboardInterrupt: interrupted (timeout or cancel)"
    except BaseException:
        error = traceback.format_exc()
    finally:
        sys.stdout, sys.stderr = streams
    return {"output": buf.getvalue(), "value": value, "error": error}


def _rpc_save(params):
    _require_open()
    _save_state()
    return {"idb": _DATABASE_PATH}


def _close(save):
    global _BINARY_PATH, _STATE, _FUNCS_CACHE, _STRINGS_CACHE
    if _BINARY_PATH is None:
        return
    try:
        if save and (_DIRTY or _EXEC_SINCE_SAVE):
            _save_state()
    finally:
        _BINARY_PATH = None
        _STATE = None
        _FUNCS_CACHE = None
        _STRINGS_CACHE = None
        NS.clear()


def _dirty():
    return _BINARY_PATH is not None and _DIRTY


_METHODS = {
    "open": _rpc_open,
    "status": _rpc_status,
    "view": _rpc_view,
    "exec": _rpc_exec,
    "rename": lambda params: _with_rollback(lambda: rename(params["target"], params["name"])),
    "comment": lambda params: _with_rollback(
        lambda: comment(params["target"], params["text"], params.get("repeatable", False))
    ),
    "set_type": lambda params: _with_rollback(lambda: set_type(params["target"], params["decl"])),
    "make_function": lambda params: _with_rollback(lambda: make_function(params["target"])),
    "save": _rpc_save,
}


if __name__ == "__main__":
    transport.serve(_METHODS, _close, dirty=_dirty)
