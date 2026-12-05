# -*- coding: utf-8 -*-
"""Structured Frida runner used by the workbench instead of the REPL.

The `frida` command line is a *REPL*: it draws an ASCII banner, echoes the
prompt, prints Python `repr()` of every `send()` payload, and dies on Windows
when its console encoding is cp936. None of that is usable as an event source,
so this runner speaks one newline-delimited JSON protocol over stdout instead.

Contract (one frame per line, always UTF-8):

    __FG_EVENT__:{"type": "log", "level": "info", "text": "..."}

Frames this runner emits:

    ready         {"pid": 1234, "exports": ["foo", "bar"]}
    attach_error  {"message": "..."}
    log           {"level": "debug|info|warning|error", "text": "..."}
    send          {"payload": ..., "dataBase64": ..., "dataBytes": n,
                   "dataTruncated": bool}
    error         {"description": ..., "stack": ..., "fileName": ...,
                   "lineNumber": ...}
    detached      {"reason": "...", "crash": {...} | null}
    rpc_result    {"id": "...", "ok": true, "result": ...}
                  {"id": "...", "ok": false, "error": "..."}

Commands arrive on stdin, one JSON object per line:

    {"id": "1", "cmd": "rpc", "method": "name", "args": [...]}
    {"id": "2", "cmd": "eval", "code": "Process.id"}
    {"id": "3", "cmd": "list_exports"}
    {"id": "4", "cmd": "stop"}

Only the Python standard library and `frida` are imported: no third-party
package, no pip, no extra download, so a host that can run `frida` at all can
run this.
"""

import base64
import json
import queue
import sys
import threading
import traceback

EVENT_PREFIX = "__FG_EVENT__:"
MAX_DATA_BYTES = 65536

# The single process a Frida Gadget endpoint exposes when it has no better name.
GADGET_TARGET = "Gadget"

_LOCK = threading.Lock()


def _force_utf8(stream):
    """Switch one standard stream to UTF-8 so a Chinese log line cannot crash.

    A Windows console defaults to cp936 (or cp1252), and printing a character
    outside that code page raises `UnicodeEncodeError` inside the transport
    thread, which Frida reports as a dead session. `reconfigure` exists on every
    Python 3.7+ text stream; a stream replaced by a host embedder may not have
    it, so the call is guarded rather than assumed.
    """
    if stream is None:
        return
    reconfigure = getattr(stream, "reconfigure", None)
    if reconfigure is None:
        return
    try:
        reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass


def emit(frame):
    """Write one protocol frame, atomically with respect to other threads."""
    try:
        payload = json.dumps(frame, ensure_ascii=False, default=str)
    except Exception as error:  # a payload that JSON cannot represent at all
        payload = json.dumps(
            {"type": "error", "description": "frame serialisation failed: %s" % (error,)},
            ensure_ascii=False,
        )

    line = EVENT_PREFIX + payload + "\n"
    with _LOCK:
        try:
            sys.stdout.write(line)
            sys.stdout.flush()
        except Exception:
            # Nothing useful can be said if stdout itself is gone: the host has
            # closed the pipe, so the process is already finished.
            pass


# Appended after the user's script. It defines `rpc.exports.__fgEval` so the
# host can evaluate an expression in the script's own realm, and re-installs it
# whenever the script reassigns `rpc.exports` (a documented Frida pattern).
# Every step is guarded: a user script must never fail to load because of us.
EVAL_EPILOGUE = """
;(function () {
  try {
    var fgEvalImpl = function (code) {
      var text = code === undefined || code === null ? "" : String(code);
      try {
        return (0, eval)(text);
      } catch (firstError) {
        if (firstError instanceof SyntaxError) {
          return (0, eval)("(async function() {\\n" + text + "\\n})()");
        }
        throw firstError;
      }
    };

    var fgExports = rpc.exports;
    if (fgExports === null || typeof fgExports !== "object") {
      fgExports = {};
      rpc.exports = fgExports;
    }
    fgExports.__fgEval = fgEvalImpl;

    try {
      Object.defineProperty(rpc, "exports", {
        configurable: true,
        enumerable: true,
        get: function () { return fgExports; },
        set: function (value) {
          fgExports = value;
          try {
            if (value !== null && typeof value === "object") {
              value.__fgEval = fgEvalImpl;
            }
          } catch (_) {}
        }
      });
    } catch (_) {}
  } catch (_) {}
})();
"""

INTERNAL_EXPORTS = ("__fgEval", "__fg_eval")


def _read_config(path):
    with open(path, "r", encoding="utf-8") as handle:
        return json.load(handle)


def _normalise_runtime(runtime):
    if runtime is None:
        return None
    value = str(runtime).strip().lower()
    return value or None


def _level_name(level):
    name = str(level).strip().lower()
    if name.startswith("warn"):
        return "warning"
    if name in ("debug", "info", "warning", "error"):
        return name
    return "info"


def _enumerate_applications(device):
    try:
        return list(device.enumerate_applications(scope="minimal"))
    except TypeError:
        # Frida before 16.1 has no `scope` keyword.
        try:
            return list(device.enumerate_applications())
        except Exception:
            return []
    except Exception:
        return []


def _enumerate_processes(device):
    try:
        return list(device.enumerate_processes())
    except Exception:
        return []


def _app_pid(app):
    pid = getattr(app, "pid", 0) or 0
    try:
        return int(pid) or None
    except (TypeError, ValueError):
        return None


def _resolve_gadget_pid(device):
    """The pid a Gadget endpoint reports for its own process, or `None`.

    A Gadget device implements `enumerate_processes()` and nothing else, so the
    pid is read from there instead of from `enumerate_applications()`, which a
    Gadget does not implement at all. `None` means the endpoint would rather be
    addressed by name; `attach("Gadget")` still works.
    """
    for process in _enumerate_processes(device):
        if getattr(process, "name", None) != GADGET_TARGET:
            continue
        try:
            return int(getattr(process, "pid", 0) or 0)
        except (TypeError, ValueError):
            return None
    return None


def _resolve_pid(device, target_kind, target):
    """Find the pid behind a package or process name, or `None`."""
    applications = _enumerate_applications(device)

    if target_kind == "package":
        for app in applications:
            if getattr(app, "identifier", None) == target:
                pid = _app_pid(app)
                if pid is not None:
                    return pid

    processes = _enumerate_processes(device)

    desired = [target]
    if target_kind == "package":
        desired.append(target + ":")
        for app in applications:
            if getattr(app, "identifier", None) == target:
                name = getattr(app, "name", None)
                if name:
                    desired.append(name)
    else:
        for app in applications:
            if getattr(app, "name", None) == target:
                pid = _app_pid(app)
                if pid is not None:
                    return pid

    for process in processes:
        name = getattr(process, "name", None)
        if name is None:
            continue
        for candidate in desired:
            if name == candidate or (candidate.endswith(":") and name.startswith(candidate)):
                return int(getattr(process, "pid", 0)) or None

    return None


def _filter_exports(names):
    return [name for name in names if name not in INTERNAL_EXPORTS]


def _list_exports(script):
    try:
        names = script.list_exports_sync()
    except Exception:
        return []
    if names is None:
        return []
    return _filter_exports([str(name) for name in names])


def _call_export(script, method, args):
    """Invoke one JS export by its exact name.

    `script.exports_sync.<name>` mangles a name containing `_` into camelCase,
    so the raw RPC surface is preferred when the installed Frida offers it. The
    keyed fallback keeps older Frida working.
    """
    args = list(args or [])

    request = getattr(script, "_rpc_request", None)
    if request is not None:
        return request(["call", method, args], None)

    for attribute in ("exports_sync", "exports"):
        exports = getattr(script, attribute, None)
        if exports is None:
            continue
        function = getattr(exports, method, None)
        if function is None:
            continue
        return function(*args)

    raise RuntimeError("this Frida build exposes no RPC export surface")


def _on_send(message, data=None):
    payload = message.get("payload")
    if data is None:
        data = message.get("data")
    frame = {
        "type": "send",
        "payload": payload,
        "dataBase64": None,
        "dataBytes": 0,
        "dataTruncated": False,
    }
    if data:
        total = len(data)
        frame["dataBase64"] = base64.b64encode(data[:MAX_DATA_BYTES]).decode("ascii")
        frame["dataBytes"] = total
        frame["dataTruncated"] = total > MAX_DATA_BYTES
    return frame


def _on_error(message):
    frame = {"type": "error", "description": message.get("description")}
    for key in ("stack", "fileName", "lineNumber"):
        if message.get(key) is not None:
            frame[key] = message.get(key)
    return frame


def _attach(device, config, stop_event):
    """Attach or spawn, load the script, and return (session, script, pid)."""
    mode = str(config.get("mode") or "attach").strip().lower()
    target_kind = str(config.get("targetKind") or "name").strip().lower()
    target = str(config.get("target") or "").strip()
    runtime = _normalise_runtime(config.get("runtime"))
    is_gadget = bool(config.get("isGadget"))

    script_path = config.get("scriptPath")
    with open(script_path, "r", encoding="utf-8") as handle:
        source = handle.read()
    full_source = source + "\n" + EVAL_EPILOGUE

    if mode == "spawn":
        pid = device.spawn([target])
    elif target_kind == "pid":
        pid = int(target)
    elif is_gadget and target == GADGET_TARGET:
        # A Gadget endpoint has one process and no application table, so the pid
        # comes from its process list and never from `enumerate_applications()`.
        pid = _resolve_gadget_pid(device)
    else:
        pid = _resolve_pid(device, target_kind, target)

    if pid is not None and not (is_gadget and target == GADGET_TARGET):
        session = device.attach(pid)
    elif mode == "spawn":
        raise RuntimeError("frida could not spawn %s" % (target,))
    elif is_gadget and target == GADGET_TARGET:
        # The documented Gadget path is `attach("Gadget")`; the pid its process
        # table reports is only a display detail and the fallback, because a
        # Gadget device implements no `enumerate_applications()` at all.
        try:
            session = device.attach(target)
        except Exception:
            if pid is None:
                raise
            session = device.attach(pid)
    else:
        # Frida can resolve a package or process name itself; the explicit
        # lookup above only exists to report the pid it landed on. A Gadget is
        # addressed by name when its process list was empty, and is never asked
        # for its applications.
        session = device.attach(target)
        if not is_gadget:
            pid = _resolve_pid(device, target_kind, target)

    script = session.create_script(full_source, runtime=runtime) if runtime else session.create_script(full_source)

    def on_log(level, text):
        emit({"type": "log", "level": _level_name(level), "text": str(text)})

    def on_message(message, data):
        try:
            kind = message.get("type")
            if kind == "send":
                emit(_on_send(message, data))
            elif kind == "error":
                emit(_on_error(message))
            else:
                emit({"type": "log", "level": "debug", "text": json.dumps(message, default=str)})
        except Exception as error:
            emit({"type": "error", "description": "message handling failed: %s" % (error,)})

    def on_detached(reason, crash):
        frame = {"type": "detached", "reason": str(reason), "crash": None}
        if crash is not None:
            frame["crash"] = {
                "summary": getattr(crash, "summary", None),
                "report": getattr(crash, "report", None),
                "parameters": getattr(crash, "parameters", None),
            }
        emit(frame)
        stop_event.set()

    script.set_log_handler(on_log)
    script.on("message", on_message)
    session.on("detached", on_detached)

    script.load()
    if mode == "spawn" and pid is not None:
        device.resume(pid)

    return session, script, pid


def _handle_command(script, request):
    request_id = request.get("id")
    command = str(request.get("cmd") or "").strip().lower()

    if command == "rpc":
        method = str(request.get("method") or "")
        result = _call_export(script, method, request.get("args") or [])
        emit({"type": "rpc_result", "id": request_id, "ok": True, "result": result})
        return True

    if command == "eval":
        result = _call_export(script, "__fgEval", [request.get("code") or ""])
        emit({"type": "rpc_result", "id": request_id, "ok": True, "result": result})
        return True

    if command == "list_exports":
        emit(
            {
                "type": "rpc_result",
                "id": request_id,
                "ok": True,
                "result": _list_exports(script),
            }
        )
        return True

    raise ValueError("unknown command: %s" % (command,))


def _pump_stdin(sink):
    """Read commands until end of stream, then send the sentinel."""
    try:
        for line in sys.stdin:
            sink.put(line)
    except Exception:
        pass
    sink.put(None)


def _read_command(sink, stop_event):
    """Wait for one command, or `None` when the session is over.

    A daemon reader thread, not a blocking `for line in sys.stdin`: a session
    that detaches must finish even though the host still holds the pipe open.
    """
    while not stop_event.is_set():
        try:
            return sink.get(timeout=0.25)
        except queue.Empty:
            continue
    return None


def main(argv):
    if len(argv) < 2:
        emit({"type": "attach_error", "message": "no configuration file was given"})
        return 1

    stop_event = threading.Event()
    session = None
    script = None

    try:
        config = _read_config(argv[1])
        import frida

        # A remote endpoint is a different device object: Frida's manager owns it,
        # and the token (when present) is the server's own bearer credential. A
        # USB session keeps the existing serial lookup, so nothing about the
        # common path changes.
        remote_host = str(config.get("remoteHost") or "").strip()
        token = str(config.get("token") or "").strip()
        if remote_host:
            manager = frida.get_device_manager()
            kwargs = {}
            if token:
                kwargs["token"] = token
            device = manager.add_remote_device(remote_host, **kwargs)
        else:
            device = frida.get_device(config.get("serial"), timeout=10)
        session, script, pid = _attach(device, config, stop_event)
    except Exception as error:
        emit(
            {
                "type": "attach_error",
                "message": str(error) or error.__class__.__name__,
                "detail": traceback.format_exc(limit=4),
            }
        )
        return 1

    emit({"type": "ready", "pid": pid, "exports": _list_exports(script)})

    sink = queue.Queue()
    reader = threading.Thread(target=_pump_stdin, args=(sink,), daemon=True)
    reader.start()

    try:
        while True:
            line = _read_command(sink, stop_event)
            if line is None:
                break
            line = line.strip()
            if not line:
                continue
            try:
                request = json.loads(line)
            except Exception as error:
                emit(
                    {
                        "type": "rpc_result",
                        "id": None,
                        "ok": False,
                        "error": "invalid command JSON: %s" % (error,),
                    }
                )
                continue

            request_id = request.get("id")
            try:
                if str(request.get("cmd") or "").strip().lower() == "stop":
                    break
                _handle_command(script, request)
            except Exception as error:
                emit(
                    {
                        "type": "rpc_result",
                        "id": request_id,
                        "ok": False,
                        "error": str(error) or error.__class__.__name__,
                    }
                )
    except Exception as error:
        emit({"type": "error", "description": "command reader failed: %s" % (error,)})

    try:
        if script is not None:
            script.unload()
    except Exception:
        pass
    try:
        if session is not None:
            session.detach()
    except Exception:
        pass

    return 0


# The stream is switched before anything can print: `import frida` and the
# banner-free startup below both write to the same file descriptor.
_force_utf8(sys.stdout)
_force_utf8(sys.stderr)
_force_utf8(sys.stdin)

if __name__ == "__main__":
    sys.exit(main(sys.argv))
