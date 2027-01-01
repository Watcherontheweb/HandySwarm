# HandySwarm inside-sandbox loopback helper (used when the node runs as a Go
# test binary, which cannot serve the dock-bridge subcommand). Same job as
# "skein-node dock-bridge": forward sandbox loopback ports to /bridge sockets,
# then run the agent. Holds no secrets.
import os, socket, sys, threading, signal

def pipe(a, b):
    try:
        while True:
            d = a.recv(65536)
            if not d:
                break
            b.sendall(d)
    except OSError:
        pass
    try:
        b.shutdown(socket.SHUT_WR)
    except OSError:
        pass

def serve(port, sock):
    ln = socket.socket()
    ln.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ln.bind(("127.0.0.1", port))
    ln.listen(64)
    def loop():
        while True:
            c, _ = ln.accept()
            try:
                u = socket.socket(socket.AF_UNIX)
                u.connect(sock)
            except OSError:
                c.close()
                continue
            threading.Thread(target=pipe, args=(c, u), daemon=True).start()
            threading.Thread(target=pipe, args=(u, c), daemon=True).start()
    threading.Thread(target=loop, daemon=True).start()

args = sys.argv[1:]
opts = {}
while args and args[0] != "--":
    opts[args[0]] = args[1]
    args = args[2:]
agent = args[1:]
serve(int(opts.get("--model-port", "18431")), opts.get("--model-sock", "/bridge/model.sock"))
serve(int(opts.get("--tools-port", "18432")), opts.get("--tools-sock", "/bridge/tools.sock"))
if opts.get("--lookup-sock"):
    serve(int(opts.get("--lookup-port", "18433")), opts["--lookup-sock"])
pid = os.fork()
if pid == 0:
    os.execvp(agent[0], agent)
for s in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
    signal.signal(s, lambda sg, fr: os.kill(pid, sg))
_, st = os.waitpid(pid, 0)
sys.exit(os.waitstatus_to_exitcode(st) if hasattr(os, "waitstatus_to_exitcode") else 0)
