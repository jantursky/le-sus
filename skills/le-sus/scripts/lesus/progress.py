"""Says on a terminal that a long scan is still running."""
import threading
import time
from contextlib import contextmanager

AFTER = 2.0
EVERY = 1.0


@contextmanager
def shown(stream, after: float = AFTER, every: float = EVERY):
    """Writes nothing unless the stream is a terminal, and removes its line when the work ends."""
    if not getattr(stream, "isatty", lambda: False)():
        yield
        return
    done = threading.Event()
    started = time.monotonic()
    width = [0]

    def tick() -> None:
        pause = after
        while not done.wait(pause):
            line = "le-sus: still working, %d s" % (time.monotonic() - started)
            width[0] = len(line)
            stream.write("\r" + line)
            stream.flush()
            pause = every

    worker = threading.Thread(target=tick, daemon=True)
    worker.start()
    try:
        yield
    finally:
        done.set()
        worker.join()
        if width[0]:
            stream.write("\r" + " " * width[0] + "\r")
            stream.flush()
