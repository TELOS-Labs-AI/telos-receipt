import os


def _quiet(stream):
    try:
        null = os.open(os.devnull, os.O_WRONLY)
        try:
            os.dup2(null, stream.fileno())
        finally:
            os.close(null)
    except (OSError, ValueError):
        pass


def say(stream, text):
    if stream is None:
        return False
    try:
        stream.write(text)
        stream.flush()
    except OSError:
        _quiet(stream)
        return False
    return True


def deliver(stdout, stderr, lines, code):
    for line in lines:
        if not say(stdout, line + "\n"):
            say(stderr, "cannot write the result to standard output\n")
            return 2
    return code
