import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from telos_receipt import build_receipt
from telos_receipt.__main__ import UNSHOWN
from telos_receipt.native import USAGE

FIXTURE = ROOT / "tests" / "fixtures" / "signed-session"
SAMPLE = FIXTURE / "tes-signed-sample.txt"
RECEIPT = ["-m", "telos_receipt", "verify-receipt"]
SESSION = ["-m", "telos_receipt", "verify-session"]
NATIVE = ["-m", "telos_receipt.native"]
REQUEST = json.dumps({"receipts_base64": "", "expected_sha256": "0" * 64, "start_previous": "0" * 64}).encode()
DEPTH = 1000000
OBJECT_DEPTH = 600000
posix = unittest.skipIf(os.name != "posix", "needs a POSIX system")
PLAIN = """import argparse, os, sys
real = argparse.ArgumentParser.parse_args
def plain(self, args=None, namespace=None):
    self.__class__ = argparse.ArgumentParser
    for action in self._actions:
        if isinstance(action, argparse._SubParsersAction):
            for command in action.choices.values():
                command.__class__ = argparse.ArgumentParser
    try:
        real(self, args, namespace)
    except SystemExit as stop:
        sys.stdout.flush()
        sys.stderr.flush()
        os._exit(stop.code)
argparse.ArgumentParser.parse_args = plain
from telos_receipt.__main__ import main
main()
os._exit(99)
"""
RAISING = """import argparse, runpy, sys
def raising(self, message, file=None):
    if message:
        (sys.stderr if file is None else file).write(message)
argparse.ArgumentParser._print_message = raising
runpy.run_module('telos_receipt', run_name='__main__')
"""


def shown(text):
    return text.replace("\n", os.linesep).encode()


def _no_constant(name):
    raise ValueError("not strict JSON: " + name)


def strict(line):
    return json.loads(line, parse_constant=_no_constant)


class Rows(unittest.TestCase):
    def setUp(self):
        self.home = tempfile.mkdtemp(prefix="receipt-row-")
        self.addCleanup(shutil.rmtree, self.home, True)
        self.env = {"HOME": self.home, "PATH": "/usr/bin:/bin", "PYTHONPATH": str(ROOT)}
        if "SYSTEMROOT" in os.environ:
            self.env["SYSTEMROOT"] = os.environ["SYSTEMROOT"]
        good = build_receipt("note", {"v": 1}, "a", issued_at="2026-01-01T00:00:00Z")
        self.good = self.write("good.json", json.dumps(good))
        self.base = {k: v for k, v in good.items() if k != "integrity_hash"}

    def write(self, name, text):
        path = os.path.join(self.home, name)
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)
        return path

    def run_cmd(self, args, close=None, stdin=None, stdout=None, data=None, stderr=None, unbuffered=False,
                extra=None, largest=None):
        def shut():
            if largest is not None:
                import resource
                resource.setrlimit(resource.RLIMIT_FSIZE, (largest, largest))
            for fd in close or ():
                os.close(fd)
        kw = {"stdin": stdin if stdin is not None else (subprocess.PIPE if data is not None else subprocess.DEVNULL),
              "stdout": stdout if stdout is not None else subprocess.PIPE,
              "stderr": stderr if stderr is not None else subprocess.PIPE}
        if close:
            if 1 in close:
                kw["stdout"] = None
            if 2 in close:
                kw["stderr"] = None
            if 0 in close:
                kw["stdin"] = None
        env = dict(self.env, **(extra or {}))
        if unbuffered:
            env["PYTHONUNBUFFERED"] = "1"
        proc = subprocess.Popen([sys.executable, *args], cwd=self.home, env=env, preexec_fn=shut if close or largest is not None else None,
                                **kw)
        out, err = proc.communicate(data, timeout=60)
        return proc.returncode, out or b"", err or b""

    def assertPlain(self, err):
        self.assertNotIn(b"Traceback", err)
        self.assertNotIn(b"Exception ignored", err)
        self.assertLessEqual(err.count(b"\n"), 1, err[-300:])

    def assertOneStrictLine(self, out):
        self.assertTrue(out.endswith(b"\n"), out[-200:])
        self.assertEqual(out.count(b"\n"), 1)
        return strict(out)

    def receipt_hash(self, name, raw_hash, with_payload=True):
        body = dict(self.base) if with_payload else {"receipt_version": self.base["receipt_version"]}
        text = json.dumps(body)[:-1] + ',"integrity_hash":' + raw_hash + "}"
        return self.write(name, text)

    def good_receipt(self):
        rc, out, err = self.run_cmd(RECEIPT + [self.good])
        self.assertEqual(rc, 0)
        self.assertTrue(self.assertOneStrictLine(out)["match"])
        self.assertPlain(err)

    def refused_hash(self, path):
        self.good_receipt()
        rc, out, err = self.run_cmd(RECEIPT + [path])
        self.assertPlain(err)
        result = self.assertOneStrictLine(out)
        self.assertEqual(rc, 1)
        self.assertIs(result["match"], False)
        return result

    def test_a_hash_is_a_deep_list_beside_a_payload(self):
        path = self.receipt_hash("deep.json", "[" * DEPTH + "]" * DEPTH)
        try:
            with open(path, encoding="utf-8") as f:
                json.load(f)
            stated = UNSHOWN
        except RecursionError:
            stated = None
        self.assertEqual(self.refused_hash(path)["stated_integrity_hash"], stated)

    def test_a2_hash_is_a_deep_list_without_a_payload(self):
        result = self.refused_hash(self.receipt_hash("deep2.json", "[" * DEPTH + "]" * DEPTH, with_payload=False))
        self.assertIn(result["reason"], ("missing required field: payload", "receipt is not a JSON object"))

    def test_a3_hash_is_a_deep_object(self):
        self.refused_hash(self.receipt_hash("deep3.json", '{"a":' * OBJECT_DEPTH + "1" + "}" * OBJECT_DEPTH))

    def test_a5_hash_too_deep_to_print_is_named(self):
        code = ("from telos_receipt.__main__ import _line\nfor levels in (3, %d):\n    deep = []\n"
                "    for _ in range(levels):\n        deep = [deep]\n"
                "    print(_line({'stated_integrity_hash': deep}), end='')\n" % DEPTH)
        rc, out, err = self.run_cmd(["-c", code])
        self.assertEqual((rc, err), (0, b""))
        self.assertEqual([strict(line)["stated_integrity_hash"] for line in out.splitlines()], [[[[[]]]], UNSHOWN])

    def test_a4_shallow_list_hash_is_still_echoed(self):
        result = self.refused_hash(self.receipt_hash("shallow.json", "[[1]]"))
        self.assertEqual(result["stated_integrity_hash"], [[1]])

    def test_d_hash_nan_prints_strict_json(self):
        self.assertEqual(self.refused_hash(self.receipt_hash("nan.json", "NaN"))["stated_integrity_hash"], UNSHOWN)

    def test_d2_hash_infinity_prints_strict_json(self):
        self.refused_hash(self.receipt_hash("inf.json", "Infinity"))

    def test_d3_hash_minus_infinity_prints_strict_json(self):
        self.refused_hash(self.receipt_hash("ninf.json", "-Infinity"))

    def test_d4_hash_1e400_prints_strict_json(self):
        self.refused_hash(self.receipt_hash("big.json", "1e400"))

    def test_d5_hash_nan_inside_a_list_prints_strict_json(self):
        self.refused_hash(self.receipt_hash("nanlist.json", "[1, NaN]"))

    def test_d6_hash_minus_zero_is_echoed(self):
        result = self.refused_hash(self.receipt_hash("zero.json", "-0.0"))
        self.assertEqual(repr(result["stated_integrity_hash"]), "-0.0")

    def good_session(self):
        rc, out, err = self.run_cmd(SESSION + [str(SAMPLE), "--record", str(FIXTURE)])
        self.assertIn(rc, (0, 2))
        self.assertGreater(out.count(b"\n"), 1)
        self.assertPlain(err)

    def refused_record(self, record, words):
        self.good_session()
        rc, out, err = self.run_cmd(SESSION + [str(SAMPLE), "--record", record])
        self.assertPlain(err)
        self.assertEqual((rc, out), (2, b""))
        self.assertTrue(any(w in err for w in words), err)

    def test_b_record_name_too_long(self):
        self.refused_record("a" * 300, (b"cannot read", b"is not a folder"))

    @posix
    def test_b2_record_inside_a_folder_with_no_permission(self):
        closed = os.path.join(self.home, "closed")
        os.mkdir(closed)
        os.mkdir(os.path.join(closed, "inner"))
        os.chmod(closed, 0)
        try:
            self.refused_record(os.path.join(closed, "inner"), (b"cannot read", b"is not a folder"))
        finally:
            os.chmod(closed, stat.S_IRWXU)

    def test_b3_record_is_a_file(self):
        self.refused_record(self.good, (b"is not a folder",))

    @posix
    def test_b4_record_is_a_pipe(self):
        fifo = os.path.join(self.home, "fifo")
        os.mkfifo(fifo)
        self.refused_record(fifo, (b"is not a folder",))

    @posix
    def test_b5_record_is_a_device(self):
        self.refused_record("/dev/null", (b"is not a folder",))

    @posix
    def test_b6_record_name_is_not_utf8(self):
        self.refused_record(os.fsdecode(os.fsencode(self.home) + b"/\xff\xfe"), (b"is not a folder",))

    @posix
    def test_b7_receipt_name_is_not_utf8(self):
        self.good_receipt()
        for unbuffered in (False, True):
            rc, out, err = self.run_cmd(RECEIPT + [os.fsdecode(os.fsencode(self.home) + b"/\xff\xfe.json")],
                                        unbuffered=unbuffered)
            self.assertPlain(err)
            self.assertEqual((rc, out), (2, b""))
            self.assertIn(b"cannot read", err)

    def good_native(self):
        rc, out, err = self.run_cmd(NATIVE, data=REQUEST)
        self.assertIn(rc, (1, 2))
        self.assertOneStrictLine(out)
        self.assertPlain(err)

    def unreadable_native(self, **kw):
        self.good_native()
        self.assertEqual(self.run_cmd(NATIVE, **kw), (2, b"", shown(USAGE)))
        rc, out, err = self.run_cmd(NATIVE, data=b"")
        self.assertEqual((rc, err, self.assertOneStrictLine(out)["status"]), (2, b"", "UNAVAILABLE"))

    @posix
    def test_c_native_stdin_closed(self):
        self.unreadable_native(close=(0,))

    @posix
    def test_c2_native_stdin_open_for_writing_only(self):
        fd = os.open(os.path.join(self.home, "w"), os.O_WRONLY | os.O_CREAT, 0o600)
        try:
            self.unreadable_native(stdin=fd)
        finally:
            os.close(fd)

    def undelivered(self, args, good_rc, data=None):
        rc, out, err = self.run_cmd(args, data=data)
        self.assertIn(rc, good_rc)
        self.assertTrue(out)
        rc, _, err = self.run_cmd(args, close=(1,), data=data)
        self.assertPlain(err)
        self.assertEqual(rc, 2)
        self.assertIn(b"cannot write", err)
        read, write = os.pipe()
        os.close(read)
        try:
            rc, _, err = self.run_cmd(args, stdout=write, data=data)
        finally:
            os.close(write)
        self.assertPlain(err)
        self.assertEqual(rc, 2)
        self.assertIn(b"cannot write", err)

    @posix
    def test_e_receipt_stdout_closed_or_broken(self):
        self.undelivered(RECEIPT + [self.good], (0,))

    @posix
    def test_e2_session_stdout_closed_or_broken(self):
        self.undelivered(SESSION + [str(SAMPLE), "--record", str(FIXTURE)], (0, 2))

    @posix
    def test_e3_native_stdout_closed_or_broken(self):
        self.undelivered(NATIVE, (1, 2), data=REQUEST)

    def unhelped(self, args):
        rc, out, err = self.run_cmd(args)
        self.assertEqual(rc, 0)
        self.assertIn(b"usage", out)
        rc, _, err = self.run_cmd(args, close=(1,))
        self.assertNotIn(b"Traceback", err)
        self.assertEqual(rc, 2)
        self.assertIn(b"cannot write", err)
        readonly = os.open(os.path.join(self.home, "ro"), os.O_RDONLY | os.O_CREAT, 0o600)
        read, write = os.pipe()
        os.close(read)
        try:
            for fd in (write, readonly):
                rc, _, err = self.run_cmd(args, stdout=fd)
                self.assertPlain(err)
                self.assertEqual(rc, 2)
                self.assertIn(b"cannot write", err)
        finally:
            os.close(write)
            os.close(readonly)

    @posix
    def test_g_package_help_stdout_closed_broken_or_readonly(self):
        self.unhelped(["-m", "telos_receipt", "--help"])

    @posix
    def test_g2_receipt_help_stdout_closed_broken_or_readonly(self):
        self.unhelped(RECEIPT + ["--help"])

    @posix
    def test_g3_native_help_stdout_closed_broken_or_readonly(self):
        self.unhelped(NATIVE + ["--help"])

    @posix
    def test_e5_receipt_no_match_undelivered_is_not_exit_1(self):
        changed = json.loads(Path(self.good).read_text(encoding="utf-8"))
        changed["payload"]["v"] = 2
        self.undelivered(RECEIPT + [self.write("changed.json", json.dumps(changed))], (1,))
        readonly = os.open(os.path.join(self.home, "ro"), os.O_RDONLY | os.O_CREAT, 0o600)
        try:
            rc, _, err = self.run_cmd(RECEIPT + [os.path.join(self.home, "changed.json")], stdout=readonly)
        finally:
            os.close(readonly)
        self.assertPlain(err)
        self.assertEqual(rc, 2)

    def misused(self, args, fd=None, close=None):
        rc, out, err = self.run_cmd(args, stdout=fd, close=close)
        self.assertNotIn(b"Traceback", err)
        self.assertNotIn(b"Exception ignored", err)
        self.assertEqual((rc, out), (2, b""))
        return err

    def usage_errors(self):
        return (["-m", "telos_receipt", "bogus"], RECEIPT, ["-m", "telos_receipt", "--nope"])

    def test_h_usage_error_exits_2(self):
        self.good_receipt()
        for args in self.usage_errors():
            self.assertIn(b"usage:", self.misused(args))

    @posix
    def test_h2_usage_error_exits_2_when_stdout_fails(self):
        self.good_receipt()
        readonly = os.open(os.path.join(self.home, "ro"), os.O_RDONLY | os.O_CREAT, 0o600)
        read, write = os.pipe()
        os.close(read)
        try:
            for args in self.usage_errors():
                self.misused(args, close=(1,))
                self.misused(args, fd=write)
                self.misused(args, fd=readonly)
        finally:
            os.close(write)
            os.close(readonly)

    @posix
    def test_e4_receipt_stdout_open_for_reading_only(self):
        self.good_receipt()
        readonly = os.open(os.path.join(self.home, "ro"), os.O_RDONLY | os.O_CREAT, 0o600)
        try:
            rc, _, err = self.run_cmd(RECEIPT + [self.good], stdout=readonly)
        finally:
            os.close(readonly)
        self.assertPlain(err)
        self.assertEqual(rc, 2)
        self.assertIn(b"cannot write", err)

    def unheard(self, args, data=None):
        rc, out, err = self.run_cmd(args, data=data)
        self.assertEqual(rc, 2)
        self.assertTrue(err)
        rc, out, err = self.run_cmd(args, close=(2,), data=data)
        self.assertEqual(rc, 2)

    @posix
    def test_f_receipt_stderr_closed(self):
        self.good_receipt()
        self.unheard(RECEIPT + [os.path.join(self.home, "missing.json")])

    @posix
    def test_f2_session_stderr_closed(self):
        self.good_session()
        self.unheard(SESSION + [os.path.join(self.home, "missing.txt")])

    @posix
    def test_f3_native_stderr_closed(self):
        self.good_native()
        self.unheard(NATIVE, data=b'{"a":1,"a":2}')

    @posix
    def test_n_native_silent_nonblocking_pipe(self):
        read, write = os.pipe()
        os.set_blocking(read, False)
        try:
            self.unreadable_native(stdin=read)
        finally:
            os.close(read)
            os.close(write)

    def failing_streams(self):
        readonly = os.open(os.path.join(self.home, "ro"), os.O_RDONLY | os.O_CREAT, 0o600)
        self.addCleanup(os.close, readonly)
        read, write = os.pipe()
        os.close(read)
        self.addCleanup(os.close, write)
        return (("closed", None), ("broken", write), ("read-only", readonly))

    @posix
    def test_u_usage_error_exits_2_when_stderr_fails(self):
        streams = self.failing_streams()
        for args in self.usage_errors():
            for unbuffered in (False, True):
                rc, out, err = self.run_cmd(args, unbuffered=unbuffered)
                self.assertEqual((rc, out), (2, b""))
                self.assertIn(b"usage:", err)
            for name, fd in streams:
                for unbuffered in (False, True):
                    with self.subTest(args=args, stderr=name, unbuffered=unbuffered):
                        rc, out, _ = self.run_cmd(args, close=(2,) if fd is None else None, stderr=fd,
                                                  unbuffered=unbuffered)
                        self.assertNotIn(b"Traceback", out)
                        self.assertNotIn(b"Exception ignored", out)
                        self.assertEqual(rc, 2)

    @posix
    def test_u2_usage_error_exits_2_when_stderr_closed_and_stdout_fails(self):
        streams = self.failing_streams()
        for args in self.usage_errors():
            rc, out, err = self.run_cmd(args, close=(2,))
            self.assertEqual(rc, 2)
            self.assertIn(b"usage:", out)
            for name, fd in streams[1:]:
                for unbuffered in (False, True):
                    with self.subTest(args=args, stdout=name, unbuffered=unbuffered):
                        rc, _, _ = self.run_cmd(args, close=(2,), stdout=fd, unbuffered=unbuffered)
                        self.assertEqual(rc, 2)

    @posix
    def test_u3_usage_error_exits_2_where_argparse_lets_a_failed_write_raise(self):
        streams = self.failing_streams()
        for args in self.usage_errors():
            for unbuffered in (False, True):
                whole = self.run_cmd(args, unbuffered=unbuffered)
                self.assertIn(b"usage:", whole[2])
                self.assertEqual(self.run_cmd(["-c", RAISING, *args[2:]], unbuffered=unbuffered), whole)
                for name, fd in streams:
                    with self.subTest(args=args, stderr=name, unbuffered=unbuffered):
                        rc, out, _ = self.run_cmd(["-c", RAISING, *args[2:]], close=(2,) if fd is None else None,
                                                  stderr=fd, unbuffered=unbuffered)
                        self.assertEqual((rc, b"usage:" in out), (2, fd is None))

    @posix
    def test_k_help_exits_2_with_one_line_when_stdout_fails(self):
        streams = self.failing_streams()
        for args in (["-m", "telos_receipt", "--help"], RECEIPT + ["--help"], SESSION + ["--help"], NATIVE + ["--help"]):
            for unbuffered in (False, True):
                rc, out, err = self.run_cmd(args, unbuffered=unbuffered)
                self.assertEqual((rc, err), (0, b""))
                self.assertIn(b"usage", out)
            for name, fd in streams:
                for unbuffered in (False, True):
                    with self.subTest(args=args, stdout=name, unbuffered=unbuffered):
                        rc, _, err = self.run_cmd(args, close=(1,) if fd is None else None, stdout=fd,
                                                  unbuffered=unbuffered)
                        self.assertPlain(err)
                        self.assertEqual(rc, 2)
                        self.assertIn(b"cannot write", err)

    @posix
    def test_n2_native_partly_arrived_request_answers_as_empty_input(self):
        request = (ROOT / "tests" / "native-request.json").read_bytes()
        empty = self.run_cmd(NATIVE, data=b"")
        whole = self.run_cmd(NATIVE, data=request)
        self.assertEqual((empty[0], self.assertOneStrictLine(empty[1])["status"], empty[2]), (2, "UNAVAILABLE", b""))
        self.assertNotEqual(self.assertOneStrictLine(whole[1])["problems"], strict(empty[1])["problems"])
        for sent, answer in ((request[:1], empty), (request[:len(request) // 2], empty), (request[:-2], empty),
                             (request, whole)):
            read, write = os.pipe()
            os.set_blocking(read, False)
            try:
                os.write(write, sent)
                with self.subTest(sent=len(sent)):
                    self.assertEqual(self.run_cmd(NATIVE, stdin=read), answer)
            finally:
                os.close(read)
                os.close(write)

    def test_t_help_and_usage_errors_are_what_plain_argparse_prints(self):
        for args in (["--help"], ["-h"], ["verify-receipt", "--help"], ["verify-session", "--help"], [], ["bogus"],
                     ["verify-receipt"], ["verify-session", "a", "--record"]):
            for color in ({}, {"FORCE_COLOR": "1"}):
                with self.subTest(args=args, color=color):
                    plain = self.run_cmd(["-c", PLAIN, *args], extra=color)
                    self.assertIn(b"usage", plain[1] + plain[2])
                    self.assertEqual(plain[0], 0 if args[-1:] in (["--help"], ["-h"]) else 2)
                    if color and sys.version_info >= (3, 14):
                        self.assertIn(b"\x1b[", plain[1] + plain[2])
                    self.assertEqual(self.run_cmd(["-m", "telos_receipt", *args], extra=color), plain)

    def test_t2_native_help_is_its_usage_text(self):
        for flag in ("-h", "--help"):
            self.assertEqual(self.run_cmd(NATIVE + [flag]), (0, shown(USAGE), b""))

    def test_t3_main_inside_python_still_raises_for_help_and_usage_errors(self):
        code = ("import sys\nfrom telos_receipt.__main__ import main\ntry:\n    main(sys.argv[1:])\n"
                "except SystemExit as stop:\n    sys.exit(40 + stop.code)\n")
        for args, rc in ((["--help"], 40), (["verify-receipt", "-h"], 40), (["bogus"], 42)):
            self.assertEqual(self.run_cmd(["-c", code, *args])[0], rc)

    def test_t4_main_inside_python_writes_to_a_stream_without_a_buffer(self):
        code = ("import contextlib, io, sys\nfrom telos_receipt.__main__ import main\nheld = io.StringIO()\n"
                "with contextlib.redirect_stdout(held):\n    rc = main(sys.argv[1:])\n"
                "sys.exit(40 + rc if held.getvalue().endswith('}\\n') else 1)\n")
        self.assertEqual(self.run_cmd(["-c", code, "verify-receipt", self.good]), (40, b"", b""))
        both = code.replace("with contextlib.redirect_stdout(held):", "sys.stdout = sys.__stdout__ = held\nif True:")
        self.assertNotEqual(both, code)
        self.assertEqual(self.run_cmd(["-c", both, "verify-receipt", self.good]), (40, b"", b""))

    def test_t5_writer_keeps_the_order_of_a_stream_the_caller_made(self):
        code = ("import io, sys\nfrom telos_receipt.native import _write\n%s"
                "sys.stdout.write('first ')\nassert _write('stdout', 'second ')\nsys.stdout.write('third')\nsys.stdout.flush()\n")
        made = "sys.stdout = io.TextIOWrapper(io.FileIO(1, 'w', closefd=False), encoding='utf-8')\n"
        for stream in ("", made):
            for unbuffered in (False, True):
                with self.subTest(made=bool(stream), unbuffered=unbuffered):
                    self.assertEqual(self.run_cmd(["-c", code % stream], unbuffered=unbuffered),
                                     (0, b"first second third", b""))

    def test_t6_main_inside_python_writes_to_a_raw_stream_without_a_descriptor(self):
        code = ("import io, sys\nfrom telos_receipt.__main__ import main\nheld = []\nclass Raw(io.RawIOBase):\n"
                "    def writable(self):\n        return True\n    def write(self, data):\n"
                "        held.append(bytes(data))\n        return len(data)\n"
                "mine = sys.stdout = io.TextIOWrapper(Raw(), encoding='utf-8', newline='\\n', write_through=True)\n"
                "rc = main(sys.argv[1:])\nassert sys.stdout is mine\n"
                "sys.__stdout__.write(b''.join(held).decode())\nsys.exit(40 + rc)\n")
        for unbuffered in (False, True):
            with self.subTest(unbuffered=unbuffered):
                rc, out, err = self.run_cmd(RECEIPT + [self.good], unbuffered=unbuffered)
                self.assertEqual((rc, self.assertOneStrictLine(out)["match"], err), (0, True, b""))
                self.assertEqual(self.run_cmd(["-c", code, "verify-receipt", self.good], unbuffered=unbuffered), (40, out, b""))

    def test_t7_failed_stream_is_none_after_main_and_a_working_one_is_kept(self):
        code = ("import os, sys\nfrom telos_receipt.__main__ import main\nread, write = os.pipe()\nif sys.argv[1] == 'broken':\n"
                "    os.close(read)\nmine = sys.stdout = open(write, 'w')\nmine.write('waiting')\ntry:\n    main(['bogus'])\n"
                "except SystemExit as stop:\n    kept = {None: 1, mine: 2}[sys.stdout]\n    os._exit(40 + 10 * kept + stop.code)\n")
        for state, rc in (("working", 62), ("broken", 52)):
            with self.subTest(state=state):
                self.assertEqual(self.run_cmd(["-c", code, state])[0], rc)

    def test_y_unbuffered_output_is_the_same_bytes(self):
        empty = os.path.join(self.home, "empty")
        os.mkdir(empty)
        for encoding in ("utf-8", "cp037"):
            for args, data in ((RECEIPT + [self.good], None), (RECEIPT + [os.path.join(self.home, "missing")], None),
                               (SESSION + [str(SAMPLE), "--record", empty], None), (NATIVE, REQUEST),
                               (NATIVE, b'{"a":1,"a":2}'), (["-m", "telos_receipt", "--help"], None)):
                with self.subTest(args=args, encoding=encoding):
                    extra = {"PYTHONIOENCODING": encoding}
                    buffered = self.run_cmd(args, data=data, extra=extra)
                    self.assertTrue(buffered[1] + buffered[2])
                    self.assertEqual(self.run_cmd(args, data=data, extra=extra, unbuffered=True), buffered)

    def test_y3_unbuffered_output_keeps_the_error_handler_of_the_stream(self):
        code = "import sys\nfrom telos_receipt.native import _write\nsys.exit(40 + _write('stdout', 'caf\\u00e9'))\n"
        for unbuffered in (False, True):
            self.assertEqual(self.run_cmd(["-c", code], extra={"PYTHONIOENCODING": "ascii:xmlcharrefreplace"},
                                          unbuffered=unbuffered), (41, b"caf&#233;", b""))

    def test_y2_main_called_twice_unbuffered_writes_both_answers(self):
        code = "import sys\nfrom telos_receipt.__main__ import main\nsys.exit(40 + main(sys.argv[1:]) + main(sys.argv[1:]))\n"
        once = self.run_cmd(RECEIPT + [self.good])
        self.assertEqual((once[0], once[2]), (0, b""))
        for unbuffered in (False, True):
            self.assertEqual(self.run_cmd(["-c", code, "verify-receipt", self.good], unbuffered=unbuffered),
                             (40, once[1] * 2, b""))

    def test_x_session_command_before_python_311_names_the_version(self):
        code = ("import runpy, sys\nsys.version_info = (3, 10, 0, 'final', 0)\nsys.argv = ['x', 'verify-session', sys.argv[1]]\n"
                "runpy.run_module('telos_receipt', run_name='__main__')\n")
        rc, out, err = self.run_cmd(["-c", code, str(SAMPLE)])
        self.assertEqual((rc, out.splitlines()[0], err), (2, b"UNAVAILABLE: USAGE OR PYTHON VERSION", b""))

    @posix
    def test_w_answer_lost_in_a_full_nonblocking_pipe_exits_2(self):
        changed = json.loads(Path(self.good).read_text(encoding="utf-8"))
        changed["payload"]["v"] = 2
        commands = ((RECEIPT + [self.good], None), (RECEIPT + [self.write("changed.json", json.dumps(changed))], None),
                    (SESSION + [str(SAMPLE)], None), (NATIVE, REQUEST), (NATIVE + ["--help"], None),
                    (["-m", "telos_receipt", "--help"], None), (RECEIPT + ["--help"], None), (SESSION + ["-h"], None))
        read, write = os.pipe()
        self.addCleanup(os.close, read)
        self.addCleanup(os.close, write)
        os.set_blocking(write, False)
        for unbuffered in (False, True):
            for args, data in commands:
                with self.subTest(args=args, unbuffered=unbuffered):
                    rc, out, err = self.run_cmd(args, data=data, unbuffered=unbuffered)
                    self.assertEqual(self.run_cmd(args, data=data, unbuffered=unbuffered, stdout=write), (rc, b"", err))
                    self.assertEqual(os.read(read, 65536), out)
                    for size in (65536, 1):
                        try:
                            while True:
                                os.write(write, b"x" * size)
                        except BlockingIOError:
                            pass
                    lost = self.run_cmd(args, data=data, unbuffered=unbuffered, stdout=write)
                    os.set_blocking(read, False)
                    try:
                        while os.read(read, 65536).strip(b"x") == b"":
                            pass
                        self.fail("the pipe took part of an answer")
                    except BlockingIOError:
                        pass
                    self.assertEqual(lost, (2, b"", b"cannot write the result\n"))

    def long_answer(self, size=20000):
        path = self.receipt_hash("long%d.json" % size, json.dumps("h" * size))
        rc, out, err = self.run_cmd(RECEIPT + [path])
        self.assertEqual((rc, err), (1, b""))
        self.assertGreater(len(out), size)
        return RECEIPT + [path], out

    def assertCutOff(self, result, got, whole, started=True):
        self.assertEqual(result, (2, b"", b"cannot write the result\n"))
        self.assertTrue(got or not started)
        self.assertLess(len(got), len(whole))
        self.assertTrue(whole.startswith(got))

    @posix
    def test_w2_answer_cut_off_by_a_nearly_full_pipe_exits_2(self):
        args, whole = self.long_answer()
        longest, most = self.long_answer(200000)
        rc, line, err = self.run_cmd(RECEIPT + [self.good])
        self.assertEqual((rc, err), (0, b""))
        read, write = os.pipe()
        self.addCleanup(os.close, read)
        self.addCleanup(os.close, write)
        os.set_blocking(write, False)
        os.set_blocking(read, False)
        def drained():
            got = b""
            try:
                while True:
                    got += os.read(read, 65536)
            except BlockingIOError:
                return got.lstrip(b"x")
        for args, whole, code, room, unbuffered in ((longest, most, None, 8192, False), (longest, most, None, 8192, True),
                                                    (args, whole, 1, 8192, False), (args, whole, 1, 8192, True),
                                                    (RECEIPT + [self.good], line, 0, 40, False),
                                                    (RECEIPT + [self.good], line, 0, 40, True)):
            with self.subTest(answer=len(whole), room=room, unbuffered=unbuffered):
                if code is not None:
                    self.assertEqual(self.run_cmd(args, stdout=write, unbuffered=unbuffered), (code, b"", b""))
                    self.assertEqual(drained(), whole)
                for size in (65536, 1):
                    try:
                        while True:
                            os.write(write, b"x" * size)
                    except BlockingIOError:
                        pass
                os.read(read, room)
                result = self.run_cmd(args, stdout=write, unbuffered=unbuffered)
                self.assertCutOff(result, drained(), whole, room == 8192 or sys.platform == "darwin")

    @posix
    def test_w3_answer_cut_off_by_a_file_size_limit_exits_2(self):
        args, whole = self.long_answer()
        path = os.path.join(self.home, "out")
        for unbuffered in (False, True):
            for largest in (100, 9000, len(whole)):
                with self.subTest(unbuffered=unbuffered, largest=largest):
                    with open(path, "wb") as out:
                        result = self.run_cmd(args, stdout=out, unbuffered=unbuffered, largest=largest,
                                              extra={"PYTHONDONTWRITEBYTECODE": "1"})
                    got = Path(path).read_bytes()
                    if largest == len(whole):
                        self.assertEqual((result, got), ((1, b"", b""), whole))
                    else:
                        self.assertCutOff(result, got, whole)

    @posix
    def test_v_folder_as_a_standard_stream_exits_1_without_a_result_line(self):
        folder = os.open(self.home, os.O_RDONLY)
        self.addCleanup(os.close, folder)
        for args in (RECEIPT + [self.good], SESSION + [str(SAMPLE)], NATIVE + ["--help"]):
            self.assertTrue(self.run_cmd(args)[1])
            for name in ("stdin", "stdout", "stderr"):
                with self.subTest(args=args, folder=name):
                    rc, out, err = self.run_cmd(args, **{name: folder})
                    self.assertEqual((rc, out), (1, b""))
                    self.assertEqual(b"Fatal Python error: init_sys_streams" in err, name != "stderr")


if __name__ == "__main__":
    unittest.main()
