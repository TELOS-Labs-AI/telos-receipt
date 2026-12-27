import sys
from collections import Counter
from xml.etree import ElementTree

NEEDED = {"test_cross_verifier": 110, "test_installed_copy": 3, "test_line_endings": 2, "test_workflow": 85}


def counted(path):
    good, other, seen, doubled = Counter(), Counter(), set(), 0
    for case in ElementTree.parse(path).iter("testcase"):
        fault = {child.tag for child in case} & {"failure", "error", "skipped"}
        row = case.get("classname", ""), case.get("name", "")
        doubled += row in seen
        if fault or row not in seen:
            (other if fault else good)[row[0].split(".")[-1]] += 1
        seen.add(row)
    return good, other, doubled


def floor(version):
    return 680 if version >= (3, 11) else 510


if __name__ == "__main__":
    (files, other, doubled), least = counted(sys.argv[1]), floor(sys.version_info)
    count = sum(files.values())
    print("%d tests passed, at least %d needed" % (count, least))
    for name, needed in NEEDED.items():
        print("%s: %d passed, at least %d needed" % (name, files[name], needed))
        if other[name]:
            print("%s: %d did not pass" % (name, other[name]))
    print("%d rows stand twice" % doubled)
    sys.exit(count < least or doubled > 0 or any(files[name] < needed or other[name] for name, needed in NEEDED.items()))
