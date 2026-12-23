import sys
from xml.etree import ElementTree


def passed(path):
    return sum(not {child.tag for child in case} & {"failure", "error", "skipped"}
               for case in ElementTree.parse(path).iter("testcase"))


def floor(version):
    return 500 if version >= (3, 11) else 300


if __name__ == "__main__":
    count, least = passed(sys.argv[1]), floor(sys.version_info)
    print("%d tests passed, at least %d needed" % (count, least))
    sys.exit(count < least)
