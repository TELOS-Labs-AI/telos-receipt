import sys
from xml.etree import ElementTree


def passed(path):
    return sum(not {child.tag for child in case} & {"failure", "error", "skipped"}
               for case in ElementTree.parse(path).iter("testcase"))


if __name__ == "__main__":
    count, least = passed(sys.argv[1]), int(sys.argv[2])
    print("%d tests passed, at least %d needed" % (count, least))
    sys.exit(count < least)
