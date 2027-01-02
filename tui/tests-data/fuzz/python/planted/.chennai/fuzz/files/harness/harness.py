# Gives an input to parse_files, and prints the files that it finds.
from pkgdb.reader import parse_files


def fuzz(data, path):
    for file in parse_files(data.decode()):
        print(f"record {file}")
    print("ok")
