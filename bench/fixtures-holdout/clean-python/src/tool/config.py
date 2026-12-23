import argparse
import json
import sys
from pathlib import Path


def load(path):
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    return {key: str(value) for key, value in data.items()}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("config")
    arguments = parser.parse_args()
    for key, value in sorted(load(arguments.config).items()):
        sys.stdout.write(f"{key}={value}\n")


if __name__ == "__main__":
    main()
