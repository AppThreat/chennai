import logging

log = logging.getLogger("audit")


def write(line):
    log.info(line)
