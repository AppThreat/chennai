"""Checks that the handlers in checks.py call."""
import logging
from urllib.parse import urljoin, urlparse

from flask import request

PAGES = {"home": "/home", "orders": "/orders"}
BLOCKED = ["http://evil.example"]


def is_local_address(target):
    own = urlparse(request.host_url)
    other = urlparse(urljoin(request.host_url, target))
    return own.netloc == other.netloc


def local_address(name):
    target = request.values.get(name)
    if target and is_local_address(target):
        return target
    return "/home"


def logged_address(name):
    target = request.values.get(name)
    if target not in PAGES:
        logging.warning("an unknown page: %s", target)
    return target


def unblocked_address(name):
    target = request.values.get(name)
    if target in BLOCKED:
        return "/home"
    return target

