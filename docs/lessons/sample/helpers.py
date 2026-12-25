import subprocess


def ping(host):
    command = "ping -c 1 " + host
    return subprocess.check_output(command, shell=True)


def print_page(page):
    return subprocess.check_output("print-page %d" % page, shell=True)
