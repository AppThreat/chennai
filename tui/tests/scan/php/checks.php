<?php

const TOOLS = ['uptime' => 'uptime', 'disk' => 'df -h'];

function address() {
    $octet = explode('.', $_GET['ip']);
    if (is_numeric($octet[0]) && is_numeric($octet[1]) && is_numeric($octet[2]) && is_numeric($octet[3]) && sizeof($octet) == 4) {
        $target = $octet[0] . '.' . $octet[1] . '.' . $octet[2] . '.' . $octet[3];
        system("ping -c 1 " . $target);
    }
}

function address_partly() {
    $octet = explode('.', $_GET['ip']);
    if (is_numeric($octet[0])) {
        $target = $octet[0] . '.' . $octet[1];
        system("ping -c 1 " . $target); // scan: command-injection
    }
}

function either_address() {
    $host = $_GET['host'];
    if (is_numeric($host) || strlen($host) < 64) {
        system("ping -c 1 " . $host); // scan: command-injection
    }
}

function tool() {
    system(TOOLS[$_GET['tool']]);
}

function number_only($value) {
    if (!ctype_digit($value)) {
        die('no');
    }
    return $value;
}

function logged_number($value) {
    if (!ctype_digit($value)) {
        error_log('not a number');
    }
    return $value;
}

function wait_for() {
    system("sleep " . number_only($_GET['seconds']));
}

function wait_logged() {
    system("sleep " . logged_number($_GET['seconds'])); // scan: command-injection
}
