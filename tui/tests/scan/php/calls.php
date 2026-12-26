<?php
// Weak values that get to a call through a name, and values that only look weak.

function fetch_open($curl) {
    $check = false;
    curl_setopt($curl, CURLOPT_SSL_VERIFYPEER, $check); // scan: certificate-check-off
}

function fetch_open_options($curl) {
    curl_setopt_array($curl, [CURLOPT_SSL_VERIFYHOST => 0]); // scan: certificate-check-off
}

function fetch_closed($curl) {
    $check = true;
    curl_setopt($curl, CURLOPT_SSL_VERIFYPEER, $check);
}

function seal($data, $key) {
    $method = 'des-ecb';
    return openssl_encrypt($data, $method, $key); // scan: weak-cipher
}

function digest($value) {
    $password = $value . 'salt';
    return hash('sha256', $password); // scan: weak-password-hash
}

function digest_well($password) {
    return hash_hmac('sha256', $password, 'pepper');
}
