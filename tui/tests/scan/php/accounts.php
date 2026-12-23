<?php

function store($password) {
    return md5($password); // scan: weak-password-hash
}

function store_slowly($password) {
    return password_hash($password, PASSWORD_ARGON2ID);
}

function checksum($body) {
    return md5($body);
}

function reset_token() {
    $token = uniqid(); // scan: predictable-secret
    return $token;
}

function reset_token_strong() {
    $token = bin2hex(random_bytes(16));
    return $token;
}

function balance($curl) {
    curl_setopt($curl, CURLOPT_SSL_VERIFYPEER, false); // scan: certificate-check-off
    return curl_exec($curl);
}

function balance_checked($curl) {
    curl_setopt($curl, CURLOPT_SSL_VERIFYPEER, true);
    return curl_exec($curl);
}
