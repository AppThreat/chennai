<?php

function mirror() {
    $url = $_GET['url'];
    $handle = curl_init($url); // scan: ssrf
    return curl_exec($handle);
}

function mirror_option($handle) {
    $url = $_GET['url'];
    curl_setopt($handle, CURLOPT_URL, $url); // scan: ssrf
    return curl_exec($handle);
}

function wait($handle) {
    curl_setopt($handle, CURLOPT_TIMEOUT, $_GET['seconds']);
}

function login($collection) {
    return $collection->findOne(['name' => $_POST['name']]); // scan: nosql-injection
}

function leave() {
    header("Location: " . $_GET['to']); // scan: open-redirect
}

function next_page() {
    header("Location: /shop.php?page=" . $_GET['page']);
}
