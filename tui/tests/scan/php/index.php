<?php

function ping() {
    $host = $_GET['host'];
    system("ping -c 1 " . $host); // scan: command-injection
}

function ping_quoted() {
    $host = escapeshellarg($_GET['host']);
    system("ping -c 1 " . $host);
}

function user($connection) {
    $name = $_POST['name'];
    return mysqli_query($connection, "SELECT * FROM users WHERE name = '" . $name . "'"); // scan: sql-injection
}

function page() {
    $page = $_GET['page'];
    include("pages/" . $page); // scan: file-inclusion
}

function read() {
    $name = $_GET['name'];
    return file_get_contents("/srv/files/" . $name); // scan: path-traversal
}

function remove_upload() {
    $_FILES['f']['tmp_name'] = $_GET['p'];
    unlink($_FILES['f']['tmp_name']); // scan: path-traversal
}

// The path of an upload is one that PHP makes.
function keep_upload() {
    $type = $_FILES['f']['type'];
    move_uploaded_file($_FILES['f']['tmp_name'], "/srv/files/" . md5($type));
}

function read_base() {
    $name = basename($_GET['name']);
    return file_get_contents("/srv/files/" . $name);
}

function load() {
    $data = $_COOKIE['cart'];
    return unserialize($data); // scan: unsafe-deserialization
}

function hello() {
    $name = $_GET['name'];
    echo "<h1>Hello " . $name . "</h1>"; // scan: cross-site-scripting
}

function hello_escaped() {
    $name = htmlspecialchars($_GET['name']);
    echo "<h1>Hello " . $name . "</h1>";
}
