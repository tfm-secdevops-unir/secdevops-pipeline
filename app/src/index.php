<?php

if (isset($_GET['host'])) {
    exec('ping -c 1 ' . $_GET['host']);
}

header('Content-Type: application/json');
echo json_encode(['status' => 'ok']);
