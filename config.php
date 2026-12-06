<?php
declare(strict_types=1);
ini_set('display_errors','0');
ini_set('session.use_strict_mode','1');
ini_set('session.use_only_cookies','1');
session_name('google_login_test');
session_set_cookie_params(['path'=>'/','httponly'=>true,'secure'=>!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off','samesite'=>'Lax']);
session_start();
header('Cache-Control: no-store');
header('X-Content-Type-Options: nosniff');
header('Referrer-Policy: strict-origin-when-cross-origin');
define('GOOGLE_CLIENT_ID','977608684824-tt3cndg902o6t67b4iqppo287cei6qom.apps.googleusercontent.com');
$dbHost='localhost'; $dbName='google_login_test'; $dbUser='root'; $dbPass='';
function db(): PDO {
    global $dbHost,$dbName,$dbUser,$dbPass;
    static $pdo;
    return $pdo ??= new PDO("mysql:host=$dbHost;dbname=$dbName;charset=utf8mb4",$dbUser,$dbPass,[PDO::ATTR_ERRMODE=>PDO::ERRMODE_EXCEPTION,PDO::ATTR_DEFAULT_FETCH_MODE=>PDO::FETCH_ASSOC,PDO::ATTR_EMULATE_PREPARES=>false]);
}
function e($v): string {return htmlspecialchars((string)$v,ENT_QUOTES|ENT_SUBSTITUTE,'UTF-8');}
$_SESSION['csrf_token'] ??= bin2hex(random_bytes(32));
