<?php
require __DIR__.'/config.php';
if($_SERVER['REQUEST_METHOD']!=='POST'){http_response_code(405);exit;}
$t=$_POST['csrf_token']??'';if(!is_string($t)||!hash_equals($_SESSION['csrf_token'],$t)){http_response_code(403);exit('Invalid security token');}
$_SESSION=[];$p=session_get_cookie_params();setcookie(session_name(),'', ['expires'=>time()-3600,'path'=>$p['path'],'domain'=>$p['domain'],'secure'=>$p['secure'],'httponly'=>true,'samesite'=>'Lax']);session_destroy();header('Location: index.php');exit;
