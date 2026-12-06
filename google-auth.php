<?php
declare(strict_types=1);
require __DIR__.'/config.php';
header('Content-Type: application/json; charset=utf-8');
function reply(bool $ok,string $message,int $status=200): never {http_response_code($status);echo json_encode(['success'=>$ok,'message'=>$message]);exit;}
if ($_SERVER['REQUEST_METHOD']!=='POST') reply(false,'Method not allowed',405);
if (!hash_equals($_SESSION['csrf_token'],$_SERVER['HTTP_X_CSRF_TOKEN']??'')) reply(false,'Invalid security token. Refresh the page.',403);
if (!empty($_SESSION['user_id'])) reply(true,'Already signed in');
$raw=file_get_contents('php://input',false,null,0,20001);
if(strlen($raw)>20000) reply(false,'Request too large',413);
$data=json_decode($raw,true);$token=$data['credential']??null;
if(!is_string($token)||$token===''||strlen($token)>16000) reply(false,'Invalid credential',400);
if(!is_file(__DIR__.'/vendor/autoload.php')) reply(false,'Install Composer dependencies first.',500);
require __DIR__.'/vendor/autoload.php';
try {
 $client=new Google\Client(['client_id'=>GOOGLE_CLIENT_ID]);
 $p=$client->verifyIdToken($token);
 if(!$p||!in_array($p['iss']??'',['accounts.google.com','https://accounts.google.com'],true)||($p['aud']??null)!==GOOGLE_CLIENT_ID) reply(false,'Google token verification failed',401);
 if(empty($_SESSION['google_nonce'])||!is_string($p['nonce']??null)||!hash_equals($_SESSION['google_nonce'],$p['nonce'])) reply(false,'Invalid login nonce. Refresh the page.',401);
 $id=$p['sub']??'';$email=$p['email']??'';$name=$p['name']??'Google User';$picture=$p['picture']??null;
 if(!is_string($id)||$id===''||!filter_var($email,FILTER_VALIDATE_EMAIL)||!filter_var($p['email_verified']??false,FILTER_VALIDATE_BOOLEAN)) reply(false,'Verified Google account required',401);
 if(!is_string($picture)||!filter_var($picture,FILTER_VALIDATE_URL)||parse_url($picture,PHP_URL_SCHEME)!=='https') $picture=null;
 $db=db();$db->beginTransaction();
 $s=$db->prepare('SELECT id,status FROM users WHERE google_id=? FOR UPDATE');$s->execute([$id]);$user=$s->fetch();
 if($user){if((int)$user['status']!==1){$db->rollBack();reply(false,'Account disabled',403);} $s=$db->prepare('UPDATE users SET name=?,email=?,profile_image=?,email_verified=1,last_login=NOW() WHERE id=?');$s->execute([$name,$email,$picture,$user['id']]);$uid=$user['id'];}
 else {$s=$db->prepare('SELECT id FROM users WHERE email=?');$s->execute([$email]);if($s->fetch()){$db->rollBack();reply(false,'Email already linked to another account',409);} $s=$db->prepare('INSERT INTO users (google_id,name,email,profile_image,email_verified,status,last_login) VALUES (?,?,?,?,1,1,NOW())');$s->execute([$id,$name,$email,$picture]);$uid=$db->lastInsertId();}
 $db->commit();session_regenerate_id(true);$_SESSION['user_id']=(int)$uid;$_SESSION['csrf_token']=bin2hex(random_bytes(32));unset($_SESSION['google_nonce']);reply(true,'Login successful');
} catch(Throwable $ex){if(isset($db)&&$db->inTransaction())$db->rollBack();error_log('Google login: '.$ex->getMessage());reply(false,'Unable to sign in. Check PHP error log and database configuration.',500);}
