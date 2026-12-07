<?php
declare(strict_types=1);
header('Cache-Control: no-store, private');
header('X-Robots-Tag: noindex');
header('Referrer-Policy: no-referrer');
session_name('__Host-risvex-app');
session_set_cookie_params(['lifetime'=>0,'path'=>'/','secure'=>true,'httponly'=>true,'samesite'=>'Lax']);
ini_set('session.use_strict_mode','1');
session_start();
function central(string $path,array $body): ?array {
    $ch=curl_init('https://risvex.io/api/app-access/'.$path);
    curl_setopt_array($ch,[CURLOPT_POST=>true,CURLOPT_POSTFIELDS=>json_encode($body),CURLOPT_HTTPHEADER=>['Content-Type: application/json'],CURLOPT_RETURNTRANSFER=>true,CURLOPT_CONNECTTIMEOUT=>5,CURLOPT_TIMEOUT=>15,CURLOPT_FOLLOWLOCATION=>false,CURLOPT_SSL_VERIFYPEER=>true,CURLOPT_SSL_VERIFYHOST=>2]);
    $raw=curl_exec($ch);$status=curl_getinfo($ch,CURLINFO_HTTP_CODE);curl_close($ch);
    if($status===401)return ['ok'=>false];
    if($status!==200||!is_string($raw))return null;
    $data=json_decode($raw,true);return is_array($data)?$data:null;
}
function unavailable(): never {http_response_code(503);echo '<!doctype html><html lang="en"><meta name="viewport" content="width=device-width,initial-scale=1"><title>RISVEX</title><p>We could not confirm your session. Please try again shortly.</p><a href="/">Try again</a></html>';exit;}
if($_SERVER['REQUEST_METHOD']==='POST'){
    $state=$_POST['state']??'';$code=$_POST['code']??'';
    if(!is_string($state)||!is_string($code)||!isset($_SESSION['state'])||!hash_equals($_SESSION['state'],$state)){http_response_code(403);exit('Sign-in state did not match. Please open app.risvex.io again.');}
    unset($_SESSION['state']);$result=central('consume',['state'=>$state,'code'=>$code]);
    if($result===null)unavailable();
    if(!isset($result['proof'])){header('Location: /',true,303);exit;}
    session_regenerate_id(true);$_SESSION['proof']=$result['proof'];$return=$_SESSION['return_path']??'/';unset($_SESSION['return_path']);header('Location: '.$return,true,303);exit;
}
if($_SERVER['REQUEST_METHOD']!=='GET'&&$_SERVER['REQUEST_METHOD']!=='HEAD'){http_response_code(405);exit;}
if(isset($_SESSION['proof'])){
    $result=central('check',['proof'=>$_SESSION['proof']]);
    if($result===null)unavailable();
    if(($result['ok']??false)===true){session_write_close();header('Content-Type: text/html; charset=utf-8');readfile(__DIR__.'/dashboard.html');exit;}
    unset($_SESSION['proof']);
}
$requested=parse_url($_SERVER['REQUEST_URI'],PHP_URL_PATH);
$_SESSION['return_path']=is_string($requested)&&preg_match('~^/(?:[a-z0-9-]+/)*$~D',$requested)?$requested:'/';
$repo=$_GET['repo']??null;
if ($_SESSION['return_path']==='/findings/' && is_string($repo) && preg_match('~^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$~iD',$repo)) {
    $_SESSION['return_path'].='?repo='.rawurlencode($repo);
}
$_SESSION['state']=bin2hex(random_bytes(32));
header('Location: https://risvex.io/api/auth/app?state='.$_SESSION['state'],true,302);exit;
