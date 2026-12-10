<?php
declare(strict_types=1);

$root=dirname(__DIR__); $base='https://dayoebe.github.io'; $errors=[]; $titles=[]; $descriptions=[];
$sitemap=simplexml_load_file($root.'/sitemap-pages.xml');
if($sitemap===false)exit("Invalid sitemap-pages.xml\n");
foreach($sitemap->url as $entry){
    $url=(string)$entry->loc; $path=parse_url($url,PHP_URL_PATH)?:'/';
    $file=$path==='/'?$root.'/index.html':($path==='/pricing.html'?$root.'/pricing.html':$root.rtrim($path,'/').'/index.html');
    if(!is_file($file)){ $errors[]="Missing sitemap target: $path"; continue; }
    $dom=new DOMDocument(); libxml_use_internal_errors(true); $dom->loadHTMLFile($file); libxml_clear_errors(); $xp=new DOMXPath($dom);
    $title=trim($xp->evaluate('string(//title)')); $desc=trim($xp->evaluate('string(//meta[@name="description"]/@content)')); $canonical=trim($xp->evaluate('string(//link[@rel="canonical"]/@href)')); $h1=$xp->query('//h1')->length;
    if($title===''||$desc===''||$canonical!==$url||$h1!==1)$errors[]="Metadata/H1 failure: $path";
    if($xp->query('//img[not(@alt)]')->length>0)$errors[]="Image missing alt text: $path";
    if($xp->query('//button[not(normalize-space()) and not(@aria-label)]')->length>0)$errors[]="Button missing accessible name: $path";
    foreach($xp->query('//input[not(@type="hidden") and not(contains(concat(" ",normalize-space(@class)," ")," honeypot "))] | //select | //textarea') as $control){$id=$control->getAttribute('id');if($id===''||$xp->query('//label[@for="'.$id.'"]')->length===0)$errors[]="Form control missing label: $path";}
    if(isset($titles[$title]))$errors[]="Duplicate title: $title"; else $titles[$title]=$path;
    if(isset($descriptions[$desc]))$errors[]="Duplicate description: $path and {$descriptions[$desc]}"; else $descriptions[$desc]=$path;
    foreach($xp->query('//script[@type="application/ld+json"]') as $node)if(json_decode($node->textContent,true)===null)$errors[]="Invalid JSON-LD: $path";
    foreach($xp->query('//*[@href or @src]') as $node){$value=$node->getAttribute($node->hasAttribute('href')?'href':'src');if($value===''||$value[0]==='#'||preg_match('#^(https?:|mailto:|tel:|data:)#',$value))continue;$local=preg_replace('/[?#].*$/','',$value);$resolved=$local[0]==='/'?$root.$local:realpath(dirname($file).'/'.$local);if($resolved===false||(!is_file($resolved)&&!is_file(rtrim($resolved,'/').'/index.html')&&!is_dir($resolved)))$errors[]="Broken local reference in $path: $value";}
}
foreach(['robots.txt','sitemap.xml','sitemap-pages.xml','sitemap-images.xml','llms.txt','ai.txt','manifest.webmanifest','404.html'] as $required)if(!is_file($root.'/'.$required))$errors[]="Missing discovery file: $required";
if($errors){fwrite(STDERR,implode("\n",array_unique($errors))."\n");exit(1);} echo count($sitemap->url)." canonical pages passed metadata, JSON-LD and local-link checks.\n";
