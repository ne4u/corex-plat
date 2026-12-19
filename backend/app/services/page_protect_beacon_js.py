"""Embedded Page Protect beacon JavaScript.

This module contains the beacon JS as a string constant so the backend can
write it to the shared data volume during ``write_config`` without needing
the ``haproxy/`` source directory (which is only present in the HAProxy
build context, not the backend container).

``BEACON_JS`` here is the sole source of truth — the ``haproxy/``
source directory it was originally generated from is no longer in the repo.
"""

import json
from typing import Any

# Minified beacon: collects resource timings, reads the signed cxid from
# Server-Timing, computes a lightweight proof, and POSTs to the beacon path.
# The proof (`p1.` + 32-bit hash) blocks naive curl that only echoes the
# Server-Timing header; the agent still treats beacon trust as a weak signal.
#
# Body budget (BMAX) must stay at or under PAGE_PROTECT_REPORT_BODY_MAX_BYTES
# (default 16384). Resources are trimmed to fit; cxid+proof are always kept.
BEACON_JS = """\
/*! Page Protect Asset Beacon */
!function(){"use strict";var S="/_cx-assets.js",B="/_cx-assets",BMAX=16000;try{var cs=document.currentScript||function(){var s=document.getElementsByTagName("script");return s[s.length-1]}();if(cs&&cs.src){var u=new URL(cs.src,location.href);S=u.pathname,B=S.replace(/\\.js$/,"")}}catch(e){}var c={},s=!1;function m(t){if(!t)return"other";var n=t.toLowerCase();return"script"===n?"script":"link"===n||"css"===n?"style":"img"===n||"image"===n?"img":"fetch"===n||"xmlhttprequest"===n?"connect":"font"===n?"font":"iframe"===n||"frame"===n?"frame":"object"===n||"embed"===n?"object":"other"}function a(e){for(var t=0;t<e.length;t++){var n=e[t];if(n.name&&n.name!==B&&n.name!==S&&-1===n.name.indexOf(S)&&-1===n.name.indexOf(B+"/")&&0!==n.name.indexOf("data:")&&0!==n.name.indexOf("blob:")&&!c[n.name]){try{var r=new URL(n.name,location.href);c[n.name]={url:n.name,resource_type:m(n.initiatorType),domain:r.hostname||null}}catch(t){c[n.name]={url:n.name,resource_type:m(n.initiatorType),domain:null}}}}}function g(){try{var e=performance.getEntries?performance.getEntries():[];for(var t=0;t<e.length;t++){var n=e[t];if(n.serverTiming)for(var r=0;r<n.serverTiming.length;r++)if("cxid"===n.serverTiming[r].name&&n.serverTiming[r].description)return n.serverTiming[r].description}}catch(e){}return null}function p(x){var h=0;x=x||"";for(var i=0;i<x.length;i++)h=((h<<5)-h+x.charCodeAt(i))|0;return"p1."+(h>>>0).toString(16)}function pack(x,res){var base={page:location.href,resources:[],ts:Date.now(),cxid:x,proof:x?p(x):null},out=JSON.stringify(base);if(!res.length)return out;for(var i=0;i<res.length;i++){base.resources.push(res[i]);var n=JSON.stringify(base);if(n.length>BMAX){base.resources.pop();break}out=n}return out}function f(){if(!s){s=!0;var e=[];for(var t in c)c.hasOwnProperty(t)&&e.push(c[t]);var x=g();if(e.length||x){var n=pack(x,e);if(navigator.sendBeacon){try{if(navigator.sendBeacon(B,n))return}catch(t){}}try{fetch(B,{method:"POST",headers:{"Content-Type":"application/json"},body:n,keepalive:!0}).catch(function(){})}catch(t){}}}}performance&&performance.getEntriesByType&&a(performance.getEntriesByType("resource")),"undefined"!=typeof PerformanceObserver&&new PerformanceObserver(function(e){a(e.getEntries())}).observe({type:"resource",buffered:!0}),"addEventListener"in window&&(window.addEventListener("pagehide",f,{once:!0}),document.addEventListener("visibilitychange",function(){"hidden"===document.visibilityState&&f()},{once:!0})),setTimeout(f,5e3)}();
"""

_HASH_HOOK = "setTimeout(f,5e3)}();"

# Client-side hashing phase, spliced into the beacon IIFE (shares `c`, `g`,
# `p`). Built-ins are captured at beacon load so later monkey-patching has
# less effect. Each URL is reported at most once per browser per day
# (localStorage `_cxh`), but only once the agent acknowledges it in
# `x-cx-ack`; unreadable/non-CORS URLs are remembered for a day, network or
# CSP-blocked fetches for an hour. Content is uploaded only for hashes the
# agent lists in `x-cx-want`.
_HASH_PHASE_JS = """\
var H=__CFG__,HF=window.fetch&&window.fetch.bind(window),HC=window.crypto&&window.crypto.subtle,\
HD=HC&&HC.digest&&HC.digest.bind(HC),HJ=JSON.stringify,HP=JSON.parse,HL;try{HL=window.localStorage}catch(e){}\
function hx(b){for(var a=new Uint8Array(b),o="",i=0;i<a.length;i++)o+=(a[i]<16?"0":"")+a[i].toString(16);return o}\
function hdb(){try{return HP(HL&&HL.getItem("_cxh")||"{}")||{}}catch(e){return{}}}\
function hsave(d){try{var k=Object.keys(d);if(k.length>200){k.sort(function(a,b){return d[a][1]-d[b][1]});\
for(var i=0;i<k.length-200;i++)delete d[k[i]]}HL&&HL.setItem("_cxh",HJ(d))}catch(e){}}\
function hrun(){if(!HF||!HD||!window.isSecureContext||100*Math.random()>=H.sp)return;var x=g();if(!x)return;\
var d=hdb(),now=Date.now(),todo=[],items=[],bodies={};for(var k in c)if(c.hasOwnProperty(k)){var r=c[k];\
("script"===r.resource_type||"style"===r.resource_type)&&/^https?:/.test(r.url)&&!(d[r.url]&&now-d[r.url][1]<864e5)&&todo.push(r.url)}\
Promise.all(todo.slice(0,50).map(function(u){var same=!1;try{same=new URL(u).origin===location.origin}catch(e){}\
return HF(u,{cache:"force-cache",credentials:same?"same-origin":"omit"}).then(function(r){\
if(!r.ok||"opaque"===r.type)throw 0;var ct=r.headers.get("content-type")||"";\
return r.arrayBuffer().then(function(b){return HD("SHA-256",b).then(function(h){h=hx(h);\
items.push({u:u,h:h,n:b.byteLength});bodies[h]={b:b,ct:ct}})})}).catch(function(e){d[u]=["",0===e?now:now-828e5]})}))\
.then(function(){if(!items.length)return hsave(d);return HF(H.q,{method:"POST",credentials:"same-origin",\
headers:{"Content-Type":"application/json"},body:HJ({cxid:x,proof:p(x),items:items})}).then(function(r){\
if(!r.ok)return hsave(d);var a=r.headers.get("x-cx-ack")||"";\
for(var i=0;i<items.length;i++)"1"===a.charAt(i)&&(d[items[i].u]=[items[i].h,now]);hsave(d);\
var w=r.headers.get("x-cx-want");if(!w||!H.u)return;w.split(",").forEach(function(t){var e=bodies[t.split(".")[0]];\
e&&e.b.byteLength<=H.max&&HF(H.u,{method:"POST",credentials:"same-origin",body:e.b,headers:{\
"Content-Type":"application/octet-stream","X-Cx-Ticket":t,"X-Cx-Ct":e.ct.slice(0,128)}}).catch(function(){})})})})\
.catch(function(){})}\
function hsch(){setTimeout(function(){(window.requestIdleCallback||function(fn){setTimeout(fn,1)})(hrun,{timeout:3e3})},2e3)}\
"complete"===document.readyState?hsch():window.addEventListener("load",hsch,{once:!0});"""


def render_beacon_js(client_hash: dict[str, Any] | None = None) -> str:
    """Beacon JS, with the hashing phase when client hashing is active."""
    if not client_hash or not client_hash.get("active"):
        return BEACON_JS
    upload_max = int(client_hash.get("upload_max_bytes") or 0)
    cfg = json.dumps(
        {
            "q": client_hash["query_path"],
            "u": client_hash["upload_path"] if upload_max > 0 else "",
            "sp": int(client_hash.get("sample_percent") or 0),
            "max": upload_max,
        },
        separators=(",", ":"),
    )
    phase = _HASH_PHASE_JS.replace("__CFG__", cfg)
    assert _HASH_HOOK in BEACON_JS
    return BEACON_JS.replace(_HASH_HOOK, "setTimeout(f,5e3);" + phase + "}();")
