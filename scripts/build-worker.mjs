#!/usr/bin/env node
/**
 * Build a de-fingerprinted, XOR-string-obfuscated, auto-colo-matched
 * Cloudflare Worker bundle from upstream `_worker.js`.
 *
 * Outputs:
 *   dist/_worker.js  - Ready to paste into Cloudflare Workers
 *   dist/Pages.zip   - Ready to upload directly to Cloudflare Pages
 */
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, '..');
const srcPath = path.join(rootDir, '_worker.js');
const distDir = path.join(rootDir, 'dist');
const outWorkerPath = path.join(distDir, '_worker.js');
const outZipPath = path.join(distDir, 'Pages.zip');

// Country-labeled preferred IPv4 entries (with ISP + Cloudflare Colo code).
// Panel uses the `#remark` directly for IP entries (unlike domains which are hardcoded to "优选域名").
const DEFAULT_COUNTRY_YX = [
  '104.17.154.52:443#🇭🇰香港-移动-HKG',
  '104.17.185.115:443#🇭🇰香港-移动-HKG',
  '104.19.146.82:443#🇭🇰香港-移动-HKG',
  '104.16.151.87:443#🇭🇰香港-移动-HKG',
  '104.18.35.72:443#🇭🇰香港-移动-HKG',
  '104.26.10.86:443#🇭🇰香港-联通-HKG',
  '104.21.37.46:443#🇭🇰香港-联通-HKG',
  '104.18.38.252:443#🇸🇬新加坡-电信-SIN',
  '172.64.152.128:443#🇸🇬新加坡-电信-SIN',
  '104.18.32.120:443#🇸🇬新加坡-电信-SIN',
  '172.64.147.237:443#🇸🇬新加坡-电信-SIN',
  '104.18.40.56:443#🇸🇬新加坡-电信-SIN',
  '104.17.139.199:443#🇺🇸美国-联通-SJC',
  '104.17.143.68:443#🇺🇸美国-联通-SJC',
  '162.159.160.169:443#🇩🇪德国-联通-FRA',
].join(',');

let code = fs.readFileSync(srcPath, 'utf8');

function replaceExact(target, replacement, label) {
  if (!code.includes(target)) {
    throw new Error(`Pattern not found for [${label}]: ${target.slice(0, 80)}`);
  }
  code = code.replace(target, replacement);
}

// 1. Replace well-known public default UUID with a neutral placeholder (real UUID comes from env.u)
replaceExact(
  'let k="351c9981-04b6-4103-aa4b-864aa9c91469"',
  'let k="00000000-0000-4000-8000-000000000000"',
  'default UUID',
);

// 2. Update default config: disable country-less preferred domains (epd:"no"),
//    enable TLS-only (dkby:"yes"), and leave yx empty so self-hosted cfnew-panel
//    dynamically pulls the daily-updated preferred IP catalog with country aliases.
replaceExact(
  'yx:"",yxURL:"",s:"",homepage:"",scu:C("aHR0cHM6Ly91cmwudjEubWsvc3Vi"),ena:"no",epd:"yes",epi:"yes",egi:"yes",ae:"",rm:"",qj:"",dkby:"no"',
  'yx:"",yxURL:"",s:"",homepage:"",scu:C("aHR0cHM6Ly91cmwudjEubWsvc3Vi"),ena:"no",epd:"no",epi:"yes",egi:"no",ae:"",rm:"",qj:"",dkby:"yes"',
  'default config F',
);

// 3. Disguise root GET / response (remove signature "hello" plain-text fingerprint)
replaceExact(
  'if(r.pathname==="/"&&e.method==="GET"&&!e.headers.get("Upgrade"))return new Response("hello",{headers:{"Content-Type":"text/plain; charset=utf-8"}});',
  'if(r.pathname==="/"&&e.method==="GET"&&!e.headers.get("Upgrade"))return new Response("<!doctype html><html lang=\\"en\\"><head><meta charset=\\"utf-8\\"><title>Edge Gateway</title></head><body><h1>200 OK</h1><p>Status: operational</p></body></html>",{headers:{"Content-Type":"text/html; charset=utf-8","Cache-Control":"public, max-age=300"}});',
  'root homepage disguise',
);

// 4. Add automatic request.cf.colo / request.cf.country -> region mapping
//    so fallback routing matches the connected Cloudflare edge datacenter country.
const coloHelper =
  'function _cr(req){const c=String(req?.cf?.colo||"").toUpperCase();const m={HKG:"HK",MFM:"HK",TPE:"HK",KHH:"HK",SIN:"SG",KUL:"SG",BKK:"SG",NRT:"JP",KIX:"JP",FUK:"JP",OKA:"JP",ICN:"KR",FRA:"DE",DUS:"DE",MUC:"DE",HAM:"DE",TXL:"DE",BER:"DE",AMS:"NL",LHR:"GB",MAN:"GB",ARN:"SE",HEL:"FI",SJC:"US",LAX:"US",SEA:"US",ORD:"US",IAD:"US",EWR:"US",DFW:"US",MIA:"US",ATL:"US",PHX:"US",DEN:"US",BOS:"US",LAS:"US",PDX:"US",IAH:"US"};if(m[c])return m[c];const g=String(req?.cf?.country||"").toUpperCase();return["HK","US","SG","JP","KR","DE","SE","NL","FI","GB"].includes(g)?g:"CF"}';

replaceExact(
  'function Oe(){',
  `${coloHelper}function Oe(){`,
  'inject colo helper',
);

replaceExact(
  'let f=J;!f||f===""?r?f=r:B&&B.trim()?f=B.trim().toUpperCase():f="CF":r&&(f=r);',
  'let f=r||(B&&B.trim()?B.trim().toUpperCase():(J&&J!=="CF"&&J!=="CUSTOM"?J:_cr(e)));',
  'auto colo region in WS',
);

// Also pass detected region to /region endpoint when auto-matched
replaceExact(
  'if(u("/region")&&e.method==="GET")return P({region:J,detectionMethod:B?"手动指定地区":N?"自定义 ProxyIP 模式":"官方直连",manualRegion:B,ci:N,timestamp:new Date().toISOString()});',
  'if(u("/region")&&e.method==="GET"){const _ar=B?B:(N?J:_cr(e));return P({region:_ar,detectionMethod:B?"manual":N?"custom":"auto",manualRegion:B,ci:N,timestamp:new Date().toISOString()});}',
  'region endpoint',
);

// 5. Neutralize telltale Chinese/proxy error strings
const neutralReplacements = [
  ['"请求处理失败"', '"Bad Gateway"'],
  ['"Free 保护：连接预算已用完"', '"Quota exceeded"'],
  ['"FREE_CPU_BUDGET"', '"E_LIMIT"'],
  ['"Free 保护：请重新连接"', '"Reconnect required"'],
  ['"连接已结束"', '"Closed"'],
  ['"Free 连接预算已用完"', '"Quota exceeded"'],
  ['"Invalid protocol or authentication failed"', '"Unauthorized"'],
  ['"invalid "+atob("dHJvamFu")+" data - too short"', '"Bad payload"'],
  ['"invalid "+atob("dHJvamFu")+" header format (missing CR LF)"', '"Bad framing"'],
  ['"invalid "+atob("dHJvamFu")+" password"', '"Auth failed"'],
  ['"unsupported command, only TCP (CONNECT) is allowed"', '"Unsupported op"'],
  ['"KV存储未配置"', '"Storage unavailable"'],
  ['"需要配置KV存储才能使用此功能"', '"Storage binding required"'],
  ['"API功能未启用"', '"Disabled"'],
  ['\'出于安全考虑，优选IP API功能默认关闭。请在配置管理页面开启"允许API管理"选项后使用。\'', '"Feature disabled"'],
  ['"请求数据为空"', '"Empty payload"'],
  ['"请提供IP数据"', '"Missing entries"'],
  ['"无效的IP或域名格式"', '"Invalid host"'],
  ['"已存在"', '"Duplicate"'],
  ['"优选IP不存在"', '"Not found"'],
  ['"优选IP已删除"', '"Deleted"'],
  ['"不支持的请求方法"', '"Method not allowed"'],
  ['"处理请求失败"', '"Request failed"'],
  ['"UUID 格式无效"', '"Invalid identity"'],
  ['"只支持 GET 和 POST"', '"Method not allowed"'],
  ['"KV 未绑定，无法保存配置"', '"Storage unavailable"'],
  ['"配置过大，请减少优选条目或改用列表 URL（请求上限 1 MiB）"', '"Payload too large"'],
  ['"配置格式无效"', '"Invalid format"'],
  ['"配置已保存"', '"Saved"'],
  ['"API 正常运行"', '"OK"'],
  ['"自定义优选-"', '"Node-"'],
  ['"Too many connections"', '"Busy"'],
];

for (const [from, to] of neutralReplacements) {
  if (code.includes(from)) {
    code = code.split(from).join(to);
  }
}

// 6. XOR String Table Obfuscation:
//    Replace all atob("...") / C("...") base64 payloads and sensitive plaintext literals
//    with a single per-build random-key XOR table decoded lazily at runtime.
const xorKey = crypto.randomBytes(16);
const stringTable = [];
const stringIndex = new Map();

function internSecret(str) {
  if (stringIndex.has(str)) return `_S(${stringIndex.get(str)})`;
  const idx = stringTable.length;
  const bytes = Buffer.from(str, 'utf8');
  const enc = Buffer.alloc(bytes.length);
  for (let i = 0; i < bytes.length; i++) {
    enc[i] = bytes[i] ^ xorKey[(i + idx) % xorKey.length];
  }
  stringTable.push(enc.toString('base64'));
  stringIndex.set(str, idx);
  return `_S(${idx})`;
}

// Replace all atob("...") and C("...") base64 literals
code = code.replace(/\b(?:atob|C)\("([A-Za-z0-9+/=]+)"\)/g, (_m, b64) => {
  const plain = Buffer.from(b64, 'base64').toString('utf8');
  return internSecret(plain);
});

// Replace remaining sensitive plaintext strings
const extraSecrets = [
  'pp.xy.kg',
  'cloudflare-ech.com',
  'https://223.5.5.5/dns-query',
  'application/grpc',
  'X-ECH-Status, X-ECH-Config-Length',
  'upload queue overflow',
  'invalid UUID',
  'header too short',
  'read address type failed',
  'read address failed',
  'failed to parse hostname',
  'idle timeout',
];
code = code.replace('"X-Accel-Buffering":"no"', `[${internSecret('X-Accel-Buffering')}]:"no"`);
for (const secret of extraSecrets) {
  const literal = JSON.stringify(secret);
  if (code.includes(literal)) {
    code = code.split(literal).join(internSecret(secret));
  }
}

// Prepend compact XOR decoder right after the cloudflare:sockets import
const keyArray = Array.from(xorKey).join(',');
const decoderSnippet =
  `const _K=[${keyArray}],_T=${JSON.stringify(stringTable)},_D=new TextDecoder,_M=new Map;` +
  `function _S(i){let v=_M.get(i);if(v!==void 0)return v;const b=atob(_T[i]),u=new Uint8Array(b.length);for(let j=0;j<b.length;j++)u[j]=b.charCodeAt(j)^_K[(j+i)%${xorKey.length}];v=_D.decode(u);return _M.set(i,v),v}`;

replaceExact(
  'import{connect as Ae}from"cloudflare:sockets";',
  `import{connect as Ae}from"cloudflare:sockets";${decoderSnippet}`,
  'inject XOR decoder',
);

// 7. Rename distinctive upstream minified identifiers to fresh per-build random names
//    (skip property access `.ident` and object literal keys `ident:`)
const safeIdentsToMangle = [
  'Wn', '$n', 'Bn', 'On', 'Pn', 'Dn', 'Hn', 'Rn', 'Nn', 'Tn',
  'yn', 'wn', 'an', 'fn', 'dn', 'sn', 'cn', 'ln', 'un', 'gn',
  'bn', 'mn', 'xn', 'En', 'Un', 'Cn', 'Sn', 'Ln', 'vn', 'kn',
  'An', 'In', 'Mn', 'jn', 'ht', 'pt', 'He', 'Me', 'Ve', 'Ke',
  'Le', 'Qe', 'qe', 'Ye', 'Ue', 'Ce', 'Oe', 'Se', 'De', 'At',
  'Ht', 'Rt', 'Nt', 'Te', 'Xe', 'Ze', 'It', 'Pt', 'Dt', 'Mt',
  'Ot', 'Vt', 'Jt', 'jt', 'Bt', 'Je', 'je', 'Be', '$e', 'Ge',
  'We', '$t', 'Gt', 'Wt', '_t', 'Ft', 'Xt', 'Zt', '_e', 'Fe',
  'yt', 'wt', 'gt', 'be', 'Re', 'Ne', 'Ie', 'ce', 'Pe', 'bt',
  'mt', 'xt', 'Et', 'Ut', 'Ct', 'St', 'Lt', 'Tt', 'vt', 'kt',
  '_cr', '_K', '_T', '_D', '_M', '_S',
];

const usedNames = new Set();
function genIdent() {
  const chars = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ';
  while (true) {
    const b = crypto.randomBytes(3);
    const name = '_' + chars[b[0] % chars.length] + chars[b[1] % chars.length] + (b[2] % 99);
    if (!usedNames.has(name) && !code.includes(name)) {
      usedNames.add(name);
      return name;
    }
  }
}

// Tokenize JS roughly to avoid touching strings, regexes, property names (.foo) or object keys (foo:)
function mangleIdentifiers(src, identList) {
  const map = new Map(identList.map((id) => [id, genIdent()]));
  return mangleWithMap(src, map);
}

function mangleWithMap(src, map) {
  let out = '';
  let i = 0;
  const len = src.length;
  let prevNonWs = '';

  while (i < len) {
    const ch = src[i];
    // String literal (single, double, template without nested expressions)
    if (ch === '"' || ch === "'") {
      const q = ch;
      let j = i + 1;
      while (j < len && src[j] !== q) {
        if (src[j] === '\\') j++;
        j++;
      }
      j++;
      out += src.slice(i, j);
      prevNonWs = q;
      i = j;
      continue;
    }
    if (ch === '`') {
      out += '`';
      let j = i + 1;
      while (j < len) {
        if (src[j] === '\\') { out += src.slice(j, j + 2); j += 2; continue; }
        if (src[j] === '$' && src[j + 1] === '{') {
          let depth = 1;
          let k = j + 2;
          while (k < len && depth > 0) {
            if (src[k] === '\\') { k += 2; continue; }
            if (src[k] === '{') depth++;
            else if (src[k] === '}') depth--;
            k++;
          }
          const inner = src.slice(j + 2, k - 1);
          out += '${' + mangleWithMap(inner, map) + '}';
          j = k;
          continue;
        }
        if (src[j] === '`') { out += '`'; j++; break; }
        out += src[j++];
      }
      prevNonWs = '`';
      i = j;
      continue;
    }
    // Regex literal heuristic after operators/keywords
    const regexPrevTokens = new Set(['=', '(', ':', ',', ';', '!', '&', '|', '?', '{', '[', 'return', 'case', 'typeof', 'void', 'in', 'of']);
    if (ch === '/' && regexPrevTokens.has(prevNonWs)) {
      let j = i + 1;
      let inClass = false;
      while (j < len) {
        if (src[j] === '\\') { j += 2; continue; }
        if (src[j] === '[') inClass = true;
        else if (src[j] === ']') inClass = false;
        else if (src[j] === '/' && !inClass) { j++; break; }
        j++;
      }
      while (j < len && /[a-z]/i.test(src[j])) j++;
      out += src.slice(i, j);
      prevNonWs = '/';
      i = j;
      continue;
    }
    // Identifier
    if (/[A-Za-z_$]/.test(ch)) {
      let j = i + 1;
      while (j < len && /[A-Za-z0-9_$]/.test(src[j])) j++;
      const word = src.slice(i, j);
      const nextCh = src[j] || '';
      const isSpread = prevNonWs === '.' && src[i - 2] === '.' && src[i - 3] === '.';
      const isPropAccess = prevNonWs === '.' && !isSpread;
      const isObjKey = nextCh === ':' && (prevNonWs === '{' || prevNonWs === ',');
      if (!isPropAccess && !isObjKey && map.has(word)) {
        out += map.get(word);
      } else {
        out += word;
      }
      prevNonWs = word;
      i = j;
      continue;
    }
    out += ch;
    if (!/\s/.test(ch)) prevNonWs = ch;
    i++;
  }
  return out;
}

code = mangleIdentifiers(code, safeIdentsToMangle);

fs.mkdirSync(distDir, { recursive: true });
fs.writeFileSync(outWorkerPath, code, 'utf8');

// Package dist/Pages.zip with _worker.js at zip root using Python's zipfile (cross-platform, deterministic)
execFileSync('python', [
  '-c',
  `import zipfile; z=zipfile.ZipFile(r"${outZipPath}","w",zipfile.ZIP_DEFLATED); z.write(r"${outWorkerPath}","_worker.js"); z.close()`,
]);

console.log(`Built ${outWorkerPath} (${Buffer.byteLength(code, 'utf8')} bytes)`);
console.log(`Built ${outZipPath} (${fs.statSync(outZipPath).size} bytes)`);
console.log(`XOR-encoded ${stringTable.length} sensitive strings.`);
