'use strict';
const assert = require('assert');
const deps = require('../src/deps');
let n = 0; const ok = (c, m) => { assert.ok(c, m); n++; };
// parse + SBOM
const lock = deps.parsePackageLock(JSON.stringify({packages:{'':{name:'app'},'node_modules/left-pad':{version:'1.3.0',license:'MIT',integrity:'sha512-abc',resolved:'https://registry.npmjs.org/left-pad.tgz'}}}));
ok(lock.length===1 && lock[0].name==='left-pad','lock parse');
const sbom = deps.toSbom(lock,{name:'app'}); ok(sbom.bomFormat==='CycloneDX' && sbom.components[0].purl==='pkg:npm/left-pad@1.3.0','sbom');
// synthetic OSV record (placeholder ID, not a real CVE)
const vulns=[{id:'CVE-0000-0000',aliases:['GHSA-xxxx-yyyy-zzzz'],database_specific:{severity:'high'},summary:'synthetic',
 affected:[{package:{name:'left-pad',ecosystem:'npm'},ranges:[{type:'SEMVER',events:[{introduced:'0'},{fixed:'1.3.1'}]}]}]}];
let r = deps.evaluateDeps(lock, vulns); ok(r.verdict==='block' && r.vulnerabilities.length===1,'vuln block');
r = deps.evaluateDeps([{...lock[0],version:'1.3.1'}], vulns); ok(r.verdict==='pass','fixed pass');
r = deps.evaluateDeps([{name:'x',version:null,ecosystem:'npm'}], []); ok(r.verdict==='review','unpinned review');
r = deps.evaluateDeps([{name:'x',version:'1.0.0',ecosystem:'npm',license:'GPL-3.0'}], []); ok(r.issues.some(i=>i.type==='license-review'),'license');
const req = deps.parseRequirements('requests==2.32.0\nflask\n# comment\n');
ok(req.length===2 && req[0].version==='2.32.0' && req[1].version===null,'requirements');
// queryOsv with injected fetch (no network)
deps.queryOsv(lock, async () => ({ok:true,json:async()=>({results:[{vulns:[{id:'CVE-0000-0000'}]}]})}))
  .then(v=>{ ok(v.length===1,'osv inject'); console.log(`deps.test: ${n} checks passed`); })
  .catch(e=>{ console.error(e); process.exit(1); });
