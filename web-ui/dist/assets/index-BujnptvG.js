var A=Object.defineProperty;var S=(a,e,t)=>e in a?A(a,e,{enumerable:!0,configurable:!0,writable:!0,value:t}):a[e]=t;var c=(a,e,t)=>S(a,typeof e!="symbol"?e+"":e,t);(function(){const e=document.createElement("link").relList;if(e&&e.supports&&e.supports("modulepreload"))return;for(const s of document.querySelectorAll('link[rel="modulepreload"]'))r(s);new MutationObserver(s=>{for(const n of s)if(n.type==="childList")for(const i of n.addedNodes)i.tagName==="LINK"&&i.rel==="modulepreload"&&r(i)}).observe(document,{childList:!0,subtree:!0});function t(s){const n={};return s.integrity&&(n.integrity=s.integrity),s.referrerPolicy&&(n.referrerPolicy=s.referrerPolicy),s.crossOrigin==="use-credentials"?n.credentials="include":s.crossOrigin==="anonymous"?n.credentials="omit":n.credentials="same-origin",n}function r(s){if(s.ep)return;s.ep=!0;const n=t(s);fetch(s.href,n)}})();function k({nav:a}){const e=document.createElement("aside");e.className="sidebar",e.appendChild(a);const t=document.createElement("main");t.className="main-content";const r=document.createElement("div");return r.className="app-shell",r.appendChild(e),r.appendChild(t),r}function I(){const a=document.createElement("nav");a.setAttribute("aria-label","Main navigation");const e=document.createElement("ul");e.className="sidebar-nav";const t=[{href:"#/",label:"Dashboard"},{href:"#/keys",label:"Keys (KMS)"},{href:"#/keys/generate",label:"Generate Key"},{href:"#/profiles",label:"Profiles (X.509)"},{href:"#/profiles/admit",label:"Admit Profile"},{href:"#/policies/evaluate",label:"Evaluate Policy"}];for(const r of t){const s=document.createElement("li"),n=document.createElement("a");n.href=r.href,n.textContent=r.label,s.appendChild(n),e.appendChild(s)}return a.appendChild(e),a}const d=class d{static register(e,t){d.routes.push({pattern:e,handler:t})}static init(){window.addEventListener("hashchange",()=>d.resolve()),d.resolve()}static resolve(){const e=window.location.hash.replace(/^#/,"")||"/",t=e.split("/").filter(Boolean);for(const r of d.routes){const s=r.pattern.split("/").filter(Boolean);if(s.length!==t.length)continue;const n={};let i=!0;for(let o=0;o<s.length;o++)if(s[o].startsWith(":"))n[s[o].slice(1)]=t[o];else if(s[o]!==t[o]){i=!1;break}if(i){d.currentHandler=r.handler,r.handler(n);return}}console.warn(`[router] no route matched hash: "${e}"`)}};c(d,"routes",[]),c(d,"currentHandler");let y=d;function $(){return window.__MAGRATHEA_API_BASE??"/api/"}async function p(a,e,t){const r=`${$()}${e.replace(/^\/?api\/?/g,"")}`.replace(/\/+/g,"/"),s=await fetch(r,{method:a,headers:{Accept:"application/hal+json",...t!==void 0?{"Content-Type":"application/json"}:{}},...t!==void 0?{body:JSON.stringify(t)}:{}});if(!s.ok)throw new L(s.status,s.statusText,e);if(a!=="DELETE")return s.json()}class L extends Error{constructor(e,t,r){super(`API ${e} ${t} — ${r}`),this.status=e,this.statusText=t,this.path=r,this.name="ApiError"}}function g(){return{get(e){return p("GET",e)},post(e,t){return p("POST",e,t)},put(e,t){return p("PUT",e,t)},del(e){return p("DELETE",e)},async follow(e,t){var i;const r=(i=e._links)==null?void 0:i[t];if(!r)throw new Error(`No HAL link for relation "${t}"`);const s=Array.isArray(r)?r[0]:r;if(!s.href)throw new Error(`HAL link "${t}" has no href`);const n=s.href.replace($(),"");return p("GET",n)}}}function u(a){a.innerHTML='<div class="status status-loading"><span class="spinner"></span> Loading…</div>'}function l(a,e){a.innerHTML=`<div class="status status-error"><strong>Error:</strong> ${E(e)}</div>`}function w(a,e){a.innerHTML=`<div class="status status-empty">${E(e)}</div>`}function E(a){return a.replace(/&/g,"&").replace(/</g,"<").replace(/>/g,">").replace(/"/g,'"')}class C{constructor(){c(this,"client",g())}render(e,t){u(e),this.loadSummary(e)}async loadSummary(e){try{const t=await this.client.get("");this.renderSummary(e,t)}catch(t){const r=t instanceof Error?t.message:"Unknown error";l(e,`Failed to load dashboard: ${r}`)}}renderSummary(e,t){const r=t._links??{},n=[{title:"Keys (KMS)",rel:"keys",icon:"🔑"},{title:"Profiles (X.509)",rel:"profiles",icon:"📜"},{title:"Policies",rel:"deployment-policies",icon:"📋"}].map(i=>{const o=r[i.rel],h=(o==null?void 0:o.href)??"#";return`
          <div class="card summary-card">
            <div class="card-icon">${i.icon}</div>
            <div class="card-body">
              <h3><a href="${h}">${i.title}</a></h3>
              <p class="card-meta">${o?"Available":"Not available"}</p>
            </div>
          </div>`}).join("");e.innerHTML=`
      <div class="page-header">
        <h1>Dashboard</h1>
        <p class="page-subtitle">Magrathea PKI Trust Engine — overview</p>
      </div>
      <div class="card-grid">
        ${n}
      </div>
      <div class="info-panel">
        <h3>HATEOAS Navigation</h3>
        <p>Use the sidebar or follow links from API responses to navigate the system.</p>
      </div>
    `}}function P(){return new C}class m{constructor(e){c(this,"client");this.client=e??g()}listKeys(){return this.client.get("keys")}getKey(e){return this.client.get(`keys/${encodeURIComponent(e)}`)}generateKey(e){return this.client.post("keys",e)}destroyKey(e){return this.client.del(`keys/${encodeURIComponent(e)}`)}signContent(e,t){return this.client.post(`keys/${encodeURIComponent(e)}/sign`,{content:t})}verifyContent(e,t,r){return this.client.post(`keys/${encodeURIComponent(e)}/verify`,{content:t,signature:r})}}class K{constructor(){c(this,"api",new m)}render(e,t){u(e),this.loadKeys(e)}async loadKeys(e){try{const r=(await this.api.listKeys()).items??[];if(r.length===0){w(e,"No keys found. Generate one to get started.");return}this.renderTable(e,r)}catch(t){const r=t instanceof Error?t.message:"Unknown error";l(e,`Failed to load keys: ${r}`)}}renderTable(e,t){const r=t.map(s=>{var n;return`
          <tr>
            <td><a href="#/keys/${encodeURIComponent(s.id)}" class="key-id">${s.id}</a></td>
            <td>${s.algorithm}</td>
            <td>${((n=s.usages)==null?void 0:n.join(", "))||"—"}</td>
            <td>${s.state}</td>
            <td>${new Date(s.created).toLocaleDateString()}</td>
            <td class="actions-cell">
              <a href="#/keys/${encodeURIComponent(s.id)}" class="btn btn-sm">View</a>
              <a href="#/keys/${encodeURIComponent(s.id)}/sign" class="btn btn-sm">Sign</a>
              <a href="#/keys/${encodeURIComponent(s.id)}/verify" class="btn btn-sm">Verify</a>
              <button class="btn btn-sm btn-danger" data-key-id="${s.id}" data-destroy>Destroy</button>
            </td>
          </tr>`}).join("");e.innerHTML=`
      <div class="page-header">
        <h1>Keys (KMS)</h1>
        <a href="#/keys/generate" class="btn btn-primary">Generate Key</a>
      </div>
      <div class="table-container">
        <table class="data-table">
          <thead>
            <tr>
              <th>Key ID</th>
              <th>Algorithm</th>
              <th>Usages</th>
              <th>State</th>
              <th>Created</th>
              <th>Actions</th>
            </tr>
          </thead>
          <tbody>${r}</tbody>
        </table>
      </div>
    `,e.querySelectorAll("[data-destroy]").forEach(s=>{s.addEventListener("click",()=>{const n=s.dataset.keyId;confirm(`Destroy key "${n}"? This cannot be undone.`)&&this.destroyKey(e,n)})})}async destroyKey(e,t){try{await this.api.destroyKey(t),this.loadKeys(e)}catch(r){const s=r instanceof Error?r.message:"Unknown error";l(e,`Failed to destroy key: ${s}`)}}}function D(){return new K}const T=["RSA-2048","RSA-4096","EC-P256","EC-P384","EC-P521"],M=["sign","verify","encrypt","decrypt","wrap","unwrap"],U=["asymmetric","symmetric"];class R{constructor(){c(this,"api",new m)}render(e,t){e.innerHTML=`
      <div class="page-header">
        <h1>Generate Key</h1>
        <a href="#/keys" class="btn btn-secondary">Back to Keys</a>
      </div>
      <form id="key-generate-form" class="form-card">
        <div class="form-group">
          <label for="key-type">Key Type</label>
          <select id="key-type" required>
            ${U.map(s=>`<option value="${s}">${s}</option>`).join("")}
          </select>
        </div>

        <div class="form-group">
          <label for="algorithm">Algorithm</label>
          <select id="algorithm" required>
            ${T.map(s=>`<option value="${s}">${s}</option>`).join("")}
          </select>
        </div>

        <div class="form-group">
          <label for="label">Label (optional)</label>
          <input type="text" id="label" placeholder="e.g. my-signing-key" />
        </div>

        <fieldset class="form-group">
          <legend>Usages</legend>
          <div class="checkbox-group">
            ${M.map(s=>`
                <label class="checkbox-label">
                  <input type="checkbox" name="usages" value="${s}" /> ${s}
                </label>`).join("")}
          </div>
        </fieldset>

        <div class="form-actions">
          <button type="submit" class="btn btn-primary">Generate</button>
          <button type="reset" class="btn btn-secondary">Reset</button>
        </div>
      </form>
      <div id="generate-result"></div>
    `,e.querySelector("#key-generate-form").addEventListener("submit",s=>{s.preventDefault(),this.submitForm(e)})}async submitForm(e){const t=e.querySelector("#key-type").value,r=e.querySelector("#algorithm").value,s=e.querySelector("#label").value,n=Array.from(e.querySelectorAll('input[name="usages"]:checked')).map(i=>i.value);u(document.getElementById("generate-result"));try{const i=await this.api.generateKey({type:t,algorithm:r,label:s||void 0,usages:n.length>0?n:void 0});this.showResult(e,i)}catch(i){const o=i instanceof Error?i.message:"Unknown error";l(document.getElementById("generate-result"),o)}}showResult(e,t){const r=e.querySelector("#generate-result");r.innerHTML=`
      <div class="card result-card">
        <h3>Key Generated</h3>
        <div class="key-details">
          <p><strong>ID:</strong> <a href="#/keys/${encodeURIComponent(t.id)}">${t.id}</a></p>
          <p><strong>Algorithm:</strong> ${t.algorithm}</p>
          <p><strong>State:</strong> ${t.state}</p>
          ${t.label?`<p><strong>Label:</strong> ${t.label}</p>`:""}
          ${t.usages?`<p><strong>Usages:</strong> ${t.usages.join(", ")}</p>`:""}
          <p><strong>Created:</strong> ${new Date(t.created).toLocaleString()}</p>
        </div>
        <div class="result-links">
          ${t._links?Object.entries(t._links).map(([s,n])=>`<a href="${Array.isArray(n)?n[0].href:n.href}" class="btn btn-sm">${s}</a>`).join(""):""}
        </div>
      </div>
    `}}function q(){return new R}class j{constructor(){c(this,"api",new m)}render(e,t){const r=t==null?void 0:t.keyId;if(!r){l(e,"Missing key ID");return}u(e),this.loadKey(e,r)}async loadKey(e,t){try{const r=await this.api.getKey(t);this.renderDetail(e,r)}catch(r){const s=r instanceof Error?r.message:"Unknown error";l(e,`Failed to load key: ${s}`)}}renderDetail(e,t){const r=t._links??{},s=Object.entries(r).map(([i,o])=>`<a href="${Array.isArray(o)?o[0].href:o.href}" class="btn btn-sm">${i}</a>`).join("");e.innerHTML=`
      <div class="page-header">
        <h1>Key: ${t.id}</h1>
        <a href="#/keys" class="btn btn-secondary">Back to Keys</a>
      </div>
      <div class="card detail-card">
        <div class="key-details">
          <p><strong>ID:</strong> ${t.id}</p>
          <p><strong>Type:</strong> ${t.type}</p>
          <p><strong>Algorithm:</strong> ${t.algorithm}</p>
          <p><strong>State:</strong> <span class="status-badge status-${t.state}">${t.state}</span></p>
          ${t.label?`<p><strong>Label:</strong> ${t.label}</p>`:""}
          ${t.usages?`<p><strong>Usages:</strong> ${t.usages.join(", ")}</p>`:""}
          <p><strong>Created:</strong> ${new Date(t.created).toLocaleString()}</p>
        </div>
      </div>
      <div class="actions-panel">
        <h3>Actions</h3>
        <div class="action-links">
          <a href="#/keys/${encodeURIComponent(t.id)}/sign" class="btn btn-primary">Sign Content</a>
          <a href="#/keys/${encodeURIComponent(t.id)}/verify" class="btn btn-secondary">Verify Content</a>
          <button class="btn btn-danger" id="destroy-btn">Destroy Key</button>
          ${s}
        </div>
      </div>
    `;const n=e.querySelector("#destroy-btn");n==null||n.addEventListener("click",()=>{confirm(`Permanently destroy key "${t.id}"?`)&&this.destroyAndRedirect(e,t.id)})}async destroyAndRedirect(e,t){try{await this.api.destroyKey(t),window.location.hash="#/keys"}catch(r){const s=r instanceof Error?r.message:"Unknown error";l(e,`Destroy failed: ${s}`)}}}function H(){return new j}class B{constructor(){c(this,"api",new m);c(this,"keyId","")}render(e,t){if(this.keyId=(t==null?void 0:t.keyId)??"",!this.keyId){l(e,"Missing key ID");return}e.innerHTML=`
      <div class="page-header">
        <h1>Sign Content — Key: ${this.keyId}</h1>
        <a href="#/keys/${encodeURIComponent(this.keyId)}" class="btn btn-secondary">Back to Key</a>
      </div>
      <form id="key-sign-form" class="form-card">
        <div class="form-group">
          <label for="sign-content">Content to sign</label>
          <textarea id="sign-content" rows="8" placeholder="Enter content to sign (text or base64)…"></textarea>
        </div>
        <div class="form-actions">
          <button type="submit" class="btn btn-primary">Sign</button>
        </div>
      </form>
      <div id="sign-result"></div>
    `,e.querySelector("#key-sign-form").addEventListener("submit",s=>{s.preventDefault(),this.signContent(e)})}async signContent(e){const t=e.querySelector("#sign-content").value;if(!t.trim()){l(e.querySelector("#sign-result"),"Content cannot be empty");return}u(document.getElementById("sign-result"));try{const r=await this.api.signContent(this.keyId,t);this.showResult(e,r)}catch(r){const s=r instanceof Error?r.message:"Unknown error";l(document.getElementById("sign-result"),s)}}showResult(e,t){const r=e.querySelector("#sign-result");r.innerHTML=`
      <div class="card result-card">
        <h3>Signature Result</h3>
        <div class="signature-display">
          <p><strong>Algorithm:</strong> ${t.algorithm}</p>
          <p><strong>Key ID:</strong> ${t.keyId}</p>
          <div class="form-group">
            <label>Signature (Base64)</label>
            <textarea rows="4" readonly class="mono-result">${t.signature}</textarea>
          </div>
        </div>
        <div class="result-links">
          <a href="#/keys/${encodeURIComponent(this.keyId)}/verify" class="btn btn-sm">Verify Content</a>
        </div>
      </div>
    `}}function x(){return new B}class v{constructor(e){c(this,"client");this.client=e??g()}listProfiles(){return this.client.get("profiles")}getProfile(e){return this.client.get(`profiles/${encodeURIComponent(e)}`)}admitProfile(e){return this.client.post("profiles",{yaml:e})}evaluatePolicy(e,t){return this.client.post("deployment-policies",{yaml:e,profileId:t})}}class N{constructor(){c(this,"api",new v)}render(e,t){u(e),this.loadProfiles(e)}async loadProfiles(e){try{const r=(await this.api.listProfiles()).items??[];if(r.length===0){w(e,"No certificate profiles found. Admit one to get started.");return}this.renderTable(e,r)}catch(t){const r=t instanceof Error?t.message:"Unknown error";l(e,`Failed to load profiles: ${r}`)}}renderTable(e,t){const r=t.map(s=>`
          <tr>
            <td><a href="#/profiles/${encodeURIComponent(s.id)}">${s.id}</a></td>
            <td class="mono-cell">${s.subjectTemplate}</td>
            <td>${s.algorithms.join(", ")}</td>
            <td>${s.validityDays??"—"}</td>
            <td><span class="status-badge status-${s.status}">${s.status}</span></td>
            <td>${new Date(s.createdAt).toLocaleDateString()}</td>
          </tr>`).join("");e.innerHTML=`
      <div class="page-header">
        <h1>Certificate Profiles (X.509)</h1>
        <a href="#/profiles/admit" class="btn btn-primary">Admit Profile</a>
      </div>
      <div class="table-container">
        <table class="data-table">
          <thead>
            <tr>
              <th>Profile ID</th>
              <th>Subject Template</th>
              <th>Algorithms</th>
              <th>Validity (days)</th>
              <th>Status</th>
              <th>Created</th>
            </tr>
          </thead>
          <tbody>${r}</tbody>
        </table>
      </div>
    `}}function O(){return new N}class V{constructor(){c(this,"api",new v)}render(e,t){e.innerHTML=`
      <div class="page-header">
        <h1>Admit Certificate Profile</h1>
        <a href="#/profiles" class="btn btn-secondary">Back to Profiles</a>
      </div>
      <form id="profile-admit-form" class="form-card">
        <div class="form-group">
          <label for="profile-yaml">Profile YAML</label>
          <textarea id="profile-yaml" rows="12" placeholder="Enter certificate profile definition in YAML…" spellcheck="false"></textarea>
        </div>
        <div class="form-hint">
          Define subject template, algorithms, validity, and constraints.
        </div>
        <div class="form-actions">
          <button type="submit" class="btn btn-primary">Admit</button>
          <button type="reset" class="btn btn-secondary">Clear</button>
        </div>
      </form>
      <div id="admit-result"></div>
    `,e.querySelector("#profile-admit-form").addEventListener("submit",s=>{s.preventDefault(),this.submitAdmit(e)})}async submitAdmit(e){const t=e.querySelector("#profile-yaml").value;if(!t.trim()){l(e.querySelector("#admit-result"),"YAML content cannot be empty");return}u(document.getElementById("admit-result"));try{const r=await this.api.admitProfile(t);this.showResult(e,r)}catch(r){const s=r instanceof Error?r.message:"Unknown error";l(document.getElementById("admit-result"),s)}}showResult(e,t){const r=e.querySelector("#admit-result"),s=t._links??{},n=Object.entries(s).map(([i,o])=>`<a href="${Array.isArray(o)?o[0].href:o.href}" class="btn btn-sm">${i}</a>`).join("");r.innerHTML=`
      <div class="card result-card">
        <h3>Profile Admitted</h3>
        <div class="profile-details">
          <p><strong>Profile ID:</strong> <a href="#/profiles/${encodeURIComponent(t.id)}">${t.id}</a></p>
          <p><strong>Subject Template:</strong> <code>${t.subjectTemplate}</code></p>
          <p><strong>Algorithms:</strong> ${t.algorithms.join(", ")}</p>
          ${t.validityDays?`<p><strong>Validity:</strong> ${t.validityDays} days</p>`:""}
          <p><strong>Status:</strong> <span class="status-badge status-${t.status}">${t.status}</span></p>
          <p><strong>Created:</strong> ${new Date(t.createdAt).toLocaleString()}</p>
        </div>
        ${n?`<div class="result-links">${n}</div>`:""}
      </div>
    `}}function G(){return new V}class _{constructor(){c(this,"api",new v)}render(e,t){e.innerHTML=`
      <div class="page-header">
        <h1>Evaluate Deployment Policy</h1>
      </div>
      <form id="policy-evaluate-form" class="form-card">
        <div class="form-group">
          <label for="policy-profile-id">Profile ID</label>
          <input type="text" id="policy-profile-id" placeholder="e.g. server-cert" required />
        </div>
        <div class="form-group">
          <label for="policy-yaml">Policy YAML</label>
          <textarea id="policy-yaml" rows="12" placeholder="Enter deployment policy in YAML…" spellcheck="false"></textarea>
        </div>
        <div class="form-hint">
          Define constraints, allowed algorithms, validity rules, and subject patterns.
        </div>
        <div class="form-actions">
          <button type="submit" class="btn btn-primary">Evaluate</button>
          <button type="reset" class="btn btn-secondary">Clear</button>
        </div>
      </form>
      <div id="evaluate-result"></div>
    `,e.querySelector("#policy-evaluate-form").addEventListener("submit",s=>{s.preventDefault(),this.submitEvaluate(e)})}async submitEvaluate(e){const t=e.querySelector("#policy-yaml").value,r=e.querySelector("#policy-profile-id").value;if(!t.trim()){l(e.querySelector("#evaluate-result"),"Policy YAML cannot be empty");return}if(!r.trim()){l(e.querySelector("#evaluate-result"),"Profile ID is required");return}u(document.getElementById("evaluate-result"));try{const s=await this.api.evaluatePolicy(t,r);this.showResult(e,s)}catch(s){const n=s instanceof Error?s.message:"Unknown error";l(document.getElementById("evaluate-result"),n)}}showResult(e,t){const r=e.querySelector("#evaluate-result"),s=t.admitted;r.innerHTML=`
      <div class="card result-card">
        <h3>Policy Evaluation Result</h3>
        <div class="policy-details">
          <p>
            <strong>Admitted:</strong>
            <span class="status-badge status-${s?"success":"error"}">
              ${s?"Yes":"No"}
            </span>
          </p>
          <p><strong>Profile ID:</strong> ${t.profileId}</p>
        </div>
        <div class="form-group">
          <label>Evaluation Output</label>
          <pre class="mono-result">${t.evaluation}</pre>
        </div>
        ${t.warnings&&t.warnings.length>0?`
            <div class="warning-panel">
              <h4>Warnings</h4>
              <ul>
                ${t.warnings.map(n=>`<li>${n}</li>`).join("")}
              </ul>
            </div>`:""}
      </div>
    `}}function Y(){return new _}let f=null;function F(){if(!f)throw new Error("main-content not yet initialized");return f}function X(){const a=[{pattern:"/",factory:P},{pattern:"/keys",factory:D},{pattern:"/keys/generate",factory:q},{pattern:"/keys/:keyId",factory:H},{pattern:"/keys/:keyId/sign",factory:x},{pattern:"/profiles",factory:O},{pattern:"/profiles/admit",factory:G},{pattern:"/policies/evaluate",factory:Y}];for(const{pattern:e,factory:t}of a)y.register(e,r=>{const s=F();s.innerHTML="",t().render(s,r)})}function b(){const a=document.getElementById("app");if(!a){console.error("[magrathea-web-ui] #app element not found");return}const e=I(),t=k({nav:e});a.appendChild(t),f=a.querySelector(".main-content"),X(),y.init()}document.readyState==="loading"?document.addEventListener("DOMContentLoaded",b):b();
//# sourceMappingURL=index-BujnptvG.js.map
