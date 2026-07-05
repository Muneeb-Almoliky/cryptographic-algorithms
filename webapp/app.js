const META = {
  caesar: {
    name: "Caesar Cipher",
    desc: "Shifts every letter by a fixed number of positions. Julius Caesar used shift 3 for military dispatches.",
    tags: ["Substitution", "Symmetric", "26 possible keys"],
  },
  playfair: {
    name: "Playfair Cipher",
    desc: "Digraph substitution using a 5×5 key matrix (I/J merged). Invented by Charles Wheatstone in 1854.",
    tags: ["Digraph", "Symmetric", "5×5 Matrix"],
  },
  hill: {
    name: "Hill Cipher",
    desc: "Plaintext vectors are multiplied by an invertible key matrix mod 26. Invented by Lester Hill in 1929.",
    tags: ["Linear Algebra", "Matrix Multiplication", "Block"],
  },
  vigenere: {
    name: "Vigenère Cipher",
    desc: "Polyalphabetic cipher — applies a different Caesar shift per letter using a repeating keyword.",
    tags: ["Polyalphabetic", "Repeating Key", "Symmetric"],
  },
  vernam_otp: {
    name: "Vernam Cipher / One-Time Pad",
    desc: "XOR each byte with a key byte. With a truly random key as long as the message (OTP), it is information-theoretically secure.",
    tags: ["XOR Stream", "Perfect Secrecy (OTP)", "Shannon 1949"],
  },
  des: {
    name: "DES — Data Encryption Standard",
    desc: "64-bit block cipher, 16-round Feistel network, 56-bit effective key. US federal standard 1977–2000.",
    tags: ["Feistel Network", "16 Rounds", "FIPS 46-3"],
  },
  aes: {
    name: "AES — Advanced Encryption Standard",
    desc: "128-bit block, 10/12/14 rounds depending on key size (128/192/256-bit). Selected by NIST in 2001.",
    tags: ["Rijndael", "128/192/256-bit", "FIPS 197"],
  },
  rsa: {
    name: "RSA — Rivest–Shamir–Adleman",
    desc: "Public-key cryptosystem. Security rests on the hardness of integer factorization.",
    tags: ["Asymmetric", "Public-Key", "Modular Exponentiation"],
  },
};

// Shared state
let cipher   = "caesar";
let vernam   = "vernam";
let rsaReady = false;
let _aesBits = 128;

// ── Init ─────────────────────────────────────────────────
document.addEventListener("DOMContentLoaded", () => {
  ping();
  pick("caesar");
  bindGlobal();
});

async function ping() {
  const dot = document.getElementById("conn-dot");
  const lbl = document.getElementById("conn-lbl");
  try {
    const r = await fetch("/");
    if (r.ok) { dot.classList.add("on"); lbl.textContent = "server connected"; }
    else throw 0;
  } catch { lbl.textContent = "server offline"; }
}

// ── Cipher selection ──────────────────────────────────────
function pick(c) {
  cipher = c;
  document.querySelectorAll(".tab").forEach(el =>
    el.classList.toggle("active", el.dataset.cipher === c));
  renderInfo(c);
  renderParams(c);
  clearStatus();
  document.getElementById("out").value = "";
  document.getElementById("gen-key-box").innerHTML = "";
}

function renderInfo(c) {
  const m = META[c];
  document.getElementById("info-bar").innerHTML = `
    <div class="info-bar-name">${m.name}</div>
    <div class="info-bar-desc">${m.desc}</div>
    <div class="info-bar-tags">${m.tags.map(t => `<span class="tag">${t}</span>`).join("")}</div>`;
}

// ── Parameter panels ──────────────────────────────────────
function renderParams(c) {
  const el = document.getElementById("params");

  const field = (label, inner, hint = "") => `
    <div class="field">
      <label class="lbl">${label}</label>
      ${inner}
      ${hint ? `<div class="hint">${hint}</div>` : ""}
    </div>`;

  const textInput = (id, val, ph = "", extra = "") =>
    `<input type="text" id="${id}" value="${val}" placeholder="${ph}" spellcheck="false" autocomplete="off" ${extra} />`;

  const panels = {
    caesar: () => field("Shift (0 – 25)",
      `<input type="number" id="p-shift" value="3" min="0" max="25" />`,
      "Each letter shifts by this many positions."),

    playfair: () =>
      field("Keyword", textInput("p-key", "MONARCHY", "Alphabetic keyword…"), "Letters only · J is treated as I.") +
      `<div class="field" id="pf-mat-wrap" style="display:none">
        <label class="lbl">Key Matrix (5×5)</label>
        <div class="pf-matrix" id="pf-mat"></div>
      </div>`,

    hill: () => field("Key Matrix (3×3, mod 26)",
      `<div class="hill-grid">${[6,24,1,13,16,10,20,17,15].map((v,i) =>
        `<input type="number" class="hc" data-i="${i}" min="0" max="25" value="${v}" />`).join("")}</div>`,
      "Matrix must be invertible mod 26. det = 533 ≡ 1 (mod 26)."),

    vigenere: () => field("Keyword", textInput("p-key", "LEMON", "Alphabetic keyword…")),

    vernam_otp: () => `
      <div class="field">
        <label class="lbl">Mode</label>
        <div class="mode-row">
          <button class="mode-btn on" id="mb-v" onclick="setMode('vernam')">Vernam (repeating key)</button>
          <button class="mode-btn"    id="mb-o" onclick="setMode('otp')">One-Time Pad (auto key)</button>
        </div>
      </div>
      <div class="field" id="vk-field">
        <label class="lbl" id="vk-lbl">Key</label>
        ${textInput("p-key", "KEY", "Key string…")}
        <div class="hint" id="vk-hint">Vernam: key repeats if shorter than plaintext.</div>
      </div>`,

    des: () => field("Key — 16 hex chars (8 bytes)",
      textInput("p-key", "133457799BBCDFF1", "16 hex chars…", "maxlength='16'"),
      "Encrypt: plaintext → hex output.  Decrypt: paste hex ciphertext → plaintext."),

    aes: () => `
      <div class="field">
        <label class="lbl">Key Size</label>
        <div class="mode-row">
          <button class="mode-btn on" id="aes-128" onclick="setAESBits(128)">AES-128 (32 hex)</button>
          <button class="mode-btn"    id="aes-192" onclick="setAESBits(192)">AES-192 (48 hex)</button>
          <button class="mode-btn"    id="aes-256" onclick="setAESBits(256)">AES-256 (64 hex)</button>
        </div>
      </div>` +
      field("Key",
        textInput("p-key", "2B7E151628AED2A6ABF7158809CF4F3C", "32 hex chars…", "id='aes-key-input' maxlength='64'"),
        "Encrypt: plaintext → hex output.  Decrypt: paste hex ciphertext → plaintext."),

    rsa: () => `
      <div class="rsa-box">
        <div class="rsa-box-title">RSA Key Pair</div>
        <div class="rsa-info" id="rsa-info">No key pair generated yet.</div>
        <div class="rsa-gen-row">
          <select id="rsa-bits" style="width:auto">
            <option value="256">256-bit (fast)</option>
            <option value="512" selected>512-bit</option>
            <option value="1024">1024-bit (~1 min)</option>
          </select>
          <button class="rsa-gen-btn" id="rsa-btn" onclick="genRSA()">Generate Key Pair</button>
        </div>
      </div>
      <div class="hint">Encrypt with public key → integer ciphertext.  Decrypt with private key → plaintext.</div>`,
  };

  el.innerHTML = (panels[c] ?? (() => ""))();
}

function setMode(m) {
  vernam = m;
  document.getElementById("mb-v").classList.toggle("on", m === "vernam");
  document.getElementById("mb-o").classList.toggle("on", m === "otp");
  const lbl   = document.getElementById("vk-lbl");
  const hint  = document.getElementById("vk-hint");
  const input = document.getElementById("p-key");
  if (m === "otp") {
    lbl.textContent  = "OTP Key (hex)";
    hint.textContent = "Encrypt: leave blank (auto-generated). Decrypt: paste the generated hex key.";
    if (input.value === "KEY") input.value = "";
    input.placeholder = "Auto-generated on Encrypt…";
  } else {
    lbl.textContent  = "Key";
    hint.textContent = "Vernam: key repeats if shorter than plaintext.";
    if (input.value === "") input.value = "KEY";
    input.placeholder = "Key string…";
  }
}

const AES_DEFAULTS = {
  128: "2B7E151628AED2A6ABF7158809CF4F3C",
  192: "8E73B0F7DA0E6452C810F32B809079E562F8EAD2522C6B7B",
  256: "603DEB1015CA71BE2B73AEF0857D77811F352C073B6108D72D9810A30914DFE4",
};

function setAESBits(bits) {
  _aesBits = bits;
  [128, 192, 256].forEach(b =>
    document.getElementById(`aes-${b}`)?.classList.toggle("on", b === bits));
  const inp = document.getElementById("aes-key-input") || document.getElementById("p-key");
  const lengths = { 128: 32, 192: 48, 256: 64 };
  inp.maxLength   = lengths[bits];
  inp.placeholder = `${lengths[bits]} hex chars…`;
  inp.value = AES_DEFAULTS[bits];
}

// ── RSA key generation ────────────────────────────────────
async function genRSA() {
  const btn  = document.getElementById("rsa-btn");
  const bits = +document.getElementById("rsa-bits").value;
  btn.disabled = true;
  btn.innerHTML = `<span class="spin"></span> Generating ${bits}-bit primes…`;
  try {
    const res  = await fetch("/api/rsa/generate", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ bits }),
    });
    const data = await res.json();
    if (data.error) throw new Error(data.error);
    rsaReady = true;
    document.getElementById("rsa-info").innerHTML =
      `size: ${data.key_size} bits &nbsp; e: ${data.e}<br>n: ${data.n_preview}`;
    showStatus("Key pair generated.", "success");
  } catch(e) { showStatus(e.message, "err"); }
  finally {
    btn.disabled = false;
    btn.textContent = "Generate Key Pair";
  }
}

// ── Event bindings ────────────────────────────────────────
function bindGlobal() {
  document.querySelectorAll(".tab").forEach(b =>
    b.addEventListener("click", () => pick(b.dataset.cipher)));

  document.getElementById("enc-btn").addEventListener("click", () => run("encrypt"));
  document.getElementById("dec-btn").addEventListener("click", () => run("decrypt"));

  document.getElementById("swap-btn").addEventListener("click", () => {
    const i = document.getElementById("inp");
    const o = document.getElementById("out");
    [i.value, o.value] = [o.value, i.value];
  });

  document.getElementById("clear-btn").addEventListener("click", () => {
    document.getElementById("inp").value = "";
    document.getElementById("out").value = "";
    document.getElementById("gen-key-box").innerHTML = "";
    clearStatus();
  });

  document.getElementById("copy-in").addEventListener("click",  () => copyField("inp",  "copy-in"));
  document.getElementById("copy-out").addEventListener("click", () => copyField("out", "copy-out"));
}

// ── Run cipher ────────────────────────────────────────────
async function run(op) {
  let text = document.getElementById("inp").value;
  if (!text.trim()) { showStatus("Please enter some text first.", "err"); return; }

  if (op === "decrypt") {
    if (["des", "aes", "vernam_otp"].includes(cipher)) {
      if (!/^[0-9a-fA-F\s]+$/.test(text)) {
        showStatus(`Decryption for ${META[cipher].name} requires a valid hex string.`, "err"); return;
      }
      text = text.replace(/\s/g, "");
      if (text.length % 2 !== 0) {
        showStatus("Ciphertext hex string must have an even number of characters.", "err"); return;
      }
    } else if (cipher === "rsa") {
      if (!/^\s*\d+\s*$/.test(text)) {
        showStatus("RSA decryption requires a numeric integer.", "err"); return;
      }
      text = text.trim();
    }
  }

  const payload = buildPayload(op, text);
  if (!payload) return;

  setButtons(true);
  try {
    const res  = await fetch("/api/cipher", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    const data = await res.json();

    if (data.error) {
      showStatus(data.error, "err");
    } else {
      document.getElementById("out").value = data.output ?? "";
      document.getElementById("out-lbl").textContent = op === "encrypt" ? "Ciphertext" : "Plaintext";

      if (data.matrix) showPFMatrix(data.matrix);

      if (data.generated_key) {
        document.getElementById("gen-key-box").innerHTML =
          `<div class="gen-key">
            <b>Generated OTP key (hex):</b><br>${data.generated_key}
            <div style="margin-top:.5rem">
              <button class="copy-btn" onclick="useOTPKey('${data.generated_key}')">use for decryption →</button>
            </div>
            <div style="margin-top:.35rem; font-size:11px; color:var(--muted)">Save this — it's the only key that can decrypt the output.</div>
          </div>`;
      } else {
        document.getElementById("gen-key-box").innerHTML = "";
      }

      showStatus(`${op === "encrypt" ? "Encrypted" : "Decrypted"} successfully.`, "success");
    }
  } catch(e) {
    showStatus(`Network error: ${e.message} — is the server running?`, "err");
  }
  setButtons(false);
}

function useOTPKey(key) {
  document.getElementById("p-key").value = key;
  const i = document.getElementById("inp");
  const o = document.getElementById("out");
  i.value = o.value;
  o.value = "";
  document.getElementById("gen-key-box").innerHTML = "";
  showStatus("Moved ciphertext to input and filled key.", "success");
}

function buildPayload(op, text) {
  const base = { cipher, operation: op, text };

  switch (cipher) {
    case "caesar":
      return { ...base, key: document.getElementById("p-shift").value };

    case "playfair":
    case "vigenere": {
      const k = document.getElementById("p-key").value.trim();
      if (!k) { showStatus("Please enter a keyword.", "err"); return null; }
      return { ...base, key: k };
    }

    case "hill": {
      const vals = [...document.querySelectorAll(".hc")].map(i => +i.value || 0);
      const mat  = [[vals[0],vals[1],vals[2]],[vals[3],vals[4],vals[5]],[vals[6],vals[7],vals[8]]];
      return { ...base, key: JSON.stringify(mat) };
    }

    case "vernam_otp": {
      const vk = document.getElementById("p-key")?.value ?? "";
      if (op === "decrypt" && vernam === "otp") {
        const clean = vk.replace(/\s/g, "");
        if (!/^[0-9a-fA-F]+$/.test(clean)) { showStatus("OTP key must be a valid hex string.", "err"); return null; }
        if (clean.length % 2 !== 0)         { showStatus("OTP hex key must have an even number of characters.", "err"); return null; }
      }
      return { ...base, key: vk, params: { mode: vernam } };
    }

    case "des": {
      const k = (document.getElementById("p-key").value || "").replace(/\s/g, "").toUpperCase();
      if (k.length !== 16)          { showStatus("DES key must be exactly 16 hex characters (8 bytes).", "err"); return null; }
      if (!/^[0-9A-F]+$/.test(k))  { showStatus("Key must be a valid hex string.", "err"); return null; }
      return { ...base, key: k };
    }

    case "aes": {
      const k    = (document.getElementById("p-key").value || "").replace(/\s/g, "").toUpperCase();
      const need = { 128: 32, 192: 48, 256: 64 }[_aesBits];
      if (k.length !== need)        { showStatus(`AES-${_aesBits} key must be exactly ${need} hex characters (${need/2} bytes).`, "err"); return null; }
      if (!/^[0-9A-F]+$/.test(k))  { showStatus("Key must be a valid hex string.", "err"); return null; }
      return { ...base, key: k };
    }

    case "rsa":
      if (!rsaReady) { showStatus("Generate RSA keys first.", "err"); return null; }
      return { ...base, key: "" };

    default:
      return base;
  }
}

// ── Helpers ───────────────────────────────────────────────
function showPFMatrix(matrix) {
  const wrap = document.getElementById("pf-mat-wrap");
  const el   = document.getElementById("pf-mat");
  if (!wrap || !el) return;
  wrap.style.display = "";
  el.innerHTML = matrix.flat().map(ch => `<div class="pf-cell">${ch}</div>`).join("");
}

let _sTimer = null;
function showStatus(msg, type) {
  const el = document.getElementById("status");
  el.className  = `status ${type}`;
  el.textContent = (type === "err" ? "✕ " : "✓ ") + msg;
  if (_sTimer) clearTimeout(_sTimer);
  if (type === "success") _sTimer = setTimeout(clearStatus, 4000);
}
function clearStatus() {
  document.getElementById("status").className = "status idle";
}

function copyField(id, btnId) {
  const val = document.getElementById(id).value;
  if (!val) return;
  navigator.clipboard.writeText(val).then(() => {
    const btn  = document.getElementById(btnId);
    const orig = btn.textContent;
    btn.textContent = "copied!";
    btn.classList.add("ok");
    setTimeout(() => { btn.textContent = orig; btn.classList.remove("ok"); }, 1600);
  }).catch(() => showStatus("Clipboard access denied.", "err"));
}

function setButtons(disabled) {
  ["enc-btn", "dec-btn"].forEach(id =>
    document.getElementById(id).disabled = disabled);
}
