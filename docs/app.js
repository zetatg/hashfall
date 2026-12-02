import { humanCount, humanTime, keyspaceSize } from "./hashfall.js";

const $ = (id) => document.getElementById(id);
const enc = new TextEncoder();
const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");

// A compact built-in list for the browser (the CLI ships a bigger one).
const COMMON = ("123456 password 123456789 12345678 12345 qwerty 1234567 111111 123123 abc123 1234 " +
  "password1 iloveyou 1q2w3e4r 000000 qwerty123 dragon sunshine princess letmein 654321 monkey " +
  "1qaz2wsx 123321 qwertyuiop superman admin welcome login master hello freedom whatever qazwsx " +
  "trustno1 hunter2 baseball football soccer shadow computer jordan hunter harley batman charlie " +
  "robert thomas hockey ranger daniel starwars summer cheese ginger access secret ashley buster " +
  "pepper jessica passw0rd p@ssw0rd admin123 root changeme default guest test123").split(" ");

async function sha256(text) { return hex(await crypto.subtle.digest("SHA-256", enc.encode(text))); }

async function pbkdf2(text, salt, iterations) {
  const key = await crypto.subtle.importKey("raw", enc.encode(text), "PBKDF2", false, ["deriveBits"]);
  return hex(await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt, iterations }, key, 256));
}

let worker1, worker2;
function stopWorkers() { [worker1, worker2].forEach((w) => w && w.terminate()); }

function planFromUI() {
  const mode = document.querySelector('input[name=mode]:checked').value;
  if (mode === "dict") return { kind: "words", mangle: true, approxSize: COMMON.length * 38 };
  return { kind: "brute", sets: "ld", max: 6, min: 1, approxSize: keyspaceSize("abcdefghijklmnopqrstuvwxyz0123456789", 6) };
}

function attack(target, algo, plan, els, limit, onDone) {
  const worker = new Worker("worker.js", { type: "module" });
  els.status.textContent = "cracking…";
  els.status.className = "big running";
  worker.postMessage({ target, algo, plan, words: COMMON, limit });
  worker.onmessage = (e) => {
    const d = e.data;
    if (d.progress) {
      els.line.textContent = `${humanCount(d.guesses)} guesses · ${humanCount(d.guesses / d.seconds)}/s · trying "${d.last}"`;
      const denom = els.bar.id === "slowBar" ? 300 : plan.approxSize;
      els.bar.style.width = `${Math.min(100, (d.guesses / denom) * 100)}%`;
    } else if (d.done) {
      if (d.found !== null) {
        els.status.textContent = `cracked: "${d.found}"`;
        els.status.className = "big cracked";
        els.bar.style.width = "100%"; els.bar.style.background = "var(--bad)";
        els.line.textContent = `Took ${humanTime(d.seconds)} and ${humanCount(d.guesses)} guesses (${humanCount(d.guesses / d.seconds)}/s).`;
      } else {
        els.status.textContent = "survived";
        els.status.className = "big safe";
        els.bar.style.width = "100%"; els.bar.style.background = "var(--ok)";
        const rate = d.guesses / d.seconds || 1;
        if (d.exhausted) {
          els.line.textContent = `Not found. ${humanCount(d.guesses)} guesses at only ${humanCount(rate)}/s.`;
        } else {
          const proj = (plan.approxSize - d.guesses) / rate;
          els.line.textContent = `Only ${humanCount(rate)} guesses/sec. Finishing this attack would take about ${humanTime(proj)}.`;
        }
      }
      worker.terminate();
      onDone(d);
    }
  };
  return worker;
}

async function run() {
  stopWorkers();
  const pw = $("pw").value;
  if (!pw) return;
  $("go").disabled = true;
  $("verdict").textContent = "";
  for (const p of ["fast", "slow"]) {
    $(p + "Bar").style.width = "0";
    $(p + "Bar").style.background = "var(--accent)";
    $(p + "Line").textContent = "";
  }
  const plan = planFromUI();

  const fastHash = await sha256(pw);
  $("fastHash").textContent = fastHash;
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iterations = 200000;
  const slowTarget = `pbkdf2$${iterations}$${[...salt].map((b) => b.toString(16).padStart(2, "0")).join("")}$` + await pbkdf2(pw, salt, iterations);
  $("slowHash").textContent = slowTarget.slice(0, 54) + "…";

  const results = {};
  const done = (which) => (d) => {
    results[which] = d;
    if (results.fast && results.slow) {
      $("go").disabled = false;
      const f = results.fast, s = results.slow;
      const fr = f.guesses / f.seconds, sr = s.guesses / s.seconds || 1;
      if (f.found && !s.found) {
        $("verdict").innerHTML = `Same password. SHA-256 fell in <b>${humanTime(f.seconds)}</b>. PBKDF2 was guessed about <b>${humanCount(fr / sr)}×</b> slower, so the same attack on it would take far longer.`;
      } else if (f.found && s.found) {
        $("verdict").textContent = `Both cracked — but PBKDF2 took ${humanTime(s.seconds)} vs SHA-256's ${humanTime(f.seconds)}. Now imagine a billion stolen hashes.`;
      } else {
        $("verdict").textContent = "Neither cracked with this attack. Try the common-password list, or a weaker password.";
      }
    }
  };
  const fastLimit = plan.kind === "brute" ? 5_000_000 : null;
  const slowLimit = 300;  // PBKDF2 is slow on purpose; a few hundred guesses is enough to measure the rate
  worker1 = attack(fastHash, "sha256", plan, { status: $("fastStatus"), bar: $("fastBar"), line: $("fastLine") }, fastLimit, done("fast"));
  worker2 = attack(slowTarget, "pbkdf2", plan, { status: $("slowStatus"), bar: $("slowBar"), line: $("slowLine") }, slowLimit, done("slow"));
}

$("go").addEventListener("click", run);
$("pw").addEventListener("keydown", (e) => { if (e.key === "Enter") run(); });
