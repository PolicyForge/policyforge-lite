// PolicyForge Lite v0.2 (static)
// Baseline: SafeBrowsing (Chrome) + SmartScreen (Edge)
// Extensions: allowlist/blocklist/forcelist with download/export helpers

function $(id){ return document.getElementById(id); }

const state = { tab: "baseline" };

function setTab(tab){
  state.tab = tab;

  document.querySelectorAll(".tab").forEach(btn => {
    const isActive = btn.dataset.tab === tab;
    btn.classList.toggle("active", isActive);
    btn.setAttribute("aria-selected", isActive ? "true" : "false");
  });

  document.querySelectorAll(".baseline-only").forEach(el => el.classList.toggle("hidden", tab !== "baseline"));
  document.querySelectorAll(".extensions-only").forEach(el => el.classList.toggle("hidden", tab !== "extensions"));

  renderEmptyOutputs();
  updateUpdateUrlDefault();
}

function updateUpdateUrlDefault(){
  if(state.tab !== "extensions") return;
  const browser = $("browser").value;
  const defaultUrl = browser === "chrome"
    ? "https://clients2.google.com/service/update2/crx"
    : "https://edge.microsoft.com/extensionwebstorebase/v1/crx";
  const cur = $("updateUrl").value.trim();
  if(!cur) $("updateUrl").value = defaultUrl;
}

function normalizeIds(raw){
  const lines = raw
    .split(/\r?\n/)
    .flatMap(l => l.split(","))
    .map(s => s.trim())
    .filter(Boolean);

  const cleaned = [];
  const warnings = [];
  const reId = /^[a-p]{32}$/;

  for(const id of lines){
    cleaned.push(id);
    if(!reId.test(id)){
      warnings.push(`"${id}" doesn't look like a standard extension ID (expected 32 chars a–p).`);
    }
  }
  const uniq = [...new Set(cleaned)];
  return { ids: uniq, warnings };
}

function jsonPretty(obj){ return JSON.stringify(obj, null, 2); }

function regEscape(str){
  return String(str).replace(/\\/g, "\\\\").replace(/"/g, '\\"');
}

function buildRegList(rootKey, listPolicyName, items){
  const lines = [];
  lines.push("Windows Registry Editor Version 5.00");
  lines.push("");
  const subKey = `${rootKey}\\${listPolicyName}`;
  lines.push(`[${subKey}]`);
  lines.push("");
  items.forEach((val, idx) => {
    const n = idx + 1;
    lines.push(`"${n}"="${regEscape(val)}"`);
  });
  lines.push("");
  return lines.join("\r\n");
}

function buildBaseline(browser, level){
  if(browser === "chrome"){
    const sb = level === "standard" ? 2 : 1; // 1=Standard protection, 2=Enhanced protection
    const json = { SafeBrowsingProtectionLevel: sb };
    const hex = sb.toString(16).padStart(8,"0");
    const reg = [
      "Windows Registry Editor Version 5.00",
      "",
      `[HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Google\\Chrome]`,
      `"SafeBrowsingProtectionLevel"=dword:${hex}`,
      ""
    ].join("\r\n");
    return {
      out1: { title: "Chrome policy (JSON)", sub: `SafeBrowsingProtectionLevel = ${sb}`, filename: `chrome-baseline-${level}.json`, text: jsonPretty(json) },
      out2: { title: "Chrome policy (Windows Registry .reg)", sub: `HKLM Policies\\Google\\Chrome`, filename: `chrome-baseline-${level}.reg`, text: reg },
      showOut2: true
    };
  }

  // Edge baseline: SmartScreen
  const regLines = [
    "Windows Registry Editor Version 5.00",
    "",
    `[HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Microsoft\\Edge]`,
    `"SmartScreenEnabled"=dword:00000001`,
    `"SmartScreenPuaEnabled"=dword:00000001`,
    ""
  ].join("\r\n");
  return {
    out1: { title: "Edge policy (Windows Registry .reg)", sub: "SmartScreenEnabled=1, SmartScreenPuaEnabled=1", filename: `edge-baseline-${level}.reg`, text: regLines },
    out2: { title: "Notes", sub: "Verify in edge://policy", filename: `edge-baseline-${level}-notes.txt`, text: "Baseline includes SmartScreenEnabled and SmartScreenPuaEnabled set to 1.\nVerify in edge://policy after applying.\n" },
    showOut2: true
  };
}

function buildExtensions(browser, action, idsRaw, updateUrlRaw){
  const { ids, warnings } = normalizeIds(idsRaw);
  const warnText = warnings.length ? ("Warnings:\n- " + warnings.join("\n- ") + "\n\n") : "";

  if(ids.length === 0){
    return {
      out1: { title: "Nothing to generate", sub: "Paste at least one extension ID.", filename: "no-extensions.txt", text: "Paste one or more extension IDs (one per line) and click Generate." },
      out2: { title: "Help", sub: "Example ID", filename: "example.txt", text: "Example extension ID: ghbmnnjooekpmoecnnnilnnbdlolhkhi\n" },
      showOut2: true
    };
  }

  const policyName =
    action === "allowlist" ? "ExtensionInstallAllowlist" :
    action === "blocklist" ? "ExtensionInstallBlocklist" :
    "ExtensionInstallForcelist";

  if(browser === "chrome"){
    if(action === "forcelist"){
      const updateUrl = (updateUrlRaw || "").trim() || "https://clients2.google.com/service/update2/crx";
      const list = ids.map(id => `${id};${updateUrl}`);
      const json = { [policyName]: list };
      const reg = buildRegList("HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Google\\Chrome", policyName, list);
      return {
        out1: { title: "Chrome extensions policy (JSON)", sub: `${policyName} (${ids.length})`, filename: `chrome-${policyName}.json`, text: warnText + jsonPretty(json) },
        out2: { title: "Chrome extensions policy (Windows Registry .reg)", sub: `HKLM Policies\\Google\\Chrome\\${policyName}`, filename: `chrome-${policyName}.reg`, text: reg },
        showOut2: true
      };
    }
    const json = { [policyName]: ids };
    const reg = buildRegList("HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Google\\Chrome", policyName, ids);
    return {
      out1: { title: "Chrome extensions policy (JSON)", sub: `${policyName} (${ids.length})`, filename: `chrome-${policyName}.json`, text: warnText + jsonPretty(json) },
      out2: { title: "Chrome extensions policy (Windows Registry .reg)", sub: `HKLM Policies\\Google\\Chrome\\${policyName}`, filename: `chrome-${policyName}.reg`, text: reg },
      showOut2: true
    };
  }

  // Edge (Windows): registry policies
  if(action === "forcelist"){
    const updateUrl = (updateUrlRaw || "").trim() || "https://edge.microsoft.com/extensionwebstorebase/v1/crx";
    const list = ids.map(id => `${id};${updateUrl}`);
    const reg = buildRegList("HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Microsoft\\Edge", policyName, list);
    return {
      out1: { title: "Edge extensions policy (Windows Registry .reg)", sub: `${policyName} (${ids.length})`, filename: `edge-${policyName}.reg`, text: warnText + reg },
      out2: { title: "Notes", sub: "Verify in edge://policy", filename: `edge-${policyName}-notes.txt`, text: warnText + "Apply the .reg file (admin).\nThen open edge://policy and click Reload.\n\nForce-install format: extension_id;update_url\nCommon Edge Add-ons update URL: https://edge.microsoft.com/extensionwebstorebase/v1/crx\n" },
      showOut2: true
    };
  }

  const reg = buildRegList("HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Microsoft\\Edge", policyName, ids);
  return {
    out1: { title: "Edge extensions policy (Windows Registry .reg)", sub: `${policyName} (${ids.length})`, filename: `edge-${policyName}.reg`, text: warnText + reg },
    out2: { title: "Notes", sub: "Verify in edge://policy", filename: `edge-${policyName}-notes.txt`, text: warnText + "If you block all extensions (blocklist '*'), add allowed extensions to ExtensionInstallAllowlist.\nVerify in edge://policy.\n" },
    showOut2: true
  };
}

function renderEmptyOutputs(){
  $("outTitle1").textContent = "Policy file";
  $("outSub1").textContent = "—";
  $("out1").textContent = "Click Generate to create outputs.";
  $("outTitle2").textContent = "Optional (Windows Registry)";
  $("outSub2").textContent = "—";
  $("out2").textContent = "—";
  $("optionalOutWrap").classList.remove("hidden");
}

function renderOutputs(payload){
  $("outTitle1").textContent = payload.out1.title;
  $("outSub1").textContent = payload.out1.sub;
  $("out1").textContent = payload.out1.text;
  $("out1").dataset.filename = payload.out1.filename;

  if(payload.showOut2){
    $("optionalOutWrap").classList.remove("hidden");
    $("outTitle2").textContent = payload.out2.title;
    $("outSub2").textContent = payload.out2.sub;
    $("out2").textContent = payload.out2.text;
    $("out2").dataset.filename = payload.out2.filename;
  } else {
    $("optionalOutWrap").classList.add("hidden");
  }
}

function downloadText(text, filename){
  const blob = new Blob([text], { type: "text/plain;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename || "policy.txt";
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 500);
}

function copyText(text){
  navigator.clipboard.writeText(text).catch(() => {
    const ta = document.createElement("textarea");
    ta.value = text;
    document.body.appendChild(ta);
    ta.select();
    document.execCommand("copy");
    ta.remove();
  });
}

function onGenerate(){
  const browser = $("browser").value;

  if(state.tab === "baseline"){
    const level = $("level").value;
    renderOutputs(buildBaseline(browser, level));
    location.hash = "#outputs";
    return;
  }

  // extensions
  const action = $("extAction").value;
  const ids = $("extIds").value;
  const updateUrl = $("updateUrl").value;
  renderOutputs(buildExtensions(browser, action, ids, updateUrl));
  location.hash = "#outputs";
}

function onReset(){
  $("level").value = "basic";
  $("extAction").value = "blocklist";
  $("extIds").value = "";
  $("updateUrl").value = "";
  renderEmptyOutputs();
  updateUpdateUrlDefault();
}

function wireOutputButtons(){
  document.querySelectorAll("[data-copy]").forEach(btn => {
    btn.addEventListener("click", () => {
      const targetId = btn.dataset.copy;
      copyText($(targetId).textContent || "");
      btn.textContent = "Copied";
      setTimeout(() => btn.textContent = "Copy", 900);
    });
  });

  document.querySelectorAll("[data-download]").forEach(btn => {
    btn.addEventListener("click", () => {
      const targetId = btn.dataset.download;
      const pre = $(targetId);
      downloadText(pre.textContent || "", pre.dataset.filename || "policy.txt");
    });
  });
}

function init(){
  document.querySelectorAll(".tab").forEach(btn => btn.addEventListener("click", () => setTab(btn.dataset.tab)));
  $("browser").addEventListener("change", () => { updateUpdateUrlDefault(); renderEmptyOutputs(); });
  $("extAction").addEventListener("change", () => { updateUpdateUrlDefault(); renderEmptyOutputs(); });

  $("generateBtn").addEventListener("click", onGenerate);
  $("resetBtn").addEventListener("click", onReset);

  wireOutputButtons();
  setTab("baseline");
  renderEmptyOutputs();
  updateUpdateUrlDefault();
}

init();
