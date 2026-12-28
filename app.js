(() => {
  "use strict";

  const APP_VERSION = "3.0.0";
  const SCHEMA_VERSION = 3;
  const VAULT_KEY = "guessing_league_vault_v3";
  const BACKUP_KEY = "guessing_league_vault_backup_pre_migration";
  const LEGACY_KEYS = ["guessing_league_v2", "guessing_league_v1", "guessing_league_data"];
  const SESSION_KEY = "guessing_league_session_v3";
  const IDB_NAME = "GuessingLeagueVaultDB";
  const IDB_STORE = "snapshots";
  const PBKDF2_ITERATIONS = 150000;
  const MAX_SPECIALS_PER_ROUND = 2;

  const LEAGUE_LABELS = Object.assign(Object.create(null), {
    PD: "ספרדית",
    PL: "אנגלית",
    IL: "ליגת העל",
    SPECIAL: "ספיישל"
  });

  const ALLOWED_LEAGUES = new Set(["PD", "PL", "IL"]);
  const ALLOWED_STATUSES = new Set(["SCHEDULED", "LOCKED", "FINISHED"]);
  const FORBIDDEN_KEYS = new Set(["__proto__", "constructor", "prototype"]);
  const ID_RE = /^[A-Za-z0-9_-]{1,64}$/;
  const USER_RE = /^[A-Za-z0-9_\u0590-\u05FF .-]{2,24}$/;

  let vaultEnvelope = null;
  let currentSession = null;
  let idbStatus = "לא נבדק";
  let remoteAutoMeta = { updatedAt: null, source: "local" };

  function $(id) {
    return document.getElementById(id);
  }

  function hasWebCrypto() {
    return Boolean(window.crypto && window.crypto.subtle && window.crypto.getRandomValues);
  }

  function stripControlChars(value, maxLen) {
    const str = String(value ?? "");
    let cleaned = "";
    for (let i = 0; i < str.length && cleaned.length < maxLen; i++) {
      const code = str.charCodeAt(i);
      if (code >= 32 && code !== 127) {
        cleaned += str[i];
      }
    }
    return cleaned.trim();
  }

  function sanitizeObject(value, depth = 0) {
    if (depth > 10 || value === null || value === undefined) {
      return value === undefined ? null : value;
    }
    if (typeof value === "string" || typeof value === "boolean") {
      return value;
    }
    if (typeof value === "number") {
      return Number.isFinite(value) ? value : 0;
    }
    if (Array.isArray(value)) {
      return value.map((item) => sanitizeObject(item, depth + 1));
    }
    if (typeof value === "object") {
      const clean = Object.create(null);
      for (const [k, v] of Object.entries(value)) {
        if (!FORBIDDEN_KEYS.has(k)) {
          clean[k] = sanitizeObject(v, depth + 1);
        }
      }
      return clean;
    }
    return null;
  }

  function safeJsonParse(rawText) {
    const parsed = JSON.parse(rawText, (key, val) => {
      if (FORBIDDEN_KEYS.has(key)) {
        return undefined;
      }
      return val;
    });
    return sanitizeObject(parsed);
  }

  function toPlain(obj) {
    return JSON.parse(JSON.stringify(obj));
  }

  function canonicalStringify(value) {
    if (value === null || typeof value !== "object") {
      return JSON.stringify(value);
    }
    if (Array.isArray(value)) {
      return "[" + value.map(canonicalStringify).join(",") + "]";
    }
    const keys = Object.keys(value).filter((k) => !FORBIDDEN_KEYS.has(k)).sort();
    return "{" + keys.map((k) => JSON.stringify(k) + ":" + canonicalStringify(value[k])).join(",") + "}";
  }

  function bytesToHex(bytes) {
    return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  }

  function hexToBytes(hex) {
    if (typeof hex !== "string" || hex.length === 0 || hex.length % 2 !== 0 || !/^[0-9a-f]+$/i.test(hex)) {
      return null;
    }
    const out = new Uint8Array(hex.length / 2);
    for (let i = 0; i < out.length; i++) {
      out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
    }
    return out;
  }

  function timingSafeEqualHex(a, b) {
    if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) {
      return false;
    }
    let diff = 0;
    for (let i = 0; i < a.length; i++) {
      diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
    }
    return diff === 0;
  }

  async function sha256Hex(text) {
    const data = new TextEncoder().encode(text);
    const digest = await window.crypto.subtle.digest("SHA-256", data);
    return bytesToHex(new Uint8Array(digest));
  }

  async function hashPasswordPBKDF2(password, saltHex = null, iterations = PBKDF2_ITERATIONS) {
    const saltBytes = saltHex ? hexToBytes(saltHex) : window.crypto.getRandomValues(new Uint8Array(16));
    if (!saltBytes) {
      throw new Error("Salt לא תקין");
    }
    const keyMaterial = await window.crypto.subtle.importKey(
      "raw",
      new TextEncoder().encode(password),
      { name: "PBKDF2" },
      false,
      ["deriveBits"]
    );
    const derived = await window.crypto.subtle.deriveBits(
      {
        name: "PBKDF2",
        salt: saltBytes,
        iterations,
        hash: "SHA-256"
      },
      keyMaterial,
      256
    );
    return {
      salt: bytesToHex(saltBytes),
      iterations,
      hash: bytesToHex(new Uint8Array(derived))
    };
  }

  function randomId(prefix) {
    const rand = window.crypto.getRandomValues(new Uint8Array(8));
    return prefix + "_" + bytesToHex(rand);
  }

  function normalizeScore(val) {
    if (val === null || val === undefined || val === "") {
      return null;
    }
    const num = Number(val);
    if (!Number.isInteger(num) || num < 0 || num > 99) {
      return null;
    }
    return num;
  }

  function normalizeKickoff(val) {
    const str = stripControlChars(val, 40);
    const parsed = Date.parse(str);
    if (Number.isNaN(parsed)) {
      return null;
    }
    return new Date(parsed).toISOString();
  }

  function localInputToIso(val) {
    if (!val) return null;
    const d = new Date(val);
    return Number.isNaN(d.getTime()) ? null : d.toISOString();
  }

  function validateMatch(raw, isSpecial) {
    if (!raw || typeof raw !== "object") {
      return null;
    }
    const id = stripControlChars(raw.id, 64);
    if (!ID_RE.test(id)) {
      return null;
    }
    const homeTeam = stripControlChars(raw.homeTeam, 40);
    const awayTeam = stripControlChars(raw.awayTeam, 40);
    if (!homeTeam || !awayTeam) {
      return null;
    }
    const round = Number(raw.round);
    if (!Number.isInteger(round) || round < 1 || round > 99) {
      return null;
    }
    const kickoff = normalizeKickoff(raw.kickoff);
    if (!kickoff) {
      return null;
    }
    const status = ALLOWED_STATUSES.has(raw.status) ? raw.status : "SCHEDULED";
    const league = isSpecial ? "SPECIAL" : (ALLOWED_LEAGUES.has(raw.league) ? raw.league : null);
    if (!league) {
      return null;
    }
    const scoreHome = normalizeScore(raw.scoreHome);
    const scoreAway = normalizeScore(raw.scoreAway);
    const label = isSpecial ? stripControlChars(raw.label || "משחק ספיישל", 40) : "";

    return {
      id,
      league,
      round,
      homeTeam,
      awayTeam,
      kickoff,
      status: scoreHome !== null && scoreAway !== null && status === "SCHEDULED" ? "FINISHED" : status,
      scoreHome,
      scoreAway,
      manualLock: Boolean(raw.manualLock),
      label,
      isSpecial: Boolean(isSpecial)
    };
  }

  function emptyVaultData() {
    return {
      users: [],
      leagueMatches: [],
      specialMatches: [],
      predictions: Object.create(null),
      settings: {
        lastRemoteSync: null
      }
    };
  }

  function normalizeVaultData(raw) {
    const data = emptyVaultData();
    if (!raw || typeof raw !== "object") {
      return data;
    }
    if (Array.isArray(raw.users)) {
      const seen = new Set();
      for (const u of raw.users) {
        if (!u || typeof u !== "object") continue;
        const username = stripControlChars(u.username, 24);
        const key = username.toLowerCase();
        if (!USER_RE.test(username) || seen.has(key)) continue;
        if (!u.salt || !u.hash || !Number.isInteger(u.iterations) || u.iterations < 50000) continue;
        seen.add(key);
        data.users.push({
          id: ID_RE.test(String(u.id || "")) ? String(u.id) : randomId("u"),
          username,
          role: u.role === "admin" ? "admin" : "player",
          salt: String(u.salt),
          iterations: u.iterations,
          hash: String(u.hash),
          createdAt: normalizeKickoff(u.createdAt) || new Date().toISOString()
        });
      }
    }
    if (Array.isArray(raw.leagueMatches)) {
      const map = new Map();
      for (const m of raw.leagueMatches) {
        const vm = validateMatch(m, false);
        if (vm) map.set(vm.id, vm);
      }
      data.leagueMatches = Array.from(map.values());
    }
    if (Array.isArray(raw.specialMatches)) {
      const map = new Map();
      for (const m of raw.specialMatches) {
        const vm = validateMatch(m, true);
        if (vm) map.set(vm.id, vm);
      }
      data.specialMatches = Array.from(map.values());
    }
    if (raw.predictions && typeof raw.predictions === "object" && !Array.isArray(raw.predictions)) {
      for (const [matchId, userMap] of Object.entries(raw.predictions)) {
        if (!ID_RE.test(matchId) || FORBIDDEN_KEYS.has(matchId) || !userMap || typeof userMap !== "object") {
          continue;
        }
        const cleanUsers = Object.create(null);
        for (const [userId, pred] of Object.entries(userMap)) {
          if (!ID_RE.test(userId) || FORBIDDEN_KEYS.has(userId) || !pred || typeof pred !== "object") {
            continue;
          }
          const h = normalizeScore(pred.home);
          const a = normalizeScore(pred.away);
          if (h !== null && a !== null) {
            cleanUsers[userId] = {
              home: h,
              away: a,
              updatedAt: normalizeKickoff(pred.updatedAt) || new Date().toISOString()
            };
          }
        }
        if (Object.keys(cleanUsers).length > 0) {
          data.predictions[matchId] = cleanUsers;
        }
      }
    }
    if (raw.settings && typeof raw.settings === "object") {
      data.settings.lastRemoteSync = normalizeKickoff(raw.settings.lastRemoteSync);
    }
    return data;
  }

  function openIDB() {
    return new Promise((resolve, reject) => {
      if (!("indexedDB" in window)) {
        reject(new Error("IndexedDB לא נתמך בדפדפן"));
        return;
      }
      const req = window.indexedDB.open(IDB_NAME, 1);
      req.onupgradeneeded = () => {
        const db = req.result;
        if (!db.objectStoreNames.contains(IDB_STORE)) {
          db.createObjectStore(IDB_STORE);
        }
      };
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error || new Error("שגיאה בפתיחת IndexedDB"));
    });
  }

  async function idbGet(key) {
    try {
      const db = await openIDB();
      return await new Promise((resolve, reject) => {
        const tx = db.transaction(IDB_STORE, "readonly");
        const store = tx.objectStore(IDB_STORE);
        const req = store.get(key);
        req.onsuccess = () => resolve(req.result ?? null);
        req.onerror = () => reject(req.error);
      });
    } catch {
      return null;
    }
  }

  async function idbSet(key, value) {
    try {
      const db = await openIDB();
      await new Promise((resolve, reject) => {
        const tx = db.transaction(IDB_STORE, "readwrite");
        const store = tx.objectStore(IDB_STORE);
        store.put(toPlain(value), key);
        tx.oncomplete = () => resolve();
        tx.onerror = () => reject(tx.error);
      });
      idbStatus = "מסונכרן (פעיל)";
      return true;
    } catch {
      idbStatus = "לא זמין";
      return false;
    }
  }

  async function computeEnvelopeChecksum(data) {
    return sha256Hex(canonicalStringify(data));
  }

  async function verifyEnvelope(env) {
    if (!env || typeof env !== "object" || !env.data) {
      return false;
    }
    const expected = await computeEnvelopeChecksum(env.data);
    return typeof env.checksum === "string" && timingSafeEqualHex(env.checksum, expected);
  }

  async function buildEnvelope(data, prevRevision = 0) {
    const cleanData = normalizeVaultData(data);
    const checksum = await computeEnvelopeChecksum(cleanData);
    return {
      schemaVersion: SCHEMA_VERSION,
      appVersion: APP_VERSION,
      revision: prevRevision + 1,
      updatedAt: new Date().toISOString(),
      checksum,
      data: cleanData
    };
  }

  async function persistVault(nextData, savePreMigrationRaw = null) {
    if (savePreMigrationRaw) {
      try {
        window.localStorage.setItem(BACKUP_KEY, savePreMigrationRaw);
      } catch {
        // ignore quota error on backup slot
      }
      await idbSet("previous", savePreMigrationRaw);
    }
    const prevRev = vaultEnvelope ? Number(vaultEnvelope.revision || 0) : 0;
    const envelope = await buildEnvelope(nextData, prevRev);
    const serialized = JSON.stringify(envelope);

    try {
      window.localStorage.setItem(VAULT_KEY, serialized);
      const readBack = window.localStorage.getItem(VAULT_KEY);
      if (!readBack || readBack.length !== serialized.length) {
        showBanner("אזהרה: אימות כתיבה ל-localStorage נכשל, הנתונים גובו ב-IndexedDB.", "error");
      }
    } catch {
      showBanner("שגיאת אחסון (QuotaExceeded): לא ניתן לשמור ב-localStorage. הורד גיבוי מלא מיד.", "error");
    }

    if (vaultEnvelope) {
      await idbSet("previous", vaultEnvelope);
    }
    await idbSet("current", envelope);
    vaultEnvelope = envelope;
    updateVaultUI();
  }

  async function loadVault() {
    let rawPrimary = null;
    try {
      rawPrimary = window.localStorage.getItem(VAULT_KEY);
    } catch {
      rawPrimary = null;
    }

    if (rawPrimary) {
      try {
        const parsed = safeJsonParse(rawPrimary);
        if (parsed && parsed.schemaVersion === SCHEMA_VERSION && (await verifyEnvelope(parsed))) {
          vaultEnvelope = {
            schemaVersion: SCHEMA_VERSION,
            appVersion: APP_VERSION,
            revision: Number(parsed.revision || 1),
            updatedAt: parsed.updatedAt || new Date().toISOString(),
            checksum: parsed.checksum,
            data: normalizeVaultData(parsed.data)
          };
          const mirror = await idbGet("current");
          idbStatus = mirror ? "מסונכרן (פעיל)" : "מגבה עכשיו...";
          if (!mirror) await idbSet("current", vaultEnvelope);
          return;
        }
        if (parsed && parsed.data && Number(parsed.schemaVersion || 0) < SCHEMA_VERSION) {
          await persistVault(parsed.data, rawPrimary);
          showBanner("הכספת שודרגה אוטומטית לגרסה v3.0.0 ללא אובדן נתונים.", "info");
          return;
        }
      } catch {
        // Fall through to Shadow Mirror recovery
      }
    }

    const mirrorCurrent = await idbGet("current");
    if (mirrorCurrent && (await verifyEnvelope(mirrorCurrent))) {
      vaultEnvelope = {
        schemaVersion: SCHEMA_VERSION,
        appVersion: APP_VERSION,
        revision: Number(mirrorCurrent.revision || 1),
        updatedAt: mirrorCurrent.updatedAt || new Date().toISOString(),
        checksum: mirrorCurrent.checksum,
        data: normalizeVaultData(mirrorCurrent.data)
      };
      try {
        window.localStorage.setItem(VAULT_KEY, JSON.stringify(vaultEnvelope));
      } catch {
        // ignore
      }
      idbStatus = "שוחזר ממראת IndexedDB";
      showBanner("נתוני הכספת שוחזרו אוטומטית ממראת IndexedDB.", "info");
      return;
    }

    for (const legacyKey of LEGACY_KEYS) {
      try {
        const legacyRaw = window.localStorage.getItem(legacyKey);
        if (legacyRaw) {
          const legacyParsed = safeJsonParse(legacyRaw);
          if (legacyParsed && typeof legacyParsed === "object") {
            const migrated = legacyParsed.data ? legacyParsed.data : legacyParsed;
            await persistVault(migrated, legacyRaw);
            showBanner("בוצעה העברה אוטומטית מגרסה קודמת ללא מחיקת מידע.", "info");
            return;
          }
        }
      } catch {
        // keep checking
      }
    }

    vaultEnvelope = await buildEnvelope(emptyVaultData(), 0);
    await persistVault(vaultEnvelope.data);
  }

  function loadSession() {
    try {
      const raw = window.sessionStorage.getItem(SESSION_KEY);
      if (!raw) return null;
      const parsed = safeJsonParse(raw);
      if (!parsed || !ID_RE.test(String(parsed.userId || ""))) return null;
      const exists = vaultEnvelope.data.users.find((u) => u.id === parsed.userId);
      if (!exists) return null;
      return { userId: exists.id, username: exists.username, role: exists.role };
    } catch {
      return null;
    }
  }

  function saveSession(user) {
    if (!user) {
      currentSession = null;
      window.sessionStorage.removeItem(SESSION_KEY);
      return;
    }
    currentSession = { userId: user.id, username: user.username, role: user.role };
    window.sessionStorage.setItem(SESSION_KEY, JSON.stringify(currentSession));
  }

  function isAdmin() {
    return Boolean(currentSession && currentSession.role === "admin");
  }

  function getAllMatches() {
    return [...vaultEnvelope.data.specialMatches, ...vaultEnvelope.data.leagueMatches]
      .sort((a, b) => Date.parse(a.kickoff) - Date.parse(b.kickoff));
  }

  function isMatchLocked(match) {
    if (match.status === "LOCKED" || match.status === "FINISHED") {
      return true;
    }
    return Date.now() >= Date.parse(match.kickoff);
  }

  function calculatePoints(predHome, predAway, actualHome, actualAway) {
    if (
      !Number.isInteger(predHome) || !Number.isInteger(predAway) ||
      !Number.isInteger(actualHome) || !Number.isInteger(actualAway)
    ) {
      return null;
    }
    if (predHome === actualHome && predAway === actualAway) {
      return 3;
    }
    return Math.sign(predHome - predAway) === Math.sign(actualHome - actualAway) ? 1 : 0;
  }

  function mergeRemoteMatches(existingList, remoteList, isSpecial, respectManualLock) {
    const map = new Map();
    for (const m of existingList) {
      map.set(m.id, m);
    }
    let changed = false;
    for (const raw of remoteList) {
      const vm = validateMatch(raw, isSpecial);
      if (!vm) continue;
      const existing = map.get(vm.id);
      if (respectManualLock && existing && existing.manualLock) {
        continue;
      }
      if (!existing || canonicalStringify(existing) !== canonicalStringify(vm)) {
        map.set(vm.id, vm);
        changed = true;
      }
    }
    return { list: Array.from(map.values()), changed };
  }

  async function fetchJsonSafe(path) {
    const sep = path.includes("?") ? "&" : "?";
    const resp = await fetch(path + sep + "v=" + Date.now(), {
      cache: "no-store",
      credentials: "same-origin"
    });
    if (!resp.ok) {
      throw new Error("HTTP " + resp.status);
    }
    const text = await resp.text();
    return safeJsonParse(text);
  }

  async function syncRemoteData(silent = true) {
    let anyChanged = false;
    const nextData = toPlain(vaultEnvelope.data);

    try {
      const autoPayload = await fetchJsonSafe("data/auto_matches.json");
      if (autoPayload && Array.isArray(autoPayload.matches)) {
        const source = stripControlChars(autoPayload.source || "manual", 30);
        const respectManualLock = source !== "manual";
        const res = mergeRemoteMatches(nextData.leagueMatches, autoPayload.matches, false, respectManualLock);
        nextData.leagueMatches = res.list;
        anyChanged = anyChanged || res.changed;
        remoteAutoMeta = {
          updatedAt: normalizeKickoff(autoPayload.updatedAt),
          source
        };
      }
    } catch {
      if (!silent) {
        showBanner("לא ניתן לטעון כרגע את data/auto_matches.json (עובד מהכספת המקומית).", "info");
      }
    }

    try {
      const specialsPayload = await fetchJsonSafe("data/specials.json");
      if (specialsPayload && Array.isArray(specialsPayload.matches)) {
        const res = mergeRemoteMatches(nextData.specialMatches, specialsPayload.matches, true, false);
        nextData.specialMatches = res.list;
        anyChanged = anyChanged || res.changed;
      }
    } catch {
      if (!silent) {
        showBanner("לא ניתן לטעון כרגע את data/specials.json (עובד מהכספת המקומית).", "info");
      }
    }

    if (anyChanged) {
      nextData.settings.lastRemoteSync = new Date().toISOString();
      await persistVault(nextData);
      if (!silent) {
        showBanner("נתוני המשחקים עודכנו בהצלחה (ללא דריסת ניחושים או משתמשים).", "success");
      }
    } else if (!silent) {
      showBanner("הנתונים כבר מעודכנים מול קבצי data/.", "info");
    }

    renderAll();
  }

  let bannerTimer = null;
  function showBanner(msg, type = "info") {
    const el = $("alertBanner");
    el.textContent = msg;
    el.className = "banner " + type;
    if (bannerTimer) clearTimeout(bannerTimer);
    bannerTimer = setTimeout(() => {
      el.classList.add("hidden");
    }, 5500);
  }

  function formatKickoff(isoStr) {
    try {
      return new Intl.DateTimeFormat("he-IL", {
        day: "2-digit",
        month: "2-digit",
        hour: "2-digit",
        minute: "2-digit"
      }).format(new Date(isoStr));
    } catch {
      return isoStr;
    }
  }

  function toDatetimeLocalValue(isoStr) {
    const d = new Date(isoStr);
    if (Number.isNaN(d.getTime())) return "";
    const pad = (n) => String(n).padStart(2, "0");
    return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
  }

  function makeEl(tag, className, text) {
    const el = document.createElement(tag);
    if (className) el.className = className;
    if (text !== undefined && text !== null) el.textContent = String(text);
    return el;
  }

  function renderAuthChrome() {
    const hasAdmin = vaultEnvelope.data.users.some((u) => u.role === "admin");
    $("setupCard").classList.toggle("hidden", hasAdmin);

    const chip = $("userChip");
    const openBtn = $("openAuthBtn");
    const adminTabBtn = $("adminTabBtn");

    if (currentSession) {
      chip.classList.remove("hidden");
      openBtn.classList.add("hidden");
      $("userChipName").textContent = currentSession.username;
      const roleEl = $("userChipRole");
      roleEl.textContent = isAdmin() ? "אדמין" : "שחקן";
      roleEl.className = isAdmin() ? "role-badge admin" : "role-badge";
      adminTabBtn.classList.toggle("hidden", !isAdmin());
    } else {
      chip.classList.add("hidden");
      openBtn.classList.remove("hidden");
      adminTabBtn.classList.add("hidden");
      if (!$("tab-admin").classList.contains("hidden")) {
        switchTab("matches");
      }
    }
  }

  function renderRoundOptions() {
    const select = $("roundFilter");
    const previous = select.value || "ALL";
    const rounds = Array.from(new Set(getAllMatches().map((m) => m.round))).sort((a, b) => a - b);

    const options = [makeEl("option", null, "כל המחזורים")];
    options[0].value = "ALL";
    for (const r of rounds) {
      const opt = makeEl("option", null, "מחזור " + r);
      opt.value = String(r);
      options.push(opt);
    }
    select.replaceChildren(...options);
    if (previous === "ALL" || rounds.includes(Number(previous))) {
      select.value = previous;
    } else {
      select.value = "ALL";
    }
  }

  function computePlayerStats(userId) {
    let points = 0;
    let exact = 0;
    let outcome = 0;
    let wrong = 0;

    for (const m of getAllMatches()) {
      if (m.status !== "FINISHED" || m.scoreHome === null || m.scoreAway === null) {
        continue;
      }
      const userPred = vaultEnvelope.data.predictions[m.id]?.[userId];
      if (!userPred) continue;
      const pts = calculatePoints(userPred.home, userPred.away, m.scoreHome, m.scoreAway);
      if (pts === 3) {
        points += 3;
        exact += 1;
      } else if (pts === 1) {
        points += 1;
        outcome += 1;
      } else if (pts === 0) {
        wrong += 1;
      }
    }
    return { points, exact, outcome, wrong };
  }

  function renderStatsStrip() {
    if (currentSession) {
      const st = computePlayerStats(currentSession.userId);
      $("statMyPoints").textContent = String(st.points);
      $("statMyExact").textContent = String(st.exact);
      $("statMyOutcome").textContent = String(st.outcome);
    } else {
      $("statMyPoints").textContent = "—";
      $("statMyExact").textContent = "—";
      $("statMyOutcome").textContent = "—";
    }
    $("statVaultStatus").textContent = `v${vaultEnvelope.schemaVersion} (#${vaultEnvelope.revision})`;
  }

  function createMatchCard(match) {
    const locked = isMatchLocked(match);
    const finished = match.status === "FINISHED" && match.scoreHome !== null && match.scoreAway !== null;
    const card = makeEl("article", match.isSpecial ? "match-card special" : "match-card");

    const meta = makeEl("div", "match-meta");
    const leftMeta = makeEl("div", "btn-row");
    const leaguePill = makeEl(
      "span",
      match.isSpecial ? "pill pill-amber" : "pill pill-sky",
      match.isSpecial ? (match.label || "ספיישל") : (LEAGUE_LABELS[match.league] || match.league)
    );
    leftMeta.appendChild(leaguePill);
    leftMeta.appendChild(makeEl("span", "pill", "מחזור " + match.round));
    meta.appendChild(leftMeta);

    let statusText = "פתוח";
    let statusClass = "pill pill-green";
    if (finished) {
      statusText = "הסתיים";
      statusClass = "pill";
    } else if (locked) {
      statusText = "נעול";
      statusClass = "pill pill-red";
    }
    meta.appendChild(makeEl("span", statusClass, statusText));
    card.appendChild(meta);

    card.appendChild(makeEl("div", "muted", "שריקת פתיחה: " + formatKickoff(match.kickoff)));

    const teamsRow = makeEl("div", "teams-row");
    teamsRow.appendChild(makeEl("div", "team-name", match.homeTeam));
    const scoreText = finished ? `${match.scoreHome} - ${match.scoreAway}` : "VS";
    teamsRow.appendChild(makeEl("div", "score-center", scoreText));
    teamsRow.appendChild(makeEl("div", "team-name", match.awayTeam));
    card.appendChild(teamsRow);

    const existingPred = currentSession ? vaultEnvelope.data.predictions[match.id]?.[currentSession.userId] : null;
    const predForm = makeEl("form", "pred-form");
    const inputsWrap = makeEl("div", "score-inputs");
    const homeInput = makeEl("input");
    homeInput.type = "number";
    homeInput.min = "0";
    homeInput.max = "99";
    homeInput.placeholder = "ב";
    homeInput.setAttribute("aria-label", "שערי בית " + match.homeTeam);
    if (existingPred) homeInput.value = String(existingPred.home);

    const dash = makeEl("span", null, "-");
    const awayInput = makeEl("input");
    awayInput.type = "number";
    awayInput.min = "0";
    awayInput.max = "99";
    awayInput.placeholder = "ח";
    awayInput.setAttribute("aria-label", "שערי חוץ " + match.awayTeam);
    if (existingPred) awayInput.value = String(existingPred.away);

    const disabledPred = !currentSession || locked;
    homeInput.disabled = disabledPred;
    awayInput.disabled = disabledPred;

    inputsWrap.append(homeInput, dash, awayInput);
    predForm.appendChild(inputsWrap);

    const saveBtn = makeEl("button", "btn btn-primary btn-sm", existingPred ? "עדכן ניחוש" : "שמור ניחוש");
    saveBtn.type = "submit";
    saveBtn.disabled = disabledPred;
    predForm.appendChild(saveBtn);

    predForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      if (!currentSession) {
        openAuthModal("login");
        return;
      }
      if (isMatchLocked(match)) {
        showBanner("המשחק ננעל — לא ניתן לשנות ניחוש אחרי שריקת הפתיחה.", "error");
        renderMatches();
        return;
      }
      const h = normalizeScore(homeInput.value);
      const a = normalizeScore(awayInput.value);
      if (h === null || a === null) {
        showBanner("הזן תוצאה תקינה (מספרים שלמים בין 0 ל-99).", "error");
        return;
      }
      const nextData = toPlain(vaultEnvelope.data);
      if (!nextData.predictions[match.id]) {
        nextData.predictions[match.id] = {};
      }
      nextData.predictions[match.id][currentSession.userId] = {
        home: h,
        away: a,
        updatedAt: new Date().toISOString()
      };
      await persistVault(nextData);
      showBanner(`הניחוש שלך (${h}-${a}) נשמר בכספת.`, "success");
      renderMatches();
      renderStatsStrip();
    });
    card.appendChild(predForm);

    const footer = makeEl("div", "match-footer");
    if (finished && existingPred) {
      const pts = calculatePoints(existingPred.home, existingPred.away, match.scoreHome, match.scoreAway);
      const ptsLabel = pts === 3 ? "+3 נק׳ (מדויק!)" : pts === 1 ? "+1 נק׳ (כיוון)" : "0 נק׳";
      const ptsClass = pts === 3 ? "pill pill-green" : pts === 1 ? "pill pill-sky" : "pill pill-red";
      footer.appendChild(makeEl("span", ptsClass, ptsLabel));
    } else if (!currentSession) {
      footer.appendChild(makeEl("span", "muted", "התחבר כדי להזין ניחוש"));
    } else if (existingPred) {
      footer.appendChild(makeEl("span", "muted", `נשמר: ${existingPred.home}-${existingPred.away}`));
    } else {
      footer.appendChild(makeEl("span", "muted", locked ? "לא הוזן ניחוש" : "ממתין לניחוש שלך"));
    }

    const actions = makeEl("div", "btn-row");
    if (locked) {
      const viewBtn = makeEl("button", "btn btn-ghost btn-sm", "ניחושי כולם");
      viewBtn.type = "button";
      viewBtn.addEventListener("click", () => openPredsModal(match));
      actions.appendChild(viewBtn);
    }
    if (isAdmin()) {
      const editBtn = makeEl("button", "btn btn-secondary btn-sm", "ערוך");
      editBtn.type = "button";
      editBtn.addEventListener("click", () => loadMatchIntoAdminForm(match));
      actions.appendChild(editBtn);

      const delBtn = makeEl("button", "btn btn-danger btn-sm", "מחק");
      delBtn.type = "button";
      delBtn.addEventListener("click", () => deleteMatch(match));
      actions.appendChild(delBtn);
    }
    footer.appendChild(actions);
    card.appendChild(footer);
    return card;
  }

  function renderMatches() {
    const roundVal = $("roundFilter").value || "ALL";
    const leagueVal = $("leagueFilter").value || "ALL";

    const matches = getAllMatches().filter((m) => {
      if (roundVal !== "ALL" && m.round !== Number(roundVal)) return false;
      if (leagueVal === "SPECIAL" && !m.isSpecial) return false;
      if (leagueVal !== "ALL" && leagueVal !== "SPECIAL" && (m.isSpecial || m.league !== leagueVal)) return false;
      return true;
    });

    const specials = matches.filter((m) => m.isSpecial);
    const leagues = matches.filter((m) => !m.isSpecial);

    $("specialsSection").classList.toggle("hidden", leagueVal !== "ALL" && leagueVal !== "SPECIAL");
    $("leaguesSection").classList.toggle("hidden", leagueVal === "SPECIAL");

    const specialsList = $("specialsList");
    if (specials.length === 0) {
      specialsList.replaceChildren(makeEl("div", "empty-state", "אין משחקי ספיישל למסנן שנבחר."));
    } else {
      specialsList.replaceChildren(...specials.map(createMatchCard));
    }

    const leaguesList = $("leaguesList");
    if (leagues.length === 0) {
      leaguesList.replaceChildren(makeEl("div", "empty-state", "אין משחקי ליגה למסנן שנבחר."));
    } else {
      leaguesList.replaceChildren(...leagues.map(createMatchCard));
    }

    $("lastSyncBadge").textContent = remoteAutoMeta.updatedAt
      ? `עודכן: ${formatKickoff(remoteAutoMeta.updatedAt)}`
      : "מצב עדכון ידני";
  }

  function renderLeaderboard() {
    const rowsData = vaultEnvelope.data.users.map((u) => ({
      id: u.id,
      username: u.username,
      ...computePlayerStats(u.id)
    })).sort((a, b) => {
      if (b.points !== a.points) return b.points - a.points;
      if (b.exact !== a.exact) return b.exact - a.exact;
      if (b.outcome !== a.outcome) return b.outcome - a.outcome;
      return a.username.localeCompare(b.username, "he");
    });

    const tbody = $("leaderboardBody");
    if (rowsData.length === 0) {
      const tr = makeEl("tr");
      const td = makeEl("td", "muted", "אין שחקנים רשומים עדיין.");
      td.colSpan = 6;
      tr.appendChild(td);
      tbody.replaceChildren(tr);
      return;
    }

    const trs = rowsData.map((row, idx) => {
      const tr = makeEl("tr", currentSession && row.id === currentSession.userId ? "me-row" : "");
      tr.appendChild(makeEl("td", null, String(idx + 1)));
      tr.appendChild(makeEl("td", null, row.username));
      tr.appendChild(makeEl("td", null, String(row.exact)));
      tr.appendChild(makeEl("td", null, String(row.outcome)));
      tr.appendChild(makeEl("td", null, String(row.wrong)));
      tr.appendChild(makeEl("td", null, String(row.points)));
      return tr;
    });
    tbody.replaceChildren(...trs);
  }

  function updateVaultUI() {
    const details = $("vaultDetails");
    if (!details || !vaultEnvelope) return;
    details.replaceChildren(
      makeEl("div", null, `גרסת אפליקציה: v${vaultEnvelope.appVersion} | סכמה: ${vaultEnvelope.schemaVersion}`),
      makeEl("div", null, `שמירה אחרונה: ${formatKickoff(vaultEnvelope.updatedAt)} (גרסה #${vaultEnvelope.revision})`),
      makeEl("div", null, `מראת IndexedDB: ${idbStatus}`),
      makeEl("div", null, `חותמת SHA-256: ${vaultEnvelope.checksum.slice(0, 16)}...`),
      makeEl("div", null, `משתמשים: ${vaultEnvelope.data.users.length} | משחקי ליגה: ${vaultEnvelope.data.leagueMatches.length} | ספיישל: ${vaultEnvelope.data.specialMatches.length}`)
    );
  }

  function renderAdminUsers() {
    const tbody = $("usersAdminBody");
    const trs = vaultEnvelope.data.users.map((u) => {
      let predCount = 0;
      for (const mId of Object.keys(vaultEnvelope.data.predictions)) {
        if (vaultEnvelope.data.predictions[mId]?.[u.id]) predCount++;
      }
      const tr = makeEl("tr");
      tr.appendChild(makeEl("td", null, u.username));
      tr.appendChild(makeEl("td", null, u.role === "admin" ? "אדמין" : "שחקן"));
      tr.appendChild(makeEl("td", null, String(predCount)));
      const actionTd = makeEl("td");
      const resetBtn = makeEl("button", "btn btn-secondary btn-sm", "אפס סיסמה");
      resetBtn.type = "button";
      resetBtn.addEventListener("click", async () => {
        const nextPass = window.prompt(`הזן סיסמה חדשה עבור ${u.username} (לפחות 8 תווים):`);
        if (!nextPass) return;
        if (nextPass.length < 8) {
          showBanner("הסיסמה חייבת להכיל לפחות 8 תווים.", "error");
          return;
        }
        const hashed = await hashPasswordPBKDF2(nextPass);
        const nextData = toPlain(vaultEnvelope.data);
        const target = nextData.users.find((x) => x.id === u.id);
        if (target) {
          target.salt = hashed.salt;
          target.iterations = hashed.iterations;
          target.hash = hashed.hash;
          await persistVault(nextData);
          showBanner(`הסיסמה של ${u.username} עודכנה וגובבה מחדש.`, "success");
        }
      });
      actionTd.appendChild(resetBtn);
      tr.appendChild(actionTd);
      return tr;
    });
    tbody.replaceChildren(...trs);
  }

  function renderAll() {
    renderAuthChrome();
    renderRoundOptions();
    renderStatsStrip();
    renderMatches();
    renderLeaderboard();
    updateVaultUI();
    if (isAdmin()) {
      renderAdminUsers();
    }
  }

  function switchTab(tabName) {
    document.querySelectorAll(".tab-btn[data-tab]").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.tab === tabName);
    });
    document.querySelectorAll(".tab-panel").forEach((panel) => {
      panel.classList.toggle("hidden", panel.id !== "tab-" + tabName);
    });
  }

  function openAuthModal(mode = "login") {
    $("authModal").classList.remove("hidden");
    const isLogin = mode === "login";
    $("authTabLogin").classList.toggle("active", isLogin);
    $("authTabRegister").classList.toggle("active", !isLogin);
    $("loginForm").classList.toggle("hidden", !isLogin);
    $("registerForm").classList.toggle("hidden", isLogin);
  }

  function closeAuthModal() {
    $("authModal").classList.add("hidden");
  }

  function openPredsModal(match) {
    $("predsModalTitle").textContent = `${match.homeTeam} - ${match.awayTeam}`;
    const body = $("predsModalBody");
    const predsForMatch = vaultEnvelope.data.predictions[match.id] || Object.create(null);
    const items = vaultEnvelope.data.users.map((u) => {
      const p = predsForMatch[u.id];
      const row = makeEl("div", "pred-row");
      row.appendChild(makeEl("strong", null, u.username));
      if (!p) {
        row.appendChild(makeEl("span", "muted", "ללא ניחוש"));
      } else if (match.status === "FINISHED" && match.scoreHome !== null && match.scoreAway !== null) {
        const pts = calculatePoints(p.home, p.away, match.scoreHome, match.scoreAway);
        row.appendChild(makeEl("span", pts === 3 ? "pill pill-green" : pts === 1 ? "pill pill-sky" : "pill pill-red", `${p.home} - ${p.away} (${pts} נק׳)`));
      } else {
        row.appendChild(makeEl("span", "pill", `${p.home} - ${p.away}`));
      }
      return row;
    });
    body.replaceChildren(...(items.length ? items : [makeEl("div", "muted", "אין ניחושים להצגה.")]));
    $("predsModal").classList.remove("hidden");
  }

  function loadMatchIntoAdminForm(match) {
    switchTab("admin");
    if (match.isSpecial) {
      $("smId").value = match.id;
      $("smRound").value = String(match.round);
      $("smLabel").value = match.label || "";
      $("smHome").value = match.homeTeam;
      $("smAway").value = match.awayTeam;
      $("smKickoff").value = toDatetimeLocalValue(match.kickoff);
      $("smStatus").value = match.status;
      $("smScoreHome").value = match.scoreHome !== null ? String(match.scoreHome) : "";
      $("smScoreAway").value = match.scoreAway !== null ? String(match.scoreAway) : "";
    } else {
      $("lmId").value = match.id;
      $("lmLeague").value = match.league;
      $("lmRound").value = String(match.round);
      $("lmHome").value = match.homeTeam;
      $("lmAway").value = match.awayTeam;
      $("lmKickoff").value = toDatetimeLocalValue(match.kickoff);
      $("lmStatus").value = match.status;
      $("lmScoreHome").value = match.scoreHome !== null ? String(match.scoreHome) : "";
      $("lmScoreAway").value = match.scoreAway !== null ? String(match.scoreAway) : "";
    }
    showBanner("המשחק נטען לטופס העריכה בפאנל הניהול.", "info");
  }

  async function deleteMatch(match) {
    if (!isAdmin()) return;
    if (!window.confirm(`למחוק את המשחק "${match.homeTeam} - ${match.awayTeam}"?`)) return;
    const nextData = toPlain(vaultEnvelope.data);
    if (match.isSpecial) {
      nextData.specialMatches = nextData.specialMatches.filter((m) => m.id !== match.id);
    } else {
      nextData.leagueMatches = nextData.leagueMatches.filter((m) => m.id !== match.id);
    }
    delete nextData.predictions[match.id];
    await persistVault(nextData);
    showBanner("המשחק נמחק מהכספת המקומית.", "info");
    renderAll();
  }

  function downloadJsonFile(filename, payloadObj) {
    const blob = new Blob([JSON.stringify(payloadObj, null, 2) + "\n"], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  async function copyJson(payloadObj, label) {
    const text = JSON.stringify(payloadObj, null, 2) + "\n";
    try {
      await navigator.clipboard.writeText(text);
      showBanner(`הקובץ ${label} הועתק ללוח — הדבק ב-GitHub תחת data/${label}.`, "success");
    } catch {
      showBanner("לא ניתן להעתיק ללוח אוטומטית — השתמש בכפתור ההורדה.", "error");
    }
  }

  function buildAutoExport() {
    return {
      schemaVersion: 1,
      updatedAt: new Date().toISOString(),
      source: "manual",
      matches: vaultEnvelope.data.leagueMatches
    };
  }

  function buildSpecialsExport() {
    return {
      schemaVersion: 1,
      updatedAt: new Date().toISOString(),
      source: "admin-specials",
      matches: vaultEnvelope.data.specialMatches
    };
  }

  function bindEvents() {
    document.querySelectorAll(".tab-btn[data-tab]").forEach((btn) => {
      btn.addEventListener("click", () => switchTab(btn.dataset.tab));
    });

    $("openAuthBtn").addEventListener("click", () => openAuthModal("login"));
    $("closeAuthBtn").addEventListener("click", closeAuthModal);
    $("authModalBackdrop").addEventListener("click", closeAuthModal);
    $("authTabLogin").addEventListener("click", () => openAuthModal("login"));
    $("authTabRegister").addEventListener("click", () => openAuthModal("register"));

    $("closePredsBtn").addEventListener("click", () => $("predsModal").classList.add("hidden"));
    $("predsModalBackdrop").addEventListener("click", () => $("predsModal").classList.add("hidden"));

    $("logoutBtn").addEventListener("click", () => {
      saveSession(null);
      showBanner("התנתקת מהמערכת.", "info");
      renderAll();
    });

    $("roundFilter").addEventListener("change", renderMatches);
    $("leagueFilter").addEventListener("change", renderMatches);
    $("refreshDataBtn").addEventListener("click", () => syncRemoteData(false));

    $("adminSetupForm").addEventListener("submit", async (e) => {
      e.preventDefault();
      if (vaultEnvelope.data.users.some((u) => u.role === "admin")) return;
      const username = stripControlChars($("setupUsername").value, 24);
      const pw = $("setupPassword").value;
      const pw2 = $("setupPasswordConfirm").value;
      if (!USER_RE.test(username)) {
        showBanner("שם משתמש לא תקין (2–24 תווים, עברית/אנגלית/מספרים).", "error");
        return;
      }
      if (pw.length < 8 || pw !== pw2) {
        showBanner("הסיסמה חייבת להכיל לפחות 8 תווים ולהתאים לאימות.", "error");
        return;
      }
      const hashed = await hashPasswordPBKDF2(pw);
      const user = {
        id: randomId("adm"),
        username,
        role: "admin",
        salt: hashed.salt,
        iterations: hashed.iterations,
        hash: hashed.hash,
        createdAt: new Date().toISOString()
      };
      const nextData = toPlain(vaultEnvelope.data);
      nextData.users.push(user);
      await persistVault(nextData);
      saveSession(user);
      e.target.reset();
      showBanner("חשבון האדמין הוקם וגובב בהצלחה!", "success");
      renderAll();
    });

    $("loginForm").addEventListener("submit", async (e) => {
      e.preventDefault();
      const username = stripControlChars($("loginUsername").value, 24).toLowerCase();
      const pw = $("loginPassword").value;
      const user = vaultEnvelope.data.users.find((u) => u.username.toLowerCase() === username);
      if (!user) {
        showBanner("שם משתמש או סיסמה שגויים.", "error");
        return;
      }
      const candidate = await hashPasswordPBKDF2(pw, user.salt, user.iterations);
      if (!timingSafeEqualHex(candidate.hash, user.hash)) {
        showBanner("שם משתמש או סיסמה שגויים.", "error");
        return;
      }
      saveSession(user);
      e.target.reset();
      closeAuthModal();
      showBanner(`ברוך הבא, ${user.username}!`, "success");
      renderAll();
    });

    $("registerForm").addEventListener("submit", async (e) => {
      e.preventDefault();
      const username = stripControlChars($("regUsername").value, 24);
      const pw = $("regPassword").value;
      const pw2 = $("regPasswordConfirm").value;
      if (!USER_RE.test(username)) {
        showBanner("שם משתמש לא תקין (2–24 תווים).", "error");
        return;
      }
      if (vaultEnvelope.data.users.some((u) => u.username.toLowerCase() === username.toLowerCase())) {
        showBanner("שם המשתמש כבר תפוס.", "error");
        return;
      }
      if (pw.length < 8 || pw !== pw2) {
        showBanner("הסיסמה חייבת להכיל לפחות 8 תווים ולהתאים לאימות.", "error");
        return;
      }
      const hashed = await hashPasswordPBKDF2(pw);
      const user = {
        id: randomId("usr"),
        username,
        role: "player",
        salt: hashed.salt,
        iterations: hashed.iterations,
        hash: hashed.hash,
        createdAt: new Date().toISOString()
      };
      const nextData = toPlain(vaultEnvelope.data);
      nextData.users.push(user);
      await persistVault(nextData);
      saveSession(user);
      e.target.reset();
      closeAuthModal();
      showBanner("נרשמת בהצלחה! אפשר להתחיל לנחש.", "success");
      renderAll();
    });

    $("lmResetBtn").addEventListener("click", () => {
      $("leagueMatchForm").reset();
      $("lmId").value = "";
    });

    $("smResetBtn").addEventListener("click", () => {
      $("specialMatchForm").reset();
      $("smId").value = "";
    });

    $("leagueMatchForm").addEventListener("submit", async (e) => {
      e.preventDefault();
      if (!isAdmin()) return;
      const kickoffIso = localInputToIso($("lmKickoff").value);
      if (!kickoffIso) {
        showBanner("מועד פתיחה לא תקין.", "error");
        return;
      }
      const existingId = $("lmId").value.trim();
      const raw = {
        id: existingId || `${$("lmLeague").value.toLowerCase()}_r${$("lmRound").value}_${Date.now().toString(36)}`,
        league: $("lmLeague").value,
        round: Number($("lmRound").value),
        homeTeam: $("lmHome").value,
        awayTeam: $("lmAway").value,
        kickoff: kickoffIso,
        status: $("lmStatus").value,
        scoreHome: $("lmScoreHome").value === "" ? null : Number($("lmScoreHome").value),
        scoreAway: $("lmScoreAway").value === "" ? null : Number($("lmScoreAway").value),
        manualLock: true
      };
      const vm = validateMatch(raw, false);
      if (!vm) {
        showBanner("פרטי המשחק אינם תקינים. בדוק תאריך ותוצאות (0–99).", "error");
        return;
      }
      const nextData = toPlain(vaultEnvelope.data);
      const idx = nextData.leagueMatches.findIndex((m) => m.id === vm.id);
      if (idx >= 0) nextData.leagueMatches[idx] = vm;
      else nextData.leagueMatches.push(vm);
      await persistVault(nextData);
      e.target.reset();
      $("lmId").value = "";
      showBanner("משחק הליגה נשמר בהצלחה.", "success");
      renderAll();
    });

    $("specialMatchForm").addEventListener("submit", async (e) => {
      e.preventDefault();
      if (!isAdmin()) return;
      const kickoffIso = localInputToIso($("smKickoff").value);
      if (!kickoffIso) {
        showBanner("מועד פתיחה לא תקין.", "error");
        return;
      }
      const existingId = $("smId").value.trim();
      const round = Number($("smRound").value);
      const sameRoundCount = vaultEnvelope.data.specialMatches.filter((m) => m.round === round && m.id !== existingId).length;
      if (sameRoundCount >= MAX_SPECIALS_PER_ROUND) {
        showBanner(`כבר קיימים ${MAX_SPECIALS_PER_ROUND} משחקי ספיישל במחזור ${round}. ערוך או מחק אחד מהם קודם.`, "error");
        return;
      }
      const raw = {
        id: existingId || `sp_r${round}_${Date.now().toString(36)}`,
        league: "SPECIAL",
        round,
        label: $("smLabel").value || "משחק ספיישל",
        homeTeam: $("smHome").value,
        awayTeam: $("smAway").value,
        kickoff: kickoffIso,
        status: $("smStatus").value,
        scoreHome: $("smScoreHome").value === "" ? null : Number($("smScoreHome").value),
        scoreAway: $("smScoreAway").value === "" ? null : Number($("smScoreAway").value),
        manualLock: true
      };
      const vm = validateMatch(raw, true);
      if (!vm) {
        showBanner("פרטי משחק הספיישל אינם תקינים.", "error");
        return;
      }
      const nextData = toPlain(vaultEnvelope.data);
      const idx = nextData.specialMatches.findIndex((m) => m.id === vm.id);
      if (idx >= 0) nextData.specialMatches[idx] = vm;
      else nextData.specialMatches.push(vm);
      await persistVault(nextData);
      e.target.reset();
      $("smId").value = "";
      showBanner("משחק הספיישל נשמר בהצלחה.", "success");
      renderAll();
    });

    $("copyAutoJsonBtn").addEventListener("click", () => copyJson(buildAutoExport(), "auto_matches.json"));
    $("dlAutoJsonBtn").addEventListener("click", () => downloadJsonFile("auto_matches.json", buildAutoExport()));
    $("copySpecialsJsonBtn").addEventListener("click", () => copyJson(buildSpecialsExport(), "specials.json"));
    $("dlSpecialsJsonBtn").addEventListener("click", () => downloadJsonFile("specials.json", buildSpecialsExport()));

    $("exportVaultBtn").addEventListener("click", () => {
      const stamp = new Date().toISOString().slice(0, 10);
      downloadJsonFile(`guessing-league-vault-${stamp}.json`, vaultEnvelope);
      showBanner("גיבוי הכספת המלא הורד.", "success");
    });

    $("importVaultInput").addEventListener("change", async (e) => {
      const file = e.target.files?.[0];
      e.target.value = "";
      if (!file) return;
      try {
        const text = await file.text();
        const parsed = safeJsonParse(text);
        if (!parsed || !parsed.data) {
          throw new Error("מבנה קובץ לא תקין");
        }
        const ok = await verifyEnvelope(parsed);
        if (!ok && !window.confirm("חותמת השלמות (SHA-256) בקובץ אינה תואמת או חסרה. לשחזר בכל זאת?")) {
          return;
        }
        await persistVault(parsed.data, JSON.stringify(vaultEnvelope));
        showBanner("הכספת שוחזרה מהגיבוי (נוצר עותק ביטחון לפני השחזור).", "success");
        renderAll();
      } catch {
        showBanner("קובץ הגיבוי פגום או לא תקין — לא בוצע שינוי.", "error");
      }
    });

    $("syncMirrorBtn").addEventListener("click", async () => {
      const mirror = (await idbGet("current")) || (await idbGet("previous"));
      if (!mirror || !mirror.data) {
        showBanner("לא נמצאה תמונת מצב תקינה במראת IndexedDB.", "error");
        return;
      }
      await persistVault(mirror.data);
      showBanner("הנתונים שוחזרו ממראת IndexedDB.", "success");
      renderAll();
    });
  }

  async function init() {
    if (!hasWebCrypto()) {
      $("cryptoWarning").classList.remove("hidden");
      return;
    }
    bindEvents();
    await loadVault();
    currentSession = loadSession();
    renderAll();
    await syncRemoteData(true);
  }

  document.addEventListener("DOMContentLoaded", init);
})();
