const STORAGE_KEY = "guess_game_predictions_v1";
let allMatches = [];
let activeFilter = "all";

function loadPredictions() {
  try {
    return JSON.parse(localStorage.getItem(STORAGE_KEY) || "{}");
  } catch {
    return {};
  }
}

function savePrediction(matchId, homeScore, awayScore) {
  const preds = loadPredictions();
  preds[matchId] = {
    home: homeScore,
    away: awayScore,
    savedAt: new Date().toISOString()
  };
  localStorage.setItem(STORAGE_KEY, JSON.stringify(preds));
}

function calculatePoints(match, pred) {
  if (match.status !== "finished" || match.score_home === null || match.score_away === null) {
    return null;
  }
  if (!pred || pred.home === "" || pred.away === "") {
    return 0;
  }

  const ph = Number(pred.home);
  const pa = Number(pred.away);
  const ah = Number(match.score_home);
  const aa = Number(match.score_away);
  const multiplier = match.is_special ? 2 : 1;

  if (ph === ah && pa === aa) {
    return 3 * multiplier;
  }

  const predDiff = Math.sign(ph - pa);
  const actualDiff = Math.sign(ah - aa);
  if (predDiff === actualDiff) {
    return 1 * multiplier;
  }

  return 0;
}

function updateTotalScore(preds) {
  let total = 0;
  for (const m of allMatches) {
    const pts = calculatePoints(m, preds[m.id]);
    if (pts !== null) total += pts;
  }
  document.getElementById("total-points").textContent = total;
}

function renderMatches() {
  const container = document.getElementById("matches-container");
  const preds = loadPredictions();
  updateTotalScore(preds);

  const filtered = allMatches.filter((m) => {
    if (activeFilter === "all") return true;
    if (activeFilter === "special") return m.is_special === true;
    return m.league === activeFilter;
  });

  if (filtered.length === 0) {
    container.innerHTML = `<p class="loading">אין משחקים בקטגוריה הזו כרגע.</p>`;
    return;
  }

  container.innerHTML = "";

  for (const m of filtered) {
    const pred = preds[m.id] || { home: "", away: "" };
    const isLocked = m.status === "finished" || m.status === "live";
    const pts = calculatePoints(m, pred);

    const card = document.createElement("div");
    card.className = `match-card ${m.is_special ? "special" : ""}`;

    let statusText = m.kickoff;
    if (m.status === "finished") statusText = `הסתיים • תוצאת אמת: ${m.score_home} - ${m.score_away}`;
    if (m.status === "live") statusText = `משוחק כעת`;

    let footerRight = "";
    if (m.status === "finished") {
      const cls = pts > 0 ? "pts-win" : "pts-zero";
      footerRight = `<span class="result-pill ${cls}">קיבלת ${pts} נק׳</span>`;
    } else if (pred.home !== "" && pred.away !== "") {
      footerRight = `<span class="saved-msg">הניחוש שמור (${pred.home}-${pred.away})</span>`;
    } else {
      footerRight = `<span style="color: var(--muted)">טרם הוזן ניחוש</span>`;
    }

    card.innerHTML = `
      <div class="match-header">
        <span class="league-tag">${m.is_special ? "⭐ " : ""}${m.league}${m.is_special ? " (×2 נקודות)" : ""}</span>
        <span>${statusText}</span>
      </div>
      <div class="teams-row">
        <div class="team-name">${m.home}</div>
        <div class="inputs">
          <input type="number" min="0" max="20" id="h-${m.id}" value="${pred.home}" ${isLocked ? "disabled" : ""} />
          <span>-</span>
          <input type="number" min="0" max="20" id="a-${m.id}" value="${pred.away}" ${isLocked ? "disabled" : ""} />
        </div>
        <div class="team-name">${m.away}</div>
      </div>
      <div class="match-footer">
        <button class="save-btn" data-id="${m.id}" ${isLocked ? "disabled" : ""}>
          ${isLocked ? "נעול" : "שמור ניחוש"}
        </button>
        <div id="status-${m.id}">${footerRight}</div>
      </div>
    `;

    container.appendChild(card);
  }

  document.querySelectorAll(".save-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      const id = btn.dataset.id;
      const h = document.getElementById(`h-${id}`).value;
      const a = document.getElementById(`a-${id}`).value;
      if (h === "" || a === "") return;
      savePrediction(id, h, a);
      document.getElementById(`status-${id}`).innerHTML = `<span class="saved-msg">הניחוש שמור (${h}-${a})</span>`;
      updateTotalScore(loadPredictions());
    });
  });
}

async function init() {
  document.querySelectorAll(".tab").forEach((tab) => {
    tab.addEventListener("click", () => {
      document.querySelectorAll(".tab").forEach((t) => t.classList.remove("active"));
      tab.classList.add("active");
      activeFilter = tab.dataset.filter;
      renderMatches();
    });
  });

  try {
    const res = await fetch(`./data/updates.json?t=${Date.now()}`, { cache: "no-store" });
    if (!res.ok) throw new Error("Failed to load updates.json");
    const data = await res.json();

    document.getElementById("round-badge").textContent = data.round || "מחזור";
    document.getElementById("last-updated").textContent = `עודכן לאחרונה: ${data.updated_at || "לא ידוע"}`;
    allMatches = data.matches || [];
    renderMatches();
  } catch (err) {
    document.getElementById("matches-container").innerHTML =
      `<p class="error">שגיאה בטעינת data/updates.json — ודא שהקובץ קיים בתיקיית data.</p>`;
  }
}

init();
