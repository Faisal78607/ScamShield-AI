import { useEffect, useState } from "react";
import "./App.css";

function App() {
  const [status, setStatus] = useState("checking");
  const [message, setMessage] = useState("");
  const [result, setResult] = useState(null);
  const [history, setHistory] = useState(() => {
    try {
      return JSON.parse(localStorage.getItem("scamshield-history")) || [];
    } catch {
      return [];
    }
  });
  const [theme, setTheme] = useState(
    () => localStorage.getItem("scamshield-theme") || "dark"
  );
  const [language, setLanguage] = useState("en");
  const [page, setPage] = useState("Overview");
  const [installPrompt, setInstallPrompt] = useState(null);
  const [showInstallPopup, setShowInstallPopup] = useState(false);
  const [token, setToken] = useState(() => localStorage.getItem("scamshield-token") || "");
  const [adminStats, setAdminStats] = useState(null);
  const [feedbackSent, setFeedbackSent] = useState(false);
  const [retrainResult, setRetrainResult] = useState(null);
  const [retraining, setRetraining] = useState(false);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    const t = setTimeout(() => setLoading(false), 1400);
    return () => clearTimeout(t);
  }, []);

  useEffect(() => {
    const handler = (e) => {
      e.preventDefault();
      setInstallPrompt(e);
      if (!sessionStorage.getItem("scamshield-install-shown")) {
        setShowInstallPopup(true);
        sessionStorage.setItem("scamshield-install-shown", "1");
      }
    };
    window.addEventListener("beforeinstallprompt", handler);
    return () => window.removeEventListener("beforeinstallprompt", handler);
  }, []);
  const [user, setUser] = useState(() => {
    try { return JSON.parse(localStorage.getItem("scamshield-user")); } catch { return null; }
  });
  const [showLogin, setShowLogin] = useState(false);
  const [authMode, setAuthMode] = useState("login");
  const [authForm, setAuthForm] = useState({ name: "", email: "", password: "" });
  const [historySearch, setHistorySearch] = useState("");
  const [historyFilter, setHistoryFilter] = useState("All");
  const [privacyMode, setPrivacyMode] = useState(false);
  const [autoDelete, setAutoDelete] = useState(
    () => localStorage.getItem("scamshield-autodelete") || "never"
  );
  const [largeText, setLargeText] = useState(false);
  const [chatInput, setChatInput] = useState("");
  const [chat, setChat] = useState([
    {
      from: "assistant",
      text: "Hello! I am your ScamShield AI Assistant. Check a suspicious message, then ask me if it is a scam or real.",
    },
  ]);

  useEffect(() => {
    fetch(`${import.meta.env.VITE_API_URL || "http://127.0.0.1:5000"}/api/health`)
      .then((res) => res.json())
      .then((data) => setStatus(data.status === "ok" ? "ready" : "offline"))
      .catch(() => setStatus("offline"));
  }, []);

  useEffect(() => {
    document.documentElement.setAttribute("data-theme", theme);
    localStorage.setItem("scamshield-theme", theme);
  }, [theme]);

  useEffect(() => {
    localStorage.setItem("scamshield-history", JSON.stringify(history));
  }, [history]);

  useEffect(() => {
    if (!token) return;
    if (autoDelete !== "never") {
      fetch(`${import.meta.env.VITE_API_URL || "http://127.0.0.1:5000"}/api/history/cleanup`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
        body: JSON.stringify({ days: Number(autoDelete) }),
      }).catch(() => {});
    }
    fetch(`${import.meta.env.VITE_API_URL || "http://127.0.0.1:5000"}/api/history`, {
      headers: { Authorization: `Bearer ${token}` },
    })
      .then((res) => res.json())
      .then((data) => { if (data.history) setHistory(data.history); })
      .catch(() => {});
  }, [token]);

  useEffect(() => {
    if (page !== "Admin Panel" || !token) return;
    fetch(`${import.meta.env.VITE_API_URL || "http://127.0.0.1:5000"}/api/admin/stats`, {
      headers: { Authorization: `Bearer ${token}` },
    })
      .then((res) => res.json())
      .then((data) => { if (!data.error) setAdminStats(data); })
      .catch(() => {});
  }, [page, token]);

  const stats = {
    total: history.length,
    threats: history.filter((h) => h.risk === "High" || h.risk === "Medium").length,
    safe: history.filter((h) => h.risk === "Low").length,
  };

  async function analyse() {
    if (!message.trim()) return;
    try {
      const res = await fetch(`${import.meta.env.VITE_API_URL || "http://127.0.0.1:5000"}/api/analyze/${page === "URL Analyzer" ? "url" : "message"}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ message, url: message, language }),
      });
      const data = await res.json();
      setResult(data);
      setFeedbackSent(false);
      if (!privacyMode && token && data.category) {
        fetch(`${import.meta.env.VITE_API_URL || "http://127.0.0.1:5000"}/api/history`, {
          method: "POST",
          headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
          body: JSON.stringify({ message, category: data.category, risk_level: data.risk_level, confidence: data.confidence }),
        }).catch(() => {});
      }
      if (!privacyMode) setHistory((prev) =>
        [
          {
            id: Date.now(),
            text: message.slice(0, 80),
            category: data.category,
            risk: data.risk_level,
            confidence: data.confidence,
            time: new Date().toLocaleString(),
          },
          ...prev,
        ].slice(0, 50)
      );
    } catch {
      setResult({
        category: "Server Offline",
        risk_level: "Unknown",
        confidence: 0,
        warning_signs: ["Backend server is not running. Please start it with: python app.py"],
        advice: "Start the backend and try again.",
      });
    }
  }

  function highlightSuspicious(text) {
    const words = ["otp","password","pin","cvv","prize","won","winner","lottery","blocked","suspended","urgent","immediately","verify","click","transfer","fee","charges","gift","free","reward","account","bank","jazzcash","easypaisa","bit.ly","tinyurl","congratulations","selected","loan","investment","profit","code"];
    const parts = text.split(/(\s+)/);
    return parts.map((part, i) => {
      const clean = part.toLowerCase().replace(/[^a-z.]/g, "");
      const hit = words.some((w) => clean.includes(w));
      return hit ? <mark key={i} className="suspicious">{part}</mark> : <span key={i}>{part}</span>;
    });
  }

  function resultText() {
    if (!result) return "";
    return [
      "ScamShield AI - Scan Report",
      `Message: ${message}`,
      `Category: ${result.category}`,
      `Risk: ${result.risk_level} (${result.confidence}% confidence)`,
      `Warning signs: ${(result.warning_signs || []).join("; ")}`,
      `Advice: ${result.advice}`,
    ].join("\n");
  }

  function downloadReport() {
    const blob = new Blob([resultText()], { type: "text/plain" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = "ScamShield_Report.txt";
    a.click();
  }

  function sendFeedback(isCorrect) {
    fetch(`${import.meta.env.VITE_API_URL || "http://127.0.0.1:5000"}/api/feedback`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
      },
      body: JSON.stringify({
        message,
        category: result?.category,
        risk_level: result?.risk_level,
        is_correct: isCorrect,
      }),
    })
      .then(() => setFeedbackSent(true))
      .catch(() => alert("Server is offline. Feedback could not be saved."));
  }

  function askAssistant(question) {
    const q = (question || chatInput).trim();
    if (!q) return;
    setChat((prev) => [...prev, { from: "user", text: q }]);
    setChatInput("");
    fetch(`${import.meta.env.VITE_API_URL || "http://127.0.0.1:5000"}/api/assistant/chat`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ question: q, language, last_result: result }),
    })
      .then((res) => res.json())
      .then((data) =>
        setChat((prev) => [...prev, { from: "assistant", text: data.answer }])
      )
      .catch(() =>
        setChat((prev) => [
          ...prev,
          { from: "assistant", text: "Server is offline. Start the backend: python app.py" },
        ])
      );
  }

  function speak(text) {
    if (!("speechSynthesis" in window)) return;
    window.speechSynthesis.cancel();
    window.speechSynthesis.speak(new SpeechSynthesisUtterance(text));
  }

  function listen() {
    const SR = window.SpeechRecognition || window.webkitSpeechRecognition;
    if (!SR) {
      alert("Voice input is not supported in this browser. Please use Chrome.");
      return;
    }
    const rec = new SR();
    rec.lang = language === "ur" ? "ur-PK" : "en-US";
    rec.onresult = (e) => setChatInput(e.results[0][0].transcript);
    rec.start();
  }

  async function uploadScreenshot(e) {
    const file = e.target.files[0];
    if (!file) return;
    const form = new FormData();
    form.append("image", file);
    try {
      const res = await fetch(`${import.meta.env.VITE_API_URL || "http://127.0.0.1:5000"}/api/analyze/image`, {
        method: "POST",
        body: form,
      });
      const data = await res.json();
      if (data.extracted_text) setMessage(data.extracted_text);
      if (data.category) setResult(data);
      if (data.error) alert(data.error);
    } catch {
      alert("Server is offline. Please start the backend.");
    }
  }

  async function submitAuth(e) {
    e.preventDefault();
    try {
      const res = await fetch(`${import.meta.env.VITE_API_URL || "http://127.0.0.1:5000"}/api/auth/${authMode}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(authForm),
      });
      const data = await res.json();
      if (!res.ok) { alert(data.error || "Login failed."); return; }
      setUser(data.user);
      setToken(data.token);
      localStorage.setItem("scamshield-user", JSON.stringify(data.user));
      localStorage.setItem("scamshield-token", data.token);
      setShowLogin(false);
    } catch {
      alert("Server is offline. Start the backend: python app.py");
    }
  }
  function logout() {
    setUser(null);
    setToken("");
    localStorage.removeItem("scamshield-user");
    localStorage.removeItem("scamshield-token");
  }
  function clearHistory() {
    setHistory([]);
    if (token) {
      fetch(`${import.meta.env.VITE_API_URL || "http://127.0.0.1:5000"}/api/history`, {
        method: "DELETE",
        headers: { Authorization: `Bearer ${token}` },
      }).catch(() => {});
    }
  }
  function exportHistory() {
    const blob = new Blob([JSON.stringify(history, null, 2)], { type: "application/json" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = "scamshield-history.json";
    a.click();
  }
  const filteredHistory = history.filter(
    (h) =>
      (historyFilter === "All" || h.risk === historyFilter) &&
      (h.text + h.category).toLowerCase().includes(historySearch.toLowerCase())
  );
  const weekBars = [0, 0, 0, 0, 0, 0, 0];
  history.forEach((h) => { weekBars[new Date(h.id).getDay()] += 1; });
  const maxBar = Math.max(1, ...weekBars);

  const riskClass =
    result?.risk_level === "High"
      ? "risk-high"
      : result?.risk_level === "Medium"
      ? "risk-medium"
      : "risk-low";

  if (loading) {
    return (
      <div className="splash">
        <div className="splash-ring">
          <div className="splash-logo">S</div>
        </div>
        <h1>ScamShield <span>AI</span></h1>
        <p>Loading protection...</p>
      </div>
    );
  }


  return (
    <div className="layout">
      {showInstallPopup && (
        <div className="modal-backdrop" onClick={() => setShowInstallPopup(false)}>
          <div className="modal" onClick={(e) => e.stopPropagation()}>
            <div className="brand-icon" style={{ margin: "0 auto 10px" }}>S</div>
            <h2>Install ScamShield AI</h2>
            <p>Install the app on your device for quick, full-screen access — just like a real app, no Play Store needed.</p>
            <div className="row" style={{ justifyContent: "center" }}>
              <button
                className="primary"
                onClick={async () => {
                  if (installPrompt) {
                    installPrompt.prompt();
                    await installPrompt.userChoice;
                    setInstallPrompt(null);
                    setShowInstallPopup(false);
                  } else {
                    alert("Use Chrome menu (three dots) and choose: Install ScamShield AI / Install page as app.");
                  }
                }}
              >
                Install App
              </button>
              <button onClick={() => setShowInstallPopup(false)}>Later</button>
            </div>
          </div>
        </div>
      )}
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-icon">S</div>
          <div>
            <div className="brand-name">
              ScamShield<span>AI</span>
            </div>
            <div className="brand-sub">CYBER SECURITY</div>
          </div>
        </div>
        <button className="new-scan" onClick={() => { setMessage(""); setResult(null); }}>
          + New Security Scan
        </button>
        <nav>
          {["Overview", "AI Assistant", "Message Scanner", "URL Analyzer", "Scan History", "Security Reports", "Settings", ...(user?.role === "admin" ? ["Admin Panel"] : [])].map(
            (item) => (
              <a
                key={item}
                className={item === page ? "active" : ""}
                href="#"
                onClick={(e) => { e.preventDefault(); setPage(item); }}
              >
                {item}
              </a>
            )
          )}
        </nav>
        <div className="safety-card">
          <strong>Your Digital Safety</strong>
          <p>Stay alert. Think before clicking.</p>
          <span className={status === "ready" ? "pill green" : "pill red"}>
            {status === "ready" ? "● PROTECTION ACTIVE" : "● SERVER OFFLINE"}
          </span>
        </div>
        <div className="user-row">
          <div className="avatar">{user ? user.name[0].toUpperCase() : "G"}</div>
          <div>
            <strong>{user ? user.name : "Guest User"}</strong>
            <small>{user ? `${user.email}${user.role === "admin" ? " • ADMIN" : ""}` : "Login to save your history"}</small>
          </div>
        </div>
        {user ? (
          <button onClick={logout}>Logout</button>
        ) : (
          <button className="primary" onClick={() => setShowLogin(true)}>Login / Register</button>
        )}
      </aside>

      <main className="main">
        <header className="topbar">
          <div>Workspace / <strong>{page}</strong></div>
          <div className="top-actions">
            <select value={language} onChange={(e) => setLanguage(e.target.value)}>
              <option value="en">EN</option>
              <option value="ur">Roman Urdu</option>
            </select>
            <button onClick={() => setTheme(theme === "dark" ? "light" : "dark")}>
              {theme === "dark" ? "☀ Light" : "☾ Dark"}
            </button>
            <button className="primary" onClick={() => setShowInstallPopup(true)}>
              Install App
            </button>
            {!user && <button className="primary" onClick={() => setShowLogin(true)}>Login</button>}
            <span className={status === "ready" ? "ready" : "offline"}>
              {status === "ready" ? "● AI Engine Ready" : "● Server Offline"}
            </span>
          </div>
        </header>

        <div className="content">
          <section className="left">
            {(page === "Scan History" || page === "Security Reports" || page === "Settings" || page === "Admin Panel") && (
              <div className="card">
                <div className="eyebrow">● {page.toUpperCase()}</div>
                <h1>{page}</h1>
                {page === "Scan History" && (
                  <>
                    <div className="toolbar">
                      <input placeholder="Search history..." value={historySearch} onChange={(e) => setHistorySearch(e.target.value)} />
                      <select value={historyFilter} onChange={(e) => setHistoryFilter(e.target.value)}>
                        <option>All</option><option>High</option><option>Medium</option><option>Low</option>
                      </select>
                      <button onClick={exportHistory}>Export</button>
                    </div>
                    {filteredHistory.length === 0 && <p className="muted">No scans found. Check your first message in Message Scanner.</p>}
                    {filteredHistory.map((h) => (
                      <div className="history-row" key={h.id}>
                        <span>{h.text}<br /><small className="muted">{h.category} • {h.time}</small></span>
                        <span>
                          <span className={`pill ${h.risk === "High" ? "red" : h.risk === "Medium" ? "amber" : "green"}`}>{h.risk?.toUpperCase()} {h.confidence}%</span>{" "}
                          <button onClick={() => setHistory(history.filter((x) => x.id !== h.id))}>Delete</button>
                        </span>
                      </div>
                    ))}
                    {history.length > 0 && <div className="row"><button onClick={clearHistory}>Clear all history</button></div>}
                  </>
                )}
                {page === "Security Reports" && (
                  <>
                    <p className="muted">Your personal safety summary, calculated live from your scan history.</p>
                    <div className="stats">
                      <div className="stat"><small>Total Scans</small><strong>{stats.total}</strong></div>
                      <div className="stat"><small>Threats Found</small><strong className="red">{stats.threats}</strong></div>
                      <div className="stat"><small>Safe Messages</small><strong className="green">{stats.safe}</strong></div>
                      <div className="stat"><small>Protection</small><strong className="purple">{status === "ready" ? "Active" : "Offline"}</strong></div>
                    </div>
                    <h3>Safety tips</h3>
                    <ul>
                      <li>Never share OTP codes, passwords, or PINs with anyone.</li>
                      <li>Banks never ask for codes by SMS, WhatsApp, or phone call.</li>
                      <li>Check the sender and link carefully before clicking.</li>
                      <li>Report scam numbers to PTA and fraud to FIA Cyber Crime.</li>
                    </ul>
                  </>
                )}
                {page === "Settings" && (
                  <>
                    <div className="row">
                      <span>Theme:</span>
                      <button onClick={() => setTheme("dark")}>Dark</button>
                      <button onClick={() => setTheme("light")}>Light</button>
                    </div>
                    <div className="row">
                      <span>Language:</span>
                      <button onClick={() => setLanguage("en")}>English</button>
                      <button onClick={() => setLanguage("ur")}>Roman Urdu</button>
                    </div>
                    <div className="row">
                      <span>History:</span>
                      <button onClick={clearHistory}>Clear all history</button>
                    </div>
                    <div className="toggle-row">
                      <span>Privacy mode<small>New checks will not be saved in history.</small></span>
                      <button onClick={() => setPrivacyMode(!privacyMode)}>{privacyMode ? "On" : "Off"}</button>
                    </div>
                    <div className="toggle-row">
                      <span>Auto-delete history<small>Old scans are deleted automatically.</small></span>
                      <select
                        value={autoDelete}
                        onChange={(e) => {
                          setAutoDelete(e.target.value);
                          localStorage.setItem("scamshield-autodelete", e.target.value);
                        }}
                      >
                        <option value="never">Never</option>
                        <option value="7">After 7 days</option>
                        <option value="30">After 30 days</option>
                        <option value="90">After 90 days</option>
                      </select>
                    </div>
                    <div className="toggle-row">
                      <span>Larger text<small>Make dashboard text easier to read.</small></span>
                      <button onClick={() => { setLargeText(!largeText); document.body.style.fontSize = !largeText ? "16px" : "14px"; }}>{largeText ? "On" : "Off"}</button>
                    </div>
                    <div className="toggle-row">
                      <span>Account<small>{user ? `Logged in as ${user.email}` : "You are using ScamShield as a guest."}</small></span>
                      {user ? <button onClick={logout}>Logout</button> : <button className="primary" onClick={() => setShowLogin(true)}>Login / Register</button>}
                    </div>
                    <p className="muted">Theme and history are saved on this device. Roman Urdu is optional and only changes assistant replies.</p>
                  </>
                )}
                {page === "Admin Panel" && user?.role === "admin" && (
                  <>
                    <p className="muted">Welcome, Admin. Live data from the ScamShield database.</p>
                    <div className="stats">
                      <div className="stat"><small>Total Scans</small><strong>{stats.total}</strong></div>
                      <div className="stat"><small>Threats</small><strong className="red">{stats.threats}</strong></div>
                      <div className="stat"><small>Safe</small><strong className="green">{stats.safe}</strong></div>
                      <div className="stat"><small>AI Engine</small><strong className="purple">{status === "ready" ? "Ready" : "Offline"}</strong></div>
                    </div>
                    <h3>ML Model</h3>
                    <ul>
                      <li>Algorithm: Multinomial Naive Bayes (best of Naive Bayes, Logistic Regression, Linear SVM)</li>
                      <li>Features: TF-IDF word n-grams (1-2)</li>
                      <li>Dataset: 256 labelled messages (scam, phishing, spam, legitimate)</li>
                      <li>Classes: legitimate, phishing, scam, spam</li>
                    </ul>
                    {retrainResult && (
                      <p className="muted">
                        ✓ Model retrained on {retrainResult.dataset_size} messages
                        ({retrainResult.feedback_added} from feedback). Best: {retrainResult.best_model}
                        {" "}({retrainResult.best_accuracy}% accuracy).
                      </p>
                    )}
                    {adminStats && (
                      <>
                        <h3>Registered users ({adminStats.users.length})</h3>
                        <ul>
                          {adminStats.users.map((u) => (
                            <li key={u.id}>{u.name} — {u.email} ({u.role})</li>
                          ))}
                        </ul>
                        <p className="muted">Database totals: {adminStats.total_scans} scans, {adminStats.threats} threats, {adminStats.safe} safe. Feedback: {adminStats.feedback_correct}/{adminStats.feedback_total} correct.</p>
                      </>
                    )}
                    <div className="row">
                      <button
                        className="primary"
                        disabled={retraining}
                        onClick={async () => {
                          setRetraining(true);
                          try {
                            const res = await fetch(`${import.meta.env.VITE_API_URL || "http://127.0.0.1:5000"}/api/admin/retrain`, {
                              method: "POST",
                              headers: { Authorization: `Bearer ${token}` },
                            });
                            const data = await res.json();
                            if (!res.ok) alert(data.error || "Retraining failed.");
                            else setRetrainResult(data);
                          } catch { alert("Server is offline."); }
                          setRetraining(false);
                        }}
                      >
                        {retraining ? "Retraining..." : "Retrain ML Model"}
                      </button>
                      <button onClick={exportHistory}>Export history</button>
                      <button onClick={clearHistory}>Clear all history</button>
                    </div>
                  </>
                )}
              </div>
            )}
            {(page === "Overview" || page === "AI Assistant" || page === "Message Scanner" || page === "URL Analyzer") && (
            <>
            <div className="card">
              <div className="eyebrow">● {page === "URL Analyzer" ? "URL ANALYZER" : "MESSAGE SCANNER"}</div>
              <h1>
                {page === "URL Analyzer" ? "Check a suspicious" : "Check a suspicious"}
                <br />
                <span>{page === "URL Analyzer" ? "link before clicking" : "message or link"}</span>
              </h1>
              <textarea
                value={message}
                onChange={(e) => setMessage(e.target.value)}
                placeholder="Paste a suspicious message or link here..."
                rows={4}
              />
              <div className="char-count">{message.length} characters</div>
              <div className="row">
                <button className="primary" onClick={analyse}>Analyse with AI ↗</button>
                <button onClick={async () => { try { setMessage(await navigator.clipboard.readText()); } catch { alert("Clipboard access denied. Paste manually with Ctrl+V."); } }}>Paste</button>
                <button onClick={() => { setMessage(""); setResult(null); }}>Clear</button>
                <button
                  onClick={() =>
                    setMessage(
                      "Congratulations! You have WON Rs. 500,000 prize. Your account will be blocked TODAY. Send OTP code now: bit.ly/free-prize-claim"
                    )
                  }
                >
                  Try Example
                </button>
                <label className="upload-btn">
                  Upload Screenshot
                  <input type="file" accept="image/*" hidden onChange={uploadScreenshot} />
                </label>
              </div>
              <h3>Try an example</h3>
              <div className="chips">
                <button onClick={() => setMessage("Your bank account is blocked. Verify now and share your OTP code immediately.")}>Bank OTP scam</button>
                <button onClick={() => setMessage("You won a free iPhone! Pay delivery charges of Rs. 999 to claim your prize today.")}>Prize scam</button>
                <button onClick={() => setMessage("Assalam-o-Alaikum, kal university mein class 9 baje hai. Notes le aana.")}>Normal message</button>
                <button onClick={() => setMessage("http://secure-bank-login-verify.xyz/account-update")}>Fake bank link</button>
              </div>
              <div className="toggle-row">
                <span>Privacy mode<small>Do not save this check in history.</small></span>
                <button onClick={() => setPrivacyMode(!privacyMode)}>{privacyMode ? "On" : "Off"}</button>
              </div>
            </div>

            {result && (
              <div className={`card result ${riskClass}`}>
                <div className="result-head">
                  <h2>{result.risk_level?.toUpperCase()} RISK</h2>
                  <strong>{result.confidence}%</strong>
                </div>
                <p>
                  {result.category} • confidence meter
                </p>
                <div className="meter">
                  <div style={{ width: `${result.confidence}%` }} />
                </div>
                <h3>Checked message</h3>
                <p className="checked-message">{highlightSuspicious(message)}</p>
                {result.url_details && (
                  <>
                    <h3>Link check details{result.host ? ` — ${result.host}` : ""}</h3>
                    <ul>
                      {result.url_details.map((d, i) => (
                        <li key={i}>{d.status === "bad" ? "✗" : "✓"} {d.label}</li>
                      ))}
                    </ul>
                  </>
                )}
                <h3>Warning signs</h3>
                <ul>
                  {(result.warning_signs || []).map((s, i) => (
                    <li key={i}>{s}</li>
                  ))}
                </ul>
                {result.ml_label && <p className="advice">ML model: {result.ml_label} ({result.ml_confidence}%)</p>}
                {!feedbackSent ? (
                  <div className="row">
                    <span className="muted">Was this result correct?</span>
                    <button onClick={() => sendFeedback(true)}>✓ Correct</button>
                    <button onClick={() => sendFeedback(false)}>✗ Wrong</button>
                  </div>
                ) : (
                  <p className="muted">✓ Thank you. Your feedback helps improve ScamShield AI.</p>
                )}
                <p className="advice">{result.advice}</p>
                <div className="row">
                  <button onClick={() => speak(`${result.category}. ${result.advice}`)}>
                    🔊 Read aloud
                  </button>
                  <button onClick={async () => { await navigator.clipboard.writeText(resultText()); alert("Result copied."); }}>
                    Copy Result
                  </button>
                  <button onClick={async () => {
                    if (navigator.share) await navigator.share({ title: "ScamShield AI Report", text: resultText() });
                    else { await navigator.clipboard.writeText(resultText()); alert("Result copied for sharing."); }
                  }}>
                    Share
                  </button>
                  <button onClick={downloadReport}>Download Report</button>
                  <button
                    className="primary"
                    onClick={() => { setMessage(""); setResult(null); }}
                  >
                    Clear / New Check
                  </button>
                </div>
              </div>
            )}

            <div className="stats">
              <div className="stat"><small>Total Scans</small><strong>{stats.total}</strong></div>
              <div className="stat"><small>Threats</small><strong className="red">{stats.threats}</strong></div>
              <div className="stat"><small>Safe</small><strong className="green">{stats.safe}</strong></div>
              <div className="stat"><small>History</small><strong className="purple">Saved ✓</strong></div>
            </div>

            {page === "Overview" && (
              <div className="card">
                <h3>Quick Actions</h3>
                <div className="feature-grid">
                  <button className="feature-tile" onClick={() => setPage("Message Scanner")}><strong>Message Scanner</strong><small>Check SMS, WhatsApp and email text for scams.</small></button>
                  <button className="feature-tile" onClick={() => setPage("URL Analyzer")}><strong>URL Analyzer</strong><small>Check a link before you click it. Links are never opened.</small></button>
                  <button className="feature-tile" onClick={() => setPage("AI Assistant")}><strong>AI Assistant</strong><small>Ask questions by typing or voice, in English or Roman Urdu.</small></button>
                  <button className="feature-tile" onClick={() => setPage("Security Reports")}><strong>Safety Reports</strong><small>Your weekly activity, threat summary and safety tips.</small></button>
                </div>
                <h3>Scans This Week</h3>
                <div className="chart">
                  {["Sun","Mon","Tue","Wed","Thu","Fri","Sat"].map((d, i) => (
                    <div className="bar-wrap" key={d}>
                      <div className="bar" style={{ height: `${(weekBars[i] / maxBar) * 95}px` }} />
                      {d}<br />{weekBars[i]}
                    </div>
                  ))}
                </div>
              </div>
            )}
            <div className="card">
              <div className="row between">
                <h3>Recent History</h3>
                {history.length > 0 && (
                  <button onClick={clearHistory}>Clear all</button>
                )}
              </div>
              {history.length === 0 && <p className="muted">No scans yet. Check your first message.</p>}
              {history.slice(0, 5).map((h) => (
                <div className="history-row" key={h.id}>
                  <span>{h.text}</span>
                  <span className={`pill ${h.risk === "High" ? "red" : h.risk === "Medium" ? "amber" : "green"}`}>
                    {h.risk?.toUpperCase()}
                  </span>
                </div>
              ))}
            </div>
            </>
            )}
          </section>

          <section className="assistant card">
            <div className="assistant-head">
              <div className="brand-icon small">✦</div>
              <div>
                <h2>AI Assistant</h2>
                <small>Ask me about any scam • EN / Roman Urdu</small>
              </div>
              <span className="ready">● Live</span>
            </div>

            <div className="chat">
              {chat.map((m, i) => (
                <div key={i} className={`bubble ${m.from}`}>
                  {m.text}
                  {m.from === "assistant" && (
                    <button className="speak" onClick={() => speak(m.text)}>🔊</button>
                  )}
                </div>
              ))}
            </div>

            <small className="muted">Suggested questions</small>
            <div className="chips">
              {["Why is this risky?", "What should I do now?", "How do I report this?", "Explain in Roman Urdu"].map(
                (q) => (
                  <button key={q} onClick={() => askAssistant(q)}>{q}</button>
                )
              )}
            </div>

            <div className="row">
              <input
                value={chatInput}
                onChange={(e) => setChatInput(e.target.value)}
                onKeyDown={(e) => e.key === "Enter" && askAssistant()}
                placeholder="Ask a question..."
              />
              <button className="icon-btn" onClick={listen} title="Voice input" aria-label="Voice input">
                <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                  <rect x="9" y="2" width="6" height="12" rx="3" />
                  <path d="M5 10a7 7 0 0 0 14 0" />
                  <line x1="12" y1="19" x2="12" y2="22" />
                </svg>
              </button>
            </div>
            <div className="row">
              <button className="voice-chat" onClick={listen}>Voice Chat</button>
              <button className="primary grow" onClick={() => askAssistant()}>Send ↗</button>
            </div>
            <p className="muted center">
              The assistant only gives advice. It never asks for OTPs or passwords, and never opens links.
            </p>
          </section>
        </div>
      </main>

      {showLogin && (
        <div className="modal-backdrop" onClick={() => setShowLogin(false)}>
          <form className="modal" onClick={(e) => e.stopPropagation()} onSubmit={submitAuth}>
            <div className="brand-icon">S</div>
            <h2>{authMode === "login" ? "Welcome back" : "Create your account"}</h2>
            <p className="muted">
              {authMode === "login"
                ? "Login to save your scan history and reports."
                : "Register free to save history, reports and preferences."}
            </p>
            {authMode === "register" && (
              <>
                <label>Full name</label>
                <input required placeholder="Muhammad Faisal Riaz" value={authForm.name}
                  onChange={(e) => setAuthForm({ ...authForm, name: e.target.value })} />
              </>
            )}
            <label>Email</label>
            <input required type="email" placeholder="you@example.com" value={authForm.email}
              onChange={(e) => setAuthForm({ ...authForm, email: e.target.value })} />
            <label>Password</label>
            <input required type="password" placeholder="Enter your password" value={authForm.password}
              onChange={(e) => setAuthForm({ ...authForm, password: e.target.value })} />
            <div className="row">
              <button type="submit" className="primary grow">
                {authMode === "login" ? "Login" : "Register"}
              </button>
              <button type="button" onClick={() => setShowLogin(false)}>Cancel</button>
            </div>
            <p className="switch">
              {authMode === "login" ? "New to ScamShield? " : "Already have an account? "}
              <button type="button" onClick={() => setAuthMode(authMode === "login" ? "register" : "login")}>
                {authMode === "login" ? "Create account" : "Login"}
              </button>
            </p>
          </form>
        </div>
      )}
    </div>
  );
}

export default App;
