import os
import pickle
import re
import secrets
import sqlite3
from datetime import datetime
from werkzeug.security import generate_password_hash, check_password_hash
from flask import Flask, jsonify, request
from flask_cors import CORS

app = Flask(__name__)
CORS(app)

MODEL = None
if os.path.exists("model.pkl"):
    with open("model.pkl", "rb") as f:
        MODEL = pickle.load(f)

SCAM_PATTERNS = [
    (r"\botp\b|one[- ]time (code|password)|verification code", "Asks for an OTP / verification code"),
    (r"password|pin code|atm pin|cvv", "Asks for password / PIN details"),
    (r"won|winner|prize|lottery|free iphone|gift card|reward", "Prize / reward claim"),
    (r"blocked|suspended|deactivated|closed today|account.*(block|close|suspend)", "Threatens account blocking"),
    (r"urgent|immediately|right now|today only|within \d+ (hour|minute)|last chance", "Urgent pressure language"),
    (r"send money|transfer|pay.*(fee|charges)|delivery charges|processing fee", "Asks for money / payment"),
    (r"bank account|account number|card number|iban", "Asks for bank / card details"),
    (r"click (here|the link)|verify now|update your account|confirm your identity", "Pushes you to click / verify"),
    (r"bit\.ly|tinyurl|t\.co|goo\.gl|rb\.gy|shorturl", "Shortened / hidden link"),
    (r"https?://[^\s]*\.(xyz|top|click|online|site|info|live|buzz)\b", "Suspicious link domain"),
    (r"job offer|work from home|earn (rs\.?|pkr|\$)? ?\d|daily income|investment.*profit", "Too-good-to-be-true earning offer"),
    (r"jazzcash|easypaisa|raast", "Mobile wallet mentioned (common in local scams)"),
    (r"congratulations|selected|chosen|lucky", "Fake congratulations / selection"),
]

SAFE_HINTS = [
    r"class|lecture|university|assignment|meeting|tomorrow|notes|exam|office|family|dinner|birthday",
]


def analyse_text(text):
    lower = text.lower()
    signs = []
    score = 0
    for pattern, label in SCAM_PATTERNS:
        if re.search(pattern, lower):
            signs.append(label)
            score += 18

    has_link = bool(re.search(r"https?://|www\.|\.com|\.pk|\.xyz|bit\.ly", lower))
    if has_link and score > 0:
        score += 10
        signs.append("Contains a link")

    if any(re.search(p, lower) for p in SAFE_HINTS) and score < 36:
        score = max(0, score - 25)

    score = min(score, 97)

    if score >= 55:
        category, risk = "Likely Scam / Phishing", "High"
        confidence = min(97, 62 + score // 3)
        advice = ("Do not reply, do not click any link, and never share OTP codes or money. "
                  "Contact your bank on its official number to verify. Report the number to PTA / FIA Cyber Crime.")
    elif score >= 28:
        category, risk = "Suspicious - Be Careful", "Medium"
        confidence = min(84, 48 + score)
        advice = ("This message has warning signs. Do not share codes or money. "
                  "Verify through the official app, website, or helpline before taking any action.")
    else:
        category, risk = "Looks Safe", "Low"
        confidence = 76 if score == 0 else 64
        advice = ("No major warning signs found. Still, never share OTP codes or passwords with anyone, "
                  "even if a message looks genuine.")
        if not signs:
            signs = ["No urgent language", "No OTP / money request", "No suspicious link"]

    ml_label = None
    ml_confidence = 0
    ml_probabilities = {}
    if MODEL is not None:
        try:
            probs = MODEL.predict_proba([text])[0]
            classes = list(MODEL.classes_)
            ml_label = classes[int(probs.argmax())]
            ml_confidence = int(max(probs) * 100)
            ml_probabilities = {c: int(round(float(p) * 100)) for c, p in zip(classes, probs)}
            # Real confidence: blend the rule score with the ML probability
            if risk == "High":
                threat_prob = sum(p for c, p in zip(classes, probs) if c in ("scam", "phishing"))
                confidence = int(round(0.45 * confidence + 0.55 * threat_prob * 100))
            elif risk == "Low":
                threat_prob = sum(p for c, p in zip(classes, probs) if c in ("scam", "phishing"))
                safe_prob = 1 - threat_prob
                confidence = int(round(0.30 * confidence + 0.70 * safe_prob * 100))
            else:
                confidence = int(round(0.5 * confidence + 0.5 * ml_confidence))
            confidence = max(51, min(99, confidence))

            if ml_label in ("scam", "phishing") and risk == "Low":
                category, risk = "Likely Scam / Phishing", "High"
                signs.append(f"ML model detected: {ml_label}")
            elif ml_label == "spam" and risk == "Low":
                category, risk = "Spam / Promotional", "Medium"
                signs.append("ML model detected: spam")
        except Exception:
            pass

    return {
        "category": category,
        "risk_level": risk,
        "confidence": int(confidence),
        "warning_signs": signs,
        "advice": advice,
        "ml_label": ml_label,
        "ml_confidence": ml_confidence,
        "ml_probabilities": ml_probabilities,
    }


DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "scamshield.db")


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db()
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'user',
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS tokens (
            token TEXT PRIMARY KEY,
            user_id INTEGER NOT NULL REFERENCES users(id)
        );
        CREATE TABLE IF NOT EXISTS feedback (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            message TEXT NOT NULL,
            predicted_category TEXT,
            risk_level TEXT,
            is_correct INTEGER NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL REFERENCES users(id),
            message TEXT NOT NULL,
            category TEXT,
            risk_level TEXT,
            confidence INTEGER,
            created_at TEXT NOT NULL
        );
    """)
    admin = conn.execute("SELECT id FROM users WHERE email = ?", ("admin@scamshield.ai",)).fetchone()
    if not admin:
        conn.execute(
            "INSERT INTO users (name, email, password_hash, role, created_at) VALUES (?, ?, ?, 'admin', ?)",
            ("Faisal (Admin)", "admin@scamshield.ai", generate_password_hash("admin123"), datetime.now().isoformat()),
        )
    conn.commit()
    conn.close()


init_db()


def current_user():
    auth = request.headers.get("Authorization", "")
    token = auth.replace("Bearer ", "").strip()
    if not token:
        return None
    conn = get_db()
    row = conn.execute(
        "SELECT u.* FROM tokens t JOIN users u ON u.id = t.user_id WHERE t.token = ?", (token,)
    ).fetchone()
    conn.close()
    return row


def make_token(user_id):
    token = secrets.token_hex(32)
    conn = get_db()
    conn.execute("INSERT INTO tokens (token, user_id) VALUES (?, ?)", (token, user_id))
    conn.commit()
    conn.close()
    return token


@app.route("/api/auth/register", methods=["POST"])
def register():
    data = request.get_json(silent=True) or {}
    name = (data.get("name") or "").strip()
    email = (data.get("email") or "").strip().lower()
    password = data.get("password") or ""
    if not name or not email or len(password) < 6:
        return jsonify({"error": "Name, email and a password of at least 6 characters are required."}), 400
    conn = get_db()
    try:
        cur = conn.execute(
            "INSERT INTO users (name, email, password_hash, role, created_at) VALUES (?, ?, ?, 'user', ?)",
            (name, email, generate_password_hash(password), datetime.now().isoformat()),
        )
        conn.commit()
        user_id = cur.lastrowid
    except sqlite3.IntegrityError:
        conn.close()
        return jsonify({"error": "This email is already registered. Please login."}), 409
    conn.close()
    return jsonify({"token": make_token(user_id),
                    "user": {"id": user_id, "name": name, "email": email, "role": "user"}})


@app.route("/api/auth/login", methods=["POST"])
def login():
    data = request.get_json(silent=True) or {}
    email = (data.get("email") or "").strip().lower()
    password = data.get("password") or ""
    conn = get_db()
    row = conn.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
    conn.close()
    if not row or not check_password_hash(row["password_hash"], password):
        return jsonify({"error": "Wrong email or password."}), 401
    return jsonify({"token": make_token(row["id"]),
                    "user": {"id": row["id"], "name": row["name"], "email": row["email"], "role": row["role"]}})


@app.route("/api/history", methods=["GET", "POST", "DELETE"])
def history_api():
    user = current_user()
    if not user:
        return jsonify({"error": "Login required."}), 401
    conn = get_db()
    if request.method == "GET":
        rows = conn.execute(
            "SELECT * FROM history WHERE user_id = ? ORDER BY id DESC LIMIT 200", (user["id"],)
        ).fetchall()
        conn.close()
        return jsonify({"history": [
            {"id": r["id"], "text": r["message"], "category": r["category"],
             "risk": r["risk_level"], "confidence": r["confidence"], "time": r["created_at"]}
            for r in rows
        ]})
    if request.method == "DELETE":
        conn.execute("DELETE FROM history WHERE user_id = ?", (user["id"],))
        conn.commit()
        conn.close()
        return jsonify({"ok": True})
    data = request.get_json(silent=True) or {}
    conn.execute(
        "INSERT INTO history (user_id, message, category, risk_level, confidence, created_at) VALUES (?, ?, ?, ?, ?, ?)",
        (user["id"], data.get("message", ""), data.get("category"), data.get("risk_level"),
         data.get("confidence"), datetime.now().isoformat()),
    )
    conn.commit()
    conn.close()
    return jsonify({"ok": True})



@app.route("/api/history/cleanup", methods=["POST"])
def history_cleanup():
    user = current_user()
    if not user:
        return jsonify({"error": "Login required."}), 401
    data = request.get_json(silent=True) or {}
    days = data.get("days")
    if days not in (7, 30, 90):
        return jsonify({"ok": True, "deleted": 0})
    from datetime import timedelta
    cutoff = (datetime.now() - timedelta(days=days)).isoformat()
    conn = get_db()
    cur = conn.execute(
        "DELETE FROM history WHERE user_id = ? AND created_at < ?", (user["id"], cutoff)
    )
    conn.commit()
    deleted = cur.rowcount
    conn.close()
    return jsonify({"ok": True, "deleted": deleted})


@app.route("/api/history/<int:item_id>", methods=["DELETE"])
def delete_history_item(item_id):
    user = current_user()
    if not user:
        return jsonify({"error": "Login required."}), 401
    conn = get_db()
    conn.execute("DELETE FROM history WHERE id = ? AND user_id = ?", (item_id, user["id"]))
    conn.commit()
    conn.close()
    return jsonify({"ok": True})



@app.route("/api/feedback", methods=["POST"])
def submit_feedback():
    data = request.get_json(silent=True) or {}
    message = (data.get("message") or "").strip()
    if not message or "is_correct" not in data:
        return jsonify({"error": "Message and feedback are required."}), 400
    user = current_user()
    conn = get_db()
    conn.execute(
        "INSERT INTO feedback (user_id, message, predicted_category, risk_level, is_correct, created_at) VALUES (?, ?, ?, ?, ?, ?)",
        (user["id"] if user else None, message, data.get("category"), data.get("risk_level"),
         1 if data.get("is_correct") else 0, datetime.now().isoformat()),
    )
    conn.commit()
    conn.close()
    return jsonify({"ok": True, "message": "Thank you. Your feedback helps improve ScamShield AI."})


@app.route("/api/admin/stats")
def admin_stats():
    user = current_user()
    if not user or user["role"] != "admin":
        return jsonify({"error": "Admin access only."}), 403
    conn = get_db()
    users = conn.execute("SELECT id, name, email, role, created_at FROM users ORDER BY id").fetchall()
    total = conn.execute("SELECT COUNT(*) c FROM history").fetchone()["c"]
    threats = conn.execute("SELECT COUNT(*) c FROM history WHERE risk_level = 'High'").fetchone()["c"]
    safe = conn.execute("SELECT COUNT(*) c FROM history WHERE risk_level = 'Low'").fetchone()["c"]
    fb_total = conn.execute("SELECT COUNT(*) c FROM feedback").fetchone()["c"]
    fb_correct = conn.execute("SELECT COUNT(*) c FROM feedback WHERE is_correct = 1").fetchone()["c"]
    conn.close()
    return jsonify({
        "total_scans": total, "threats": threats, "safe": safe, "feedback_total": fb_total, "feedback_correct": fb_correct,
        "users": [dict(u) for u in users],
    })


@app.route("/api/admin/retrain", methods=["POST"])
def admin_retrain():
    user = current_user()
    if not user or user["role"] != "admin":
        return jsonify({"error": "Admin access only."}), 403
    try:
        import csv as csv_module
        from sklearn.feature_extraction.text import TfidfVectorizer
        from sklearn.naive_bayes import MultinomialNB
        from sklearn.linear_model import LogisticRegression
        from sklearn.svm import LinearSVC
        from sklearn.calibration import CalibratedClassifierCV
        from sklearn.pipeline import Pipeline
        from sklearn.model_selection import train_test_split
        from sklearn.metrics import accuracy_score

        base = os.path.dirname(os.path.abspath(__file__))
        messages, labels = [], []
        with open(os.path.join(base, "dataset.csv"), encoding="utf-8") as f:
            for row in csv_module.DictReader(f):
                messages.append(row["message"]); labels.append(row["label"])

        # Add feedback the user confirmed as correct
        category_to_label = {
            "Likely Scam / Phishing": "scam",
            "Spam / Promotional": "spam",
            "Looks Safe": "legitimate",
        }
        conn = get_db()
        fb = conn.execute(
            "SELECT message, predicted_category FROM feedback WHERE is_correct = 1"
        ).fetchall()
        conn.close()
        added = 0
        for row in fb:
            label = category_to_label.get(row["predicted_category"])
            if label and row["message"] not in messages:
                messages.append(row["message"]); labels.append(label); added += 1

        x_train, x_test, y_train, y_test = train_test_split(
            messages, labels, test_size=0.2, random_state=42, stratify=labels
        )
        candidates = {
            "Multinomial Naive Bayes": MultinomialNB(),
            "Logistic Regression": LogisticRegression(max_iter=1000),
            "Linear SVM": CalibratedClassifierCV(LinearSVC()),
        }
        results, best_name, best_acc, best_model = {}, None, -1, None
        for name, clf in candidates.items():
            pipe = Pipeline([
                ("tfidf", TfidfVectorizer(lowercase=True, ngram_range=(1, 2), sublinear_tf=True)),
                ("clf", clf),
            ])
            pipe.fit(x_train, y_train)
            acc = accuracy_score(y_test, pipe.predict(x_test))
            results[name] = round(float(acc) * 100, 2)
            if acc > best_acc:
                best_name, best_acc, best_model = name, acc, pipe

        # Retrain best on full data and save
        best_model.fit(messages, labels)
        with open(os.path.join(base, "model.pkl"), "wb") as f:
            pickle.dump(best_model, f)
        global MODEL
        MODEL = best_model
        return jsonify({
            "ok": True,
            "dataset_size": len(messages),
            "feedback_added": added,
            "results": results,
            "best_model": best_name,
            "best_accuracy": round(float(best_acc) * 100, 2),
        })
    except Exception as e:
        return jsonify({"error": f"Retraining failed: {e}"}), 500


@app.route("/")
def home():
    return jsonify({
        "app": "ScamShield AI",
        "status": "running",
        "message": "Backend is working!",
        "ml_model": "loaded" if MODEL is not None else "not found",
    })


@app.route("/api/health")
def health():
    return jsonify({
        "status": "ok",
        "ai_engine": "ready",
        "ml_model": "loaded" if MODEL is not None else "not found",
    })


@app.route("/api/analyze/message", methods=["POST"])
def analyze_message():
    data = request.get_json(silent=True) or {}
    message = (data.get("message") or "").strip()
    if not message:
        return jsonify({"error": "Please enter a message or link to check."}), 400
    return jsonify(analyse_text(message))


@app.route("/api/analyze/url", methods=["POST"])
def analyze_url():
    data = request.get_json(silent=True) or {}
    url = (data.get("url") or data.get("message") or "").strip()
    if not url:
        return jsonify({"error": "Please enter a link to check."}), 400

    from urllib.parse import urlparse
    candidate = url if "://" in url else "http://" + url
    parsed = urlparse(candidate)
    host = (parsed.hostname or "").lower()
    details = []
    score = 0

    def check(condition, bad_label, good_label, points):
        nonlocal score
        if condition:
            details.append({"label": bad_label, "status": "bad"})
            score += points
        else:
            details.append({"label": good_label, "status": "good"})

    check(parsed.scheme != "https", "Not using HTTPS (no secure connection)", "Uses HTTPS secure connection", 15)
    check(bool(re.match(r"^\d+\.\d+\.\d+\.\d+$", host)), "Website address is a raw IP number", "Website has a proper domain name", 25)
    check("@" in url, "Contains @ symbol (can hide the real destination)", "No @ symbol trick", 20)
    check(host.count("-") >= 2, "Domain has many hyphens (common in fake sites)", "Domain name looks normal", 12)
    check(host.count(".") >= 3, "Too many subdomains (can hide the real site)", "Normal number of subdomains", 12)
    check(bool(re.search(r"\.(xyz|top|click|online|site|info|live|buzz|zip)$", host)),
          "Suspicious domain ending (often used for scams)", "Common domain ending", 18)
    check(any(x in host for x in ["bit.ly", "tinyurl", "t.co", "rb.gy", "goo.gl"]),
          "Shortened link (real destination is hidden)", "Full link, destination is visible", 20)
    brands = ["hbl", "meezan", "ubl", "mcb", "jazzcash", "easypaisa", "paypal", "google", "facebook", "whatsapp"]
    brand_hit = [b for b in brands if b in host and not host.endswith(b + ".com") and not host.endswith(b + ".com.pk")]
    check(bool(brand_hit), f"Uses brand name '{brand_hit[0]}' but is not the official site" if brand_hit else "",
          "No brand impersonation detected", 25)
    check(any(w in url.lower() for w in ["login", "verify", "secure", "update", "confirm", "account"]),
          "Link contains login/verify pressure words", "No login/verify pressure words", 10)
    check(len(url) > 75, "Link is unusually long", "Link length is normal", 8)
    check("xn--" in host, "Punycode domain (can imitate real websites)", "No punycode imitation", 20)

    score = min(score, 97)
    if score >= 45:
        category, risk = "Dangerous Link - Do Not Open", "High"
        advice = "Do not open this link and do not enter any details. Open the official app or website yourself instead."
    elif score >= 20:
        category, risk = "Suspicious Link - Be Careful", "Medium"
        advice = "This link has warning signs. Verify through the official app or website before opening it."
    else:
        category, risk = "Link Looks Normal", "Low"
        advice = "No major warning signs found in the link structure. Still, never enter OTP codes or passwords from a link someone sent you."

    result = analyse_text(url)
    return jsonify({
        "category": category,
        "risk_level": risk,
        "confidence": max(55, min(97, 55 + score // 2)) if risk != "Low" else max(60, 92 - score),
        "warning_signs": [d["label"] for d in details if d["status"] == "bad"] or ["No major link warning signs"],
        "advice": advice,
        "ml_label": result.get("ml_label"),
        "ml_confidence": result.get("ml_confidence"),
        "url_details": details,
        "host": host,
    })


@app.route("/api/analyze/image", methods=["POST"])
def analyze_image():
    if "image" not in request.files:
        return jsonify({"error": "Please upload a screenshot image."}), 400
    image = request.files["image"]
    try:
        from PIL import Image
        import pytesseract
        pytesseract.pytesseract.tesseract_cmd = r"C:\Program Files\Tesseract-OCR\tesseract.exe"
        text = pytesseract.image_to_string(Image.open(image.stream)).strip()
    except Exception as e:
        return jsonify({"error": f"OCR could not read this image. Details: {e}"}), 501
    if not text:
        return jsonify({
            "error": "No readable text found in this screenshot. Please upload a clearer image or paste the text."
        }), 422
    result = analyse_text(text)
    result["extracted_text"] = text
    return jsonify(result)


@app.route("/api/assistant/chat", methods=["POST"])
def assistant_chat():
    data = request.get_json(silent=True) or {}
    question = (data.get("question") or "").strip()
    language = data.get("language") or "en"
    last = data.get("last_result") or {}
    q = question.lower()
    roman = language == "ur" or "roman urdu" in q

    if "report" in q:
        answer = (
            "Report karne ke liye: scam number ko PTA par report karo, aur paisay ka nuqsan ho to "
            "FIA Cyber Crime (complaint.fia.gov.pk) ya apne bank ki helpline par foran call karo. "
            "Screenshot aur number sambhal kar rakho."
            if roman else
            "To report: report the scam number to PTA, and if money is involved, contact FIA Cyber Crime "
            "(complaint.fia.gov.pk) and your bank helpline immediately. Keep the screenshot and number as evidence."
        )
    elif "what should i do" in q or "kya kar" in q or "ab kya" in q:
        answer = (
            "Reply mat karo, link mat kholo, OTP ya paisay bilkul mat bhejo. Bank ko official number par "
            "khud call karke verify karo, phir number block karke report kar do."
            if roman else
            "Do not reply, do not open the link, and never send OTP codes or money. Call your bank yourself "
            "on its official number to verify, then block and report the sender."
        )
    elif "why" in q or "risky" in q or "kyun" in q or last:
        signs = ", ".join(last.get("warning_signs", [])) if last else ""
        if roman:
            answer = (
                f"Ye is liye risky hai: {signs}. " if signs else
                "Aam taur par scam messages mein urgency, prize ka lalach, OTP ki demand aur ajeeb link hota hai. "
            ) + "Bank kabhi OTP nahi maangta, aur asal offers mein paisay pehle nahi maange jate."
        else:
            answer = (
                f"This looks risky because: {signs}. " if signs else
                "Scam messages usually combine urgency, a prize or threat, an OTP/money request, and a strange link. "
            ) + "Banks never ask for OTP codes, and genuine offers never ask you to pay first."
    elif "otp" in q:
        answer = (
            "OTP sirf aap ke liye hota hai. Bank, JazzCash, Easypaisa ya koi bhi asal idara kabhi OTP nahi maangta. "
            "Jo OTP maange, wo scam hai."
            if roman else
            "An OTP is only for you. Banks, JazzCash, Easypaisa, or any real organisation will never ask for it. "
            "Anyone asking for your OTP is running a scam."
        )
    else:
        answer = (
            "Main scam safety mein madad kar sakta hoon. Koi suspicious message check karo, phir mujh se poochho: "
            "'Why is this risky?', 'What should I do now?' ya 'How do I report this?'"
            if roman else
            "I can help with scam safety. Check a suspicious message first, then ask me: "
            "'Why is this risky?', 'What should I do now?', or 'How do I report this?'"
        )
    return jsonify({"answer": answer})


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)))
