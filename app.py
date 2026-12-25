# -*- coding: utf-8 -*-
"""
Server tram quan trac ESP32-S3 - ban chay tren cloud (Render), khong can laptop.

- Nguoi xem (dien thoai, may tinh): dang nhap bang mat khau APP_PASSWORD.
- ESP32 gui du lieu kem header "X-Device-Key: <DEVICE_KEY>".
- Bien moi truong (dat tren Render > Environment):
    APP_PASSWORD  mat khau dang nhap web
    DEVICE_KEY    khoa bi mat ESP32 dung de gui du lieu (giong trong firmware)
    SECRET_KEY    khoa ky cookie dang nhap (Render tu tao)
    TZ            Asia/Ho_Chi_Minh (de gio hien dung gio Viet Nam)
"""
import csv, math, os, secrets, time
from collections import deque
from datetime import datetime, timedelta
from functools import wraps

from flask import Flask, jsonify, redirect, render_template_string, request, send_file, session

if hasattr(time, "tzset"):
    os.environ.setdefault("TZ", "Asia/Ho_Chi_Minh")
    time.tzset()

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DASHBOARD_FILE = os.path.join(BASE_DIR, "giao_dien", "dashboard.html")
DATA_DIR = os.path.join(BASE_DIR, "DATA_CSV")

APP_PASSWORD = os.environ.get("APP_PASSWORD", "")
DEVICE_KEY = os.environ.get("DEVICE_KEY", "")
if not APP_PASSWORD or not DEVICE_KEY:
    raise RuntimeError("Chua dat bien moi truong APP_PASSWORD va DEVICE_KEY tren Render (muc Environment).")

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=True,
    PERMANENT_SESSION_LIFETIME=timedelta(days=30),
)

# ===================== DANG NHAP =====================
def client_ip():
    fwd = request.headers.get("X-Forwarded-For", "")
    return fwd.split(",")[0].strip() if fwd else (request.remote_addr or "?")

_failed = {}  # ip -> (so lan sai, khoa toi thoi diem)

def login_required(api=False):
    def deco(fn):
        @wraps(fn)
        def wrapper(*a, **kw):
            if session.get("ok"):
                return fn(*a, **kw)
            if api:
                return jsonify({"error": "unauthorized"}), 401
            return redirect("/login")
        return wrapper
    return deco

def device_only(fn):
    @wraps(fn)
    def wrapper(*a, **kw):
        key = request.headers.get("X-Device-Key", "")
        if not secrets.compare_digest(key.encode(), DEVICE_KEY.encode()):
            return jsonify({"error": "forbidden"}), 403
        return fn(*a, **kw)
    return wrapper

LOGIN_HTML = """
<!DOCTYPE html><html lang="vi"><head><meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Đăng nhập - Trồng hành</title>
<meta name="theme-color" content="#F2F2F4">
<link href="https://fonts.googleapis.com/css2?family=Be+Vietnam+Pro:wght@400;600;700&display=swap" rel="stylesheet">
<style>
 body{font-family:'Be Vietnam Pro',system-ui,sans-serif;background:#F2F2F4;color:#1D1D1F;display:flex;
      min-height:100vh;align-items:center;justify-content:center;margin:0;padding:20px}
 form{background:#fff;border-radius:20px;padding:28px;width:100%;max-width:360px}
 h1{font-size:22px;font-weight:700;letter-spacing:-.02em;margin:0}
 p{font-size:14px;color:#6E6E73;margin:8px 0 20px}
 input{width:100%;box-sizing:border-box;padding:13px;border-radius:12px;border:1.5px solid #E4E4E8;
       background:#F2F2F4;color:#1D1D1F;font-size:16px;margin-bottom:12px;font-family:inherit}
 input:focus{outline:none;border-color:#0A66D8;background:#fff}
 button{width:100%;padding:13px;border:none;border-radius:999px;background:#1D1D1F;color:#fff;
        font-weight:600;font-size:15px;cursor:pointer;font-family:inherit}
 .err{color:#fff;background:#E5484D;border-radius:10px;padding:9px 12px;font-size:14px;margin-bottom:12px}
</style></head><body>
<form method="post" action="/login">
  <h1>Trồng hành</h1>
  <p>Nhập mật khẩu để xem số liệu và điều khiển đèn, quạt, bơm.</p>
  {% if err %}<div class="err">{{ err }}</div>{% endif %}
  <input type="password" name="password" placeholder="Mật khẩu" autofocus autocomplete="current-password">
  <button type="submit">Đăng nhập</button>
</form></body></html>
"""

@app.route("/login", methods=["GET", "POST"])
def login():
    if session.get("ok"):
        return redirect("/")
    err = None
    if request.method == "POST":
        ip = client_ip()
        count, locked_until = _failed.get(ip, (0, 0))
        if locked_until and time.time() >= locked_until:
            count, locked_until = 0, 0
        if time.time() < locked_until:
            err = "Sai quá nhiều lần. Thử lại sau 5 phút."
        elif secrets.compare_digest(request.form.get("password", "").encode("utf-8"), APP_PASSWORD.encode("utf-8")):
            _failed.pop(ip, None)
            session.permanent = True
            session["ok"] = True
            return redirect("/")
        else:
            count += 1
            _failed[ip] = (count, time.time() + 300 if count >= 5 else 0)
            err = "Sai mật khẩu." if count < 5 else "Sai 5 lần, khóa 5 phút."
    return render_template_string(LOGIN_HTML, err=err)

@app.route("/logout")
def logout():
    session.clear()
    return redirect("/login")

@app.route("/healthz")
def healthz():
    return "ok"

# ===================== DU LIEU =====================
# "relay1" la ten truong trong giao thuc voi ESP32, tuc la DEN (MOSFET 1).
HISTORY_MAX = 120            # ~6 phut o chu ky 3 s
history = deque(maxlen=HISTORY_MAX)
ONLINE_TIMEOUT_S = 15

latest_data = {
    "device_id": "esp32s3_water_01",
    "temperature": None, "voltage_v": 0.0, "current_ma": 0.0, "power_mw": 0.0,
    "ina226_active": False, "relay1": False, "relay2": False,
    "last_update": "Đang chờ kết nối...", "online": False,
}
last_seen_dt = None
# mode: "local" = ESP32 tu bat relay theo nhiet do; "remote" = bam tay tren web
# None = chua biet -> lay theo che do tram bao len lan dau (tram nho che do trong flash)
relay_control = {"relay1": False, "relay2": False, "mode": None,
                 "fan": 0,           # toc do quat 0..100 % (che do REMOTE)
                 "pump": False,      # bom 12V bat/tat (che do REMOTE)
                 "led_pct": 100, "pump_pct": 100,   # cuong do 10..100 %, buoc 10 (che do REMOTE)
                 "soil_cal": None}   # lenh dat moc do am dat dang cho tram lam: {"id": ..., "point": "dry"/"wet"}
relay_feedback = False
OPTIONAL_FIELDS = ("salinity_ppt", "ph", "ec_ms_cm", "humidity", "air_temp", "soil_pct")
LOCAL_SRC, LOCAL_N1, LOCAL_N2 = "water", 30.0, 33.0

def keep_led_level(pct):
    """Giu do sang den dang co khi chuyen sang REMOTE, lam tron ve buoc 10."""
    if pct:
        relay_control["led_pct"] = to_level(pct)

def to_level(pct):
    return max(10, min(100, int(float(pct) + 5) // 10 * 10))

def run_ai_forecast():
    """Du bao xu huong nhiet do khong khi (hoi quy tuyen tinh OLS) + phat hien xung dong bat thuong (Z-score)."""
    pts = [(i, it["air_temp"], it["current_ma"]) for i, it in enumerate(history) if it.get("air_temp") is not None]
    n = len(pts)
    if n < 5:
        return {"status": "ĐANG THU THẬP DỮ LIỆU", "temp_5m": None, "temp_15m": None, "slope_per_min": 0.0,
                "risk_level": "NORMAL", "advice": f"Cần tối thiểu 5 mẫu để ổn định mô hình hồi quy ({n}/5 mẫu)."}
    recent = pts[-30:]
    m = len(recent)
    xs = [p[0] for p in recent]; ys = [p[1] for p in recent]; cs = [p[2] for p in recent]
    mx, my = sum(xs) / m, sum(ys) / m
    den = sum((x - mx) ** 2 for x in xs)
    slope_sample = sum((x - mx) * (y - my) for x, y in zip(xs, ys)) / den if den > 0 else 0.0
    slope_min = slope_sample * 20.0          # chu ky 3 s -> 20 mau / phut
    cur = ys[-1]
    p5, p15 = round(cur + slope_min * 5, 2), round(cur + slope_min * 15, 2)
    mc = sum(cs) / m
    sd = math.sqrt(sum((c - mc) ** 2 for c in cs) / m)
    z = abs(cs[-1] - mc) / sd if sd > 0.5 else 0.0

    risk, advice = "NORMAL", "Hệ thống vận hành ổn định. Nhiệt độ và dòng tải nằm trong vùng an toàn."
    if p5 >= 35.0 or cur >= 35.0:
        risk, advice = "CRITICAL", f"CẢNH BÁO NHIỆT CAO: Dự báo đạt {p5}°C sau 5 phút. Nên bật quạt làm mát!"
    elif abs(slope_min) >= 0.4:
        risk = "WARNING"
        advice = f"Biến thiên nhiệt {'tăng nhanh' if slope_min > 0 else 'giảm nhanh'} ({slope_min:+.2f} °C/phút). Theo dõi sát tải."
    elif z > 3.0:
        risk, advice = "WARNING", f"Phát hiện xung dòng bất thường ({cs[-1]:.1f} mA, Z={z:.1f}). Kiểm tra đóng/ngắt tải."
    return {"status": "HOẠT ĐỘNG (OLS + Z-SCORE)", "temp_5m": p5, "temp_15m": p15,
            "slope_per_min": round(slope_min, 3), "risk_level": risk, "advice": advice}

# ===================== TRANG WEB =====================
@app.route("/")
@login_required()
def index():
    # Chap nhan ca 2 cach tai len GitHub: giao_dien/dashboard.html hoac dashboard.html o ngoai cung
    path = next((p for p in (DASHBOARD_FILE, os.path.join(BASE_DIR, "dashboard.html")) if os.path.isfile(p)), None)
    if not path:
        return ("Thiếu file dashboard.html trong repo GitHub. Tải file giao_dien/dashboard.html lên repo, "
                "Render sẽ tự deploy lại sau 2-3 phút.", 500, {"Content-Type": "text/plain; charset=utf-8"})
    resp = send_file(path, mimetype="text/html")
    resp.headers["Cache-Control"] = "no-cache"
    return resp

@app.route("/api/state")
@login_required(api=True)
def api_state():
    online = bool(last_seen_dt and (datetime.now() - last_seen_dt) < timedelta(seconds=ONLINE_TIMEOUT_S))
    latest_data["online"] = online
    return jsonify({
        "latest": latest_data,
        "relay_control": relay_control,
        "relay_feedback": relay_feedback,
        "last_seen_s": (datetime.now() - last_seen_dt).total_seconds() if last_seen_dt else None,
        "remote": True,
        "ai": run_ai_forecast(),
        "history": list(history),
    })

@app.route("/api/relay/<int:ch>", methods=["POST"])
@login_required(api=True)
def api_relay_set(ch):
    if ch not in (1, 2):
        return jsonify({"error": "kênh không hợp lệ"}), 400
    body = request.get_json(silent=True) or {}
    relay_control[f"relay{ch}"] = bool(body.get("on"))
    return jsonify(relay_control)

@app.route("/api/mode", methods=["POST"])
@login_required(api=True)
def api_mode():
    body = request.get_json(silent=True) or {}
    mode = body.get("mode")
    if mode not in ("local", "remote"):
        return jsonify({"error": "mode phải là local hoặc remote"}), 400
    if mode == "remote" and relay_control.get("mode") != "remote":
        # vua chuyen sang REMOTE: giu nguyen trang thai relay hien tai
        relay_control["relay1"] = bool(latest_data.get("relay1", False))
        relay_control["relay2"] = bool(latest_data.get("relay2", False))
        relay_control["fan"] = int(latest_data.get("fan_pct") or 0)
        relay_control["pump"] = bool(latest_data.get("pump", False))
        keep_led_level(latest_data.get("led_pct"))
    relay_control["mode"] = mode
    return jsonify(relay_control)

@app.route("/api/pump", methods=["POST"])
@login_required(api=True)
def api_pump():
    relay_control["pump"] = bool((request.get_json(silent=True) or {}).get("on"))
    latest_data["pump_msg"] = None
    return jsonify(relay_control)

@app.route("/api/level/<name>", methods=["POST"])
@login_required(api=True)
def api_level(name):
    # Cuong do den / bom 10..100 %, buoc 10. Chi doi cuong do, khong tu bat.
    if name not in ("led", "pump"):
        return jsonify({"error": "chỉ có led hoặc pump"}), 400
    try:
        pct = to_level((request.get_json(silent=True) or {}).get("pct"))
    except (TypeError, ValueError, OverflowError):
        return jsonify({"error": "pct phải là số 10..100"}), 400
    relay_control[f"{name}_pct"] = pct
    return jsonify(relay_control)

@app.route("/api/fan", methods=["POST"])
@login_required(api=True)
def api_fan():
    # Dat toc do quat 0..100 %; 1..19 % duoc nang len 20 % (quat 12V khong quay noi o muc thap hon)
    try:
        pct = int((request.get_json(silent=True) or {}).get("pct"))
    except (TypeError, ValueError):
        return jsonify({"error": "pct phải là số 0..100"}), 400
    pct = max(0, min(100, pct))
    if 0 < pct < 20:
        pct = 20
    relay_control["fan"] = pct
    return jsonify(relay_control)

@app.route("/api/soil_cal", methods=["POST"])
@login_required(api=True)
def api_soil_cal():
    # Dat moc do am dat: "dry" = dau do dang kho (0 %), "wet" = dang nhung nuoc (100 %)
    point = (request.get_json(silent=True) or {}).get("point")
    if point not in ("dry", "wet"):
        return jsonify({"error": "point phải là dry hoặc wet"}), 400
    # id theo thoi gian: khong trung voi lenh cu ma tram da luu, ke ca khi server khoi dong lai
    relay_control["soil_cal"] = {"id": int(time.time()), "point": point}
    latest_data["soil_cal_msg"] = None
    return jsonify(relay_control)

@app.route("/download_csv")
@login_required()
def download_csv():
    path = os.path.join(DATA_DIR, "telemetry_log.csv")
    if os.path.isfile(path):
        return send_file(path, as_attachment=True, download_name="telemetry_log.csv")
    return "Chưa có dữ liệu CSV.", 404

# ===================== DANH CHO ESP32 =====================
@app.route("/api/relay_cmd")
@device_only
def get_relay_cmd():
    return jsonify(relay_control)

@app.route("/api/telemetry", methods=["POST"])
@device_only
def telemetry():
    global last_seen_dt, relay_feedback
    p = request.get_json(silent=True) or {}
    if "relay1" in p or "relay2" in p:
        relay_feedback = True
    now = datetime.now()
    last_seen_dt = now
    now_str, t_short = now.strftime("%Y-%m-%d %H:%M:%S"), now.strftime("%H:%M:%S")

    temp = p.get("temperature")
    volt = float(p.get("voltage_v") or 0.0)
    curr = float(p.get("current_ma") or 0.0)
    powr = float(p.get("power_mw") or 0.0)
    latest_data.update({
        "device_id": p.get("device_id", "esp32s3_water_01"),
        "temperature": temp, "voltage_v": volt, "current_ma": curr, "power_mw": powr,
        "ina226_active": p.get("ina226_active", False),
        "relay1": p.get("relay1", False), "relay2": p.get("relay2", False),
        "last_update": now_str, "online": True,
    })
    extra = {}
    for k in OPTIONAL_FIELDS:
        if p.get(k) is not None:
            try:
                extra[k] = float(p[k])
            except (TypeError, ValueError):
                pass
    latest_data.update(extra)
    if "soil_pct" not in p:                 # cam bien dat bi rut / dut day -> khong giu so cu
        latest_data.pop("soil_pct", None)

    # Do am dat: tin hieu (mV) va 2 moc hieu chuan tram dang dung; chan doan: ly do khoi dong, thoi gian chay, song Wi-Fi
    for k in ("soil_mv", "soil_dry", "soil_wet", "rst", "uptime_s", "rssi", "air_sensor",
              "fan_pct", "fan_t_on", "fan_t_full", "pump", "pump_run_s", "pump_rest_s", "pump_timeout",
              "pump_soil_on", "pump_soil_off", "pump_max_s", "water_ok", "led_pct", "pump_pct"):
        latest_data[k] = p.get(k)
    # Bom REMOTE tu tat vi chay qua lau -> dua lenh tren web ve "tat" (tram doi lenh tat moi cho bat lai)
    if p.get("pump_timeout") and relay_control.get("pump"):
        relay_control["pump"] = False
        if p.get("water_ok") is False:
            latest_data["pump_msg"] = f"Hết nước lúc {t_short}, bơm không chạy"
        else:
            latest_data["pump_msg"] = f"Bơm đã tự tắt lúc {t_short} vì đã chạy đủ {int(p.get('pump_max_s') or 60)} giây"
    cal = relay_control.get("soil_cal")
    if cal and p.get("soil_cal_ack") == cal["id"]:
        relay_control["soil_cal"] = None
        ten = "khô (0 %)" if cal["point"] == "dry" else "ướt (100 %)"
        latest_data["soil_cal_msg"] = f"Đã đặt mốc {ten} lúc {t_short}"

    st_mode = p.get("mode")
    if st_mode in ("local", "remote"):
        if relay_control.get("mode") is None:     # server vua khoi dong: theo che do tram dang chay
            relay_control["mode"] = st_mode
            relay_control["relay1"] = bool(p.get("relay1", False))
            relay_control["relay2"] = bool(p.get("relay2", False))
            relay_control["fan"] = int(p.get("fan_pct") or 0)
            relay_control["pump"] = bool(p.get("pump", False))
            keep_led_level(p.get("led_pct"))
            if p.get("pump_pct"):
                relay_control["pump_pct"] = to_level(p["pump_pct"])
        latest_data.update({
            "auto_mode": st_mode == "local",
            "auto_src": p.get("auto_src", LOCAL_SRC),
            "nguong1": p.get("nguong1", LOCAL_N1),
            "nguong2": p.get("nguong2", LOCAL_N2),
        })

    history.append({"time": t_short, "temperature": float(temp) if temp is not None else None,
                    "voltage_v": volt, "current_ma": curr, "power_mw": powr, **extra})

    # Luu CSV (o dia tam cua Render: mat khi server khoi dong lai / deploy lai)
    os.makedirs(DATA_DIR, exist_ok=True)
    path = os.path.join(DATA_DIR, "telemetry_log.csv")
    new_file = not os.path.isfile(path)
    with open(path, "a", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        if new_file:
            w.writerow(["timestamp", "air_temp_c", "humidity_pct", "voltage_v", "current_ma", "power_mw",
                        "soil_pct", "water_ok", "mode", "led", "fan_pct", "pump"])
        w.writerow([now_str, extra.get("air_temp"), extra.get("humidity"), volt, curr, powr,
                    extra.get("soil_pct"), p.get("water_ok"), st_mode, latest_data["relay1"], p.get("fan_pct"), p.get("pump")])
    return jsonify(relay_control)

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)))
