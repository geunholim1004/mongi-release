#!/usr/bin/env python3
"""몽이 연결 서버: 아이 폰과 부모 폰 사이에서 암호문만 전달한다. 표준 라이브러리만 사용."""
import email.message, hashlib, hmac, http.server, io, json, os, re, secrets, smtplib, socketserver, ssl, struct, subprocess, sys, threading, time, urllib.request, zipfile
from urllib.parse import urlsplit, parse_qs, unquote

SV = 3  # 서버 프로그램의 버전. 고칠 때마다 하나씩 올린다
DATA = os.environ.get("MONGI_DATA", "./data")
INVITE = os.environ.get("MONGI_INVITE", "")
ADMIN = os.environ.get("MONGI_ADMIN", "")
PORT = int(os.environ.get("MONGI_PORT", "8080"))
PROXY = os.environ.get("MONGI_PROXY", "")  # 앞에 있는 것: cf(Cloudflare 터널), caddy, 없으면 빈칸
MAX_STATE, MAX_CMD, MAX_CMDS, MAX_ROOMS = 600_000, 60_000, 500, int(os.environ.get("MONGI_ROOMS", "200"))
IDRE = re.compile(r"^[0-9a-f]{32}$")
rooms, glock, fails, latest, online = {}, threading.Lock(), {}, {}, [0]
APK = os.path.join(DATA, "app.apk")
# 새 버전을 가져오는 곳. 여기 올라온 것은 승인 전까지 어느 폰에도 알리지 않는다
FEED = os.environ.get("MONGI_FEED", "https://raw.githubusercontent.com/geunholim1004/mongi-release/main/")
NEXT, waiting, feed = os.path.join(DATA, "next.apk"), {}, {"at": 0.0, "lock": threading.Lock()}
# 앱 서명 키의 공개 부분. 이 키로 서명한 새 버전만 받는다
KEY = int("""A6C4C7EB54261EC84BA9DEB2DB77475DB99CAB03430F165FA434125A914578F3A1C993B381DC04FBA8D2D4F089C90C0B
D4DE59C9AF5AA732EDEC6D5FEB3688C2A05E05C1A5F48918A15E7BE4DD7200A4C2A8C444A2266AF14E06349733B4D876
90F2A12321DAEC473C2707B2926BFB9D4988F1195C84B494057FFB455141C09A861A1BF84DB222A5D64BAF40296EC399
724247C22F4165A991F8E88C36B0580DDECC35612C54E0C0385689C20D9CC31BD89E12F9196892198816A520C2D406C8
5A9E35ADDE7AF6274D10B158775D6B902B9B209C5D52C499BCA3EA163416E7651D254AC8F1E2CA36E8E5BAE6F7F6ED61
F2A60D019E0D4CEC07EB5031A4E0A4AE871CC77A9430D6E42010A432F4BCD5305877DB0583B452B0E60178BBF63CDF25
99EC310314B78B9BB040D79965B2F3E60CB0E3B143D9DC7F82BC8B9CC305521F63A2BE1380DA42E94C5D71B7F2B5FBB0
6058A5E1C6504DDDEF8B49EC0BA9E6B8F4D15883CB3595B0F9B95B7CBD4E133C4479B27DB35DD067DC0BBA9BD78FC111""".replace("\n", ""), 16)


# ---------- 설치 파일에 쪽지 넣기 ----------
TAG = 0x6D6F6E67


def tagged(path, note):
    """설치 파일의 서명 묶음에 쪽지(서버 주소, 한 번 쓰는 연결 열쇠)를 넣어 조각으로 돌려준다.
    서명은 이 자리를 뺀 나머지를 지키므로 그대로 유효하다. 열쇠는 적어 두지 않고 이 응답에만 들어간다."""
    size = os.path.getsize(path)
    f = open(path, "rb")
    f.seek(size - 22)
    end = f.read(22)
    if end[:4] != b"PK\5\6":
        f.close()
        raise ValueError
    cd = struct.unpack("<I", end[16:20])[0]
    f.seek(cd - 24)
    n, magic = struct.unpack("<Q16s", f.read(24))
    if magic != b"APK Sig Block 42":
        f.close()
        raise ValueError
    note = json.dumps(note).encode()
    pair = struct.pack("<QI", 4 + len(note), TAG) + note
    big = struct.pack("<Q", n + len(pair))
    start = cd - n - 8
    f.seek(cd)
    tail = f.read(size - cd - 22)
    end = end[:16] + struct.pack("<I", cd + len(pair)) + end[20:]
    return size + len(pair), f, [(0, start), big, (start + 8, cd - 24), pair, big, magic, tail, end]


# ---------- 가입자 보관함: 기록이 있는 곳과 따로, 암호로 잠가 둔다 ----------
BOX = os.path.join(DATA, "members")
MKEY = os.environ.get("MONGI_MEMBERS", "").encode()  # 자료 폴더 밖(codes 파일)에만 있는 열쇠
MAILRE, HEX64 = re.compile(r"^[^\s@<>\"',;:]{1,64}@[A-Za-z0-9.-]{1,180}\.[A-Za-z]{2,24}$"), re.compile(r"^[0-9a-f]{64}$")
mlock, codes, tries = threading.RLock(), {}, {}


def sub(name):
    return hmac.new(MKEY, name.encode(), "sha256").digest()


def lock(name, obj):
    """HMAC-SHA256으로 만든 열쇠 흐름으로 가리고, 다른 열쇠로 봉인한다(바뀌면 열리지 않는다)."""
    raw, iv = json.dumps(obj, ensure_ascii=False).encode(), secrets.token_bytes(16)
    ct = iv + stream(iv, raw)
    return ct + hmac.new(sub("seal"), name.encode() + b"|" + ct, "sha256").digest()


def unlock(name, b):
    ct, tag = b[:-32], b[-32:]
    if not hmac.compare_digest(tag, hmac.new(sub("seal"), name.encode() + b"|" + ct, "sha256").digest()):
        raise ValueError
    return json.loads(stream(ct[:16], ct[16:]))


def stream(iv, raw):
    k, n = sub("hide"), (len(raw) + 31) // 32
    ks = b"".join(hmac.new(k, iv + struct.pack(">Q", i), "sha256").digest() for i in range(n))[:len(raw)]
    return (int.from_bytes(raw, "big") ^ int.from_bytes(ks, "big")).to_bytes(len(raw), "big") if raw else b""


def mid(mail):
    return hmac.new(sub("name"), mail.strip().lower().encode(), "sha256").hexdigest()[:32]


def getm(i):
    try:
        with open(os.path.join(BOX, i + ".m"), "rb") as f:
            return unlock(i, f.read())
    except OSError:
        return None


def putm(i, m):
    put(os.path.join(BOX, i + ".m"), lock(i, m))


def hard(key, salt):
    """폰에서 이미 한 번 갈아 온 열쇠를 다시 갈아서 둔다. 비밀번호 자체는 서버에 오지 않는다."""
    return hashlib.scrypt(bytes.fromhex(key), salt=bytes.fromhex(salt), n=2 ** 14, r=8, p=1, maxmem=2 ** 26).hex()


def setkey(m, key):
    m["salt"] = secrets.token_hex(16)
    m["key"] = hard(key, m["salt"])


def over(what, limit, span):
    """같은 일을 정해진 시간 안에 너무 여러 번 했는지"""
    now = time.time()
    with glock:
        if len(tries) > 5000:
            for k in [k for k, a in tries.items() if now - a[-1] > 86400]:
                del tries[k]
        a = [t for t in tries.get(what, []) if now - t < span]
        if len(a) >= limit:
            tries[what] = a
            return True
        tries[what] = a + [now]
        return False


def mailbox():
    try:
        with open(os.path.join(BOX, "mail"), "rb") as f:
            return unlock("mail", f.read())
    except (OSError, ValueError):
        return None


def send_mail(box, to, title, text):
    m = email.message.EmailMessage()
    m["Subject"], m["From"], m["To"] = title, "몽이 다이어리 <%s>" % box["addr"], to
    m.set_content(text)
    test = os.environ.get("MONGI_SMTP")  # 시험용 우체국
    if test:
        h, p = test.split(":")
        with smtplib.SMTP(h, int(p), timeout=10) as s:
            return s.send_message(m)
    with smtplib.SMTP_SSL("smtp.gmail.com", 465, timeout=20, context=ssl.create_default_context()) as s:
        s.login(box["addr"], box["pass"])
        s.send_message(m)


def seen(what):
    """누가 언제 열어 봤는지 남긴다. 이름이나 이메일은 적지 않는다."""
    with mlock, open(os.path.join(BOX, "log"), "a") as f:
        f.write(json.dumps({"t": int(time.time()), "do": what}) + "\n")


def load_apk(raw=None):
    """설치 파일 안의 assets/version.json을 읽어 새 버전 정보를 만든다."""
    if raw is None:
        try:
            with open(APK, "rb") as f:
                raw = f.read()
        except OSError:
            return {}
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        v = json.loads(z.read("assets/version.json"))
        z.getinfo("classes.dex")
    if v["app"] != "kr.mongi.diary":
        raise ValueError
    return {"code": int(v["code"]), "name": str(v["name"]), "notes": str(v["notes"]), "size": len(raw),
            "sha256": hashlib.sha256(raw).hexdigest()}


def signed(m):
    """release.json의 서명(RSA-SHA256)이 우리 키로 만든 것인지 본다."""
    return ours("mongi-release\n%d\n%s\n%d" % (m["code"], m["sha256"], m["size"]), m["sig"])


def ours(msg, sig):
    size = (KEY.bit_length() + 7) // 8
    tail = bytes.fromhex("3031300d060960864801650304020105000420") + hashlib.sha256(msg.encode()).digest()
    good = b"\0\1" + b"\xff" * (size - len(tail) - 3) + b"\0" + tail
    sig = int(sig, 16)
    return 0 < sig < KEY and hmac.compare_digest(pow(sig, 65537, KEY).to_bytes(size, "big"), good)


def okhash(v):
    """기다리는 버전의 승인 열쇠를 갈아 둔 값. 저장소에는 이 값만 있고 열쇠는 없다."""
    try:
        m = json.loads(fetch("release.json", 9000))
        if m["code"] == v["code"] and m["sha256"] == v["sha256"] and HEX64.match(m["ok"]) and ours("mongi-approve\n%d\n%s\n%s" % (m["code"], m["sha256"], m["ok"]), m["oksig"]):
            return m["ok"]
    except (OSError, ValueError, KeyError, TypeError):
        pass
    return ""


def fetch(name, limit):
    q = urllib.request.Request(FEED + name, headers={"User-Agent": "mongi", "Cache-Control": "no-cache"})
    with urllib.request.urlopen(q, timeout=20) as f:
        b = f.read(limit + 1)
    if len(b) > limit:
        raise ValueError
    return b


def look_feed(now=False):
    """새 버전이 있으면 받아서 서명, 크기, 해시, 버전을 확인하고 승인을 기다리게 둔다."""
    with feed["lock"]:
        if not FEED or not now and time.time() - feed["at"] < 60:
            return
        feed["at"] = time.time()
        try:
            m = json.loads(fetch("release.json", 9000))
            code = int(m["code"])
            if code <= latest.get("code", 0) and "srv" in m:  # 이미 승인된 버전에 딸린 서버 프로그램
                return renew(m["srv"])
            if code <= max(latest.get("code", 0), waiting.get("code", 0)) or not signed(m) or not re.match(r"^[0-9.]{1,12}$", m["name"]) or m["size"] > 40_000_000:
                return
            raw = fetch("mongi-diary-%s.apk" % m["name"], m["size"])
            if hashlib.sha256(raw).hexdigest() != m["sha256"]:
                return
            v = load_apk(raw)
            if v["code"] != code:
                return
            put(NEXT, raw)
            with glock:
                waiting.clear()
                waiting.update(v)
            ring()
        except (OSError, ValueError, KeyError, TypeError, AttributeError, OverflowError, zipfile.BadZipFile):
            pass


# ---------- 서버 프로그램 스스로 바꾸기 ----------
# 처음 설치한 server.py는 그대로 두고, 승인된 새것은 자료 폴더에 받아 켤 때 골라 쓴다. 켜지지 않으면 앞의 것으로 돌아간다.
SRV = os.path.join(DATA, "srv")


def srvfile(name):
    """받아 둔 서버 프로그램의 경로와 버전. 켤 때마다 서명을 다시 본다."""
    p = os.path.join(SRV, name)
    try:
        with open(p + ".json") as f:
            m = json.load(f)
        with open(p, "rb") as f:
            if hashlib.sha256(f.read()).hexdigest() == m["sha256"] and srvsigned(m):
                return p, m["v"]
    except (OSError, ValueError, KeyError, TypeError):
        pass
    return "", 0


def srvsigned(m):
    return ours("mongi-server\n%d\n%s\n%d" % (m["v"], m["sha256"], m["size"]), m["sig"])


def renew(m):
    """새 서버 프로그램을 받아 따로 켜 보고, 괜찮으면 자리를 넘긴다."""
    bad = os.path.join(SRV, "bad")
    if m["v"] <= SV or m["size"] > 1_000_000 or not srvsigned(m) or os.path.exists(bad) and m["sha256"] in open(bad).read():
        return
    raw = fetch("server-%d.py" % m["v"], m["size"])
    if hashlib.sha256(raw).hexdigest() != m["sha256"]:
        return
    os.makedirs(SRV, mode=0o700, exist_ok=True)
    new, cur = os.path.join(SRV, "new.py"), os.path.join(SRV, "server.py")
    put(new, raw)
    if not tryout(new, m["v"]):
        with open(bad, "a") as f:
            f.write(m["sha256"] + "\n")
        os.remove(new)
        return
    if srvfile("server.py")[1]:
        for e in ("", ".json"):
            os.replace(cur + e, os.path.join(SRV, "prev.py") + e)
    put(cur + ".json", json.dumps(m).encode())
    os.replace(new, cur)
    put(os.path.join(SRV, "starts"), b"0")
    print("mongi renew", m["v"], flush=True)
    os.execve(sys.executable, [sys.executable, "-B", os.environ.get("MONGI_BASE") or os.path.abspath(__file__)],
              {k: v for k, v in os.environ.items() if k not in ("MONGI_RUN", "MONGI_BASE")})


def tryout(path, v):
    """빈 자료 폴더와 옆 포트로 잠깐 켜 본다. 진짜 자료는 건드리지 않는다."""
    t = os.path.join(SRV, "try")
    env = {**os.environ, "MONGI_DATA": t, "MONGI_PORT": str(PORT + 1), "MONGI_FEED": "", "MONGI_RUN": "1", "MONGI_MEMBERS": "x" * 40}
    p = subprocess.Popen([sys.executable, "-B", path], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(40):
            time.sleep(.5)
            if p.poll() is not None:
                return False
            try:
                get = lambda x: urllib.request.build_opener(urllib.request.ProxyHandler({})).open("http://127.0.0.1:%d%s" % (PORT + 1, x), timeout=3).read()
                return json.loads(get("/v1/health")).get("v") == v and b"<main>" in get("/admin") and b"<main>" in get("/ok") and get("/v1/latest") == b"{}"
            except (OSError, ValueError):
                pass
        return False
    finally:
        p.kill()
        p.wait()


def boot():
    """받아 둔 새 서버 프로그램이 있으면 그것을 켠다. 세 번 이어서 제대로 켜지지 않으면 앞의 것으로 돌아간다."""
    path, v = srvfile("server.py")
    n = os.path.join(SRV, "starts")
    if v > SV:
        try:
            with open(n) as f:
                k = int(f.read())
        except (OSError, ValueError):
            k = 0
        if k >= 3:
            with open(os.path.join(SRV, "bad"), "a") as f, open(path, "rb") as g:
                f.write(hashlib.sha256(g.read()).hexdigest() + "\n")
            for e in ("", ".json"):
                os.remove(path + e)
                if srvfile("prev.py")[1] or e and os.path.exists(os.path.join(SRV, "prev.py.json")):
                    os.replace(os.path.join(SRV, "prev.py") + e, path + e)
            put(n, b"0")
            return boot()
        put(n, b"%d" % (k + 1))
        os.execve(sys.executable, [sys.executable, "-B", path], {**os.environ, "MONGI_RUN": "1", "MONGI_BASE": os.path.abspath(__file__)})
    main()


def settled():
    """30초 동안 잘 켜져 있었으면 제대로 켜진 것으로 본다."""
    time.sleep(float(os.environ.get("MONGI_SETTLE", "30")))
    if os.path.exists(os.path.join(SRV, "starts")):
        put(os.path.join(SRV, "starts"), b"0")


def watch():
    while True:
        look_feed()
        time.sleep(300)


def put(path, raw):
    with open(path + ".tmp", "wb") as f:
        f.write(raw)
        f.flush()
        os.fsync(f.fileno())
    os.replace(path + ".tmp", path)


def hide(m):
    a, b = m.split("@")
    return a[:2] + "****@" + b


def ring():
    with glock:
        a = list(rooms.values())
    for r in a:
        with r.cv:
            r.cv.notify_all()


FILES = {"hi.webp": ("assets/v/hi.webp", "image/webp"), "qr.js": ("assets/qrcode.js", "text/javascript; charset=utf-8"),
         "batang.woff2": ("assets/fonts/gowun-batang-korean-700-normal.woff2", "font/woff2"), "dodum.woff2": ("assets/fonts/gowun-dodum-korean-400-normal.woff2", "font/woff2")}
HEAD = """<!doctype html><html lang=ko><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1"><meta name=robots content=noindex>
<style>@font-face{font-family:Batang;font-weight:700;font-display:swap;src:url(batang.woff2)}@font-face{font-family:Dodum;font-display:swap;src:url(dodum.woff2)}
body{margin:0;background:linear-gradient(#fff3e9,#fff6f3 45%,#fbe3e3) fixed;color:#54303c;font:17px/1.7 Dodum,system-ui,sans-serif;word-break:keep-all}main{max-width:480px;margin:auto;padding:44px 26px 70px}
.fr{display:block;width:min(250px,72%);aspect-ratio:10/9;object-fit:cover;margin:0 auto 34px;border:8px solid #fff;border-radius:40px;box-shadow:0 18px 44px #c98a6a40}
h1,h2,.b,button,summary{font-family:Batang,serif}h1{text-align:center;margin:0 0 8px;font-size:29px;line-height:1.4;color:#a8324f}h2{font-size:19px;margin:12px 0 4px}.c{text-align:center;color:#80596a;margin:0}
.b,button{display:block;width:100%;box-sizing:border-box;text-align:center;background:#c9405f;color:#fff;border:0;border-radius:20px;padding:17px;font-size:20px;text-decoration:none;margin:26px 0 12px;cursor:pointer}.t{background:none;color:#80596a;text-decoration:underline;font-size:16px;margin:0;padding:12px}button.s{width:auto;font-size:16px;padding:9px 16px;margin:0;background:#fdeeee;color:#54303c}
section{background:#fffffff2;border:1px solid #f1d5da;border-radius:26px;padding:8px 20px 14px;margin-top:20px}summary{padding:10px 0;cursor:pointer;font-weight:700}li{margin:8px 0}label{display:block}input{width:100%;box-sizing:border-box;font:17px Dodum,system-ui;padding:12px 14px;margin:4px 0 14px;border:1.5px solid #f1d5da;border-radius:16px}
.r{display:flex;justify-content:space-between;align-items:center;gap:10px}.r h2{margin:0}dl{display:grid;grid-template-columns:auto 1fr;gap:2px 14px;margin:8px 0 0;font-size:16px}dt{color:#80596a}dd{margin:0;overflow-wrap:anywhere}.m{font-size:15px;color:#80596a}:focus-visible{outline:3px solid #c9405f;outline-offset:2px}[hidden]{display:none!important}</style>"""
HELP = """<details><summary>설치가 막히면</summary><ol><li>‘출처를 알 수 없는 앱’을 물으면 지금 쓰는 브라우저만 허용해 주세요.</li><li>‘유해할 수 있는 파일’이라는 말은 스토어를 거치지 않은 파일마다 나와요.</li><li>삼성 폰은 설정, 보안 및 개인정보 보호, ‘보안 위험 자동 차단’을 잠시 끄고, 설치가 끝나면 다시 켜 주세요.</li></ol></details>"""
# 내려받는 주소에 이 서버의 주소를 붙이면, 설치 파일이 그 주소를 품고 간다
PAGE = HEAD + """<title>몽이 다이어리</title><main><img class=fr src=hi.webp alt="손을 흔드는 몽이"><h1>몽이 다이어리</h1><p class=c>부모님 폰에 먼저 설치하고 가입해 주세요.<br>아이 폰은 링크만 누르면 이어져요.</p>%s
<section>""" + HELP + """<details><summary>업데이트</summary><p>새 버전이 나오면 앱이 알려 줘요. 앱을 지우지 말고 알림에서 업데이트를 눌러 주세요. 기록과 캐릭터는 그대로 남아요.</p></details></section></main>
<script>const a=document.getElementById('a');if(a)a.href='mongi-diary.apk?u='+encodeURIComponent(location.origin+location.pathname.replace(/\\/$/,''))</script>"""
JOIN = HEAD + """<title>몽이 다이어리</title><main><img class=fr src=hi.webp alt="손을 흔드는 몽이"><h1 id=h>몽이 다이어리</h1><p id=p class=c></p><div id=go hidden>
<a class=b id=a href=mongi-diary.apk>몽이 만나러 가기</a><p class=c id=w hidden>다 받아지면 파일을 눌러 설치하고 열어 주세요. 적을 것은 없어요.</p><a class="b t" id=o href="#">이미 설치했으면 여기를 눌러 열기</a>
<section>""" + HELP + """</section></div>
<section id=pc hidden style="text-align:center"><p>휴대폰 카메라로 이 그림을 비추면 폰에서 열려요.</p><div id=q></div></section></main><script src=qr.js></script>
<script>const f=location.hash.slice(1),k=f[0],ua=navigator.userAgent,T={s:['부모님 폰 시작하기','설치하고 가입하면 돼요.'],c:['몽이가 기다리고 있어!','아래를 눌러 설치하면 바로 만날 수 있어.'],p:['보호자로 연결하기','아래를 눌러 설치하면 바로 이어져요.']}[k];
if(!T||!/^[cps][\\w-]{4,60}$/.test(f))p.textContent='링크가 잘렸어요. 받은 링크를 처음부터 끝까지 다시 눌러 주세요.';
else{h.textContent=T[0];p.textContent=T[1];
if(/Android/i.test(ua)){go.hidden=false;const u=location.origin+location.pathname.replace(/\\/j$/,'');
o.href='intent://j?u='+encodeURIComponent(u)+'&k='+f+'#Intent;scheme=mongi;package=kr.mongi.diary;end';
if(k==='p')a.textContent='설치하고 연결하기';a.href='mongi-diary.apk?u='+encodeURIComponent(u)+(k==='s'?'':'&t='+f);
a.onclick=()=>{w.hidden=false;try{navigator.clipboard.writeText(location.href)}catch{}};
if(/KAKAOTALK/i.test(ua))location.href='kakaotalk://web/openExternal?url='+encodeURIComponent(location.href)}
else if(/iPhone|iPad/.test(ua))p.textContent='이 앱은 안드로이드 폰에서만 쓸 수 있어요.';
else{p.textContent='';pc.hidden=false;const g=qrcode(0,'M');g.addData(location.href);g.make();q.innerHTML=g.createSvgTag({cellSize:5,margin:10,scalable:true});q.firstChild.style.maxWidth='260px'}}</script>"""
UPLOAD = HEAD + """<title>몽이 관리</title><main><h1>몽이 관리</h1><section><label>관리 코드<input id=c type=password autocomplete=current-password></label><label style="display:flex;gap:10px;align-items:center"><input id=k type=checkbox style="width:24px;height:24px;margin:0">이 기기에 관리 코드 기억하기</label></section>
<section><h2>새 버전 승인</h2><p id=n role=status>새 버전이 있는지 보고 있어요.</p><p id=t class=m></p><button id=y hidden>승인하고 모든 폰에 알리기</button><p id=e role=status></p>
<details><summary>파일로 직접 올리기</summary><form id=u><label>설치 파일(apk)<input id=f type=file required></label><button id=b>올리기</button></form><p id=e2 role=status></p></details></section>
<section><div class=r><h2>가입자 정보</h2><button class=s id=l>열기</button></div><p class=m>처음에는 가려 두고, 누른 사람만 보여요. 열어 본 때가 남아요. 비밀번호는 관리자도 볼 수 없어요.</p><p id=e3 role=status></p><div id=L></div></section>
<section><h2>확인 메일 보낼 곳</h2><p class=m id=ms>비밀번호를 잊은 사람에게 확인 번호를 보낼 Gmail이에요. 평소 비밀번호가 아니라 구글 계정에서 만든 ‘앱 비밀번호’ 16자를 넣어요.</p><form id=g><label>Gmail 주소<input id=ga type=email autocomplete=off required></label><label>앱 비밀번호<input id=gp type=password autocomplete=off required></label><button id=gb>시험으로 보내고 저장하기</button></form><p id=e4 role=status></p></section></main>
<script>let v={};const S=localStorage,bad={403:'관리 코드가 맞지 않아요.',409:'이미 올라간 버전보다 새 버전이 아니에요.',413:'파일이 너무 커요.',429:'여러 번 틀려서 10분 뒤에 다시 할 수 있어요.',502:'메일을 보내지 못했어요. 주소와 앱 비밀번호를 확인해 주세요.',503:'서버를 새 버전으로 설치한 뒤에 쓸 수 있어요.'};
c.value=S.mongi||'';k.checked=!!S.mongi;const E=x=>String(x??'').replace(/[&<>"]/g,z=>'&#'+z.charCodeAt(0)+';'),D=x=>new Date(x*1e3).toLocaleString('ko-KR',{dateStyle:'medium',timeStyle:'short'});
async function look(){try{const r=await fetch('v1/next',{cache:'no-store'});v=await r.json();y.hidden=!v.code;n.textContent=v.code?'새 버전('+v.name+')이 준비됐어요.':'지금 승인할 새 버전이 없어요.'+(v.now?' (지금 '+v.now+' 버전)':'');t.textContent=v.notes||''}catch{n.textContent='서버에 닿지 않아요. 잠시 뒤에 다시 열어 주세요.'}}
async function send(url,body,b,o,done){if(!c.value){o.textContent='맨 위에 관리 코드를 먼저 넣어 주세요.';c.focus();return}b.disabled=true;o.textContent='보내는 중이에요.';try{const r=await fetch(url,{method:'POST',headers:{'X-Admin':encodeURIComponent(c.value)},body}),d=await r.json();if(r.status===403)delete S.mongi;else if(r.ok&&k.checked)S.mongi=c.value;else if(r.ok)delete S.mongi;if(r.ok)o.textContent=done(d)||'';else o.textContent=bad[r.status]||'다시 확인해 주세요.'}catch{o.textContent='연결이 끊겼어요. 다시 눌러 주세요.'}b.disabled=false}
const sent=d=>{look();return d.name+' 버전을 보냈어요. 모든 폰에 곧 알림이 가요.'};
y.onclick=()=>send('admin/approve',JSON.stringify({code:v.code}),y,e,sent);u.onsubmit=x=>{x.preventDefault();send('admin',f.files[0],b,e2,sent)};
const card=x=>'<dl><dt>닉네임</dt><dd>'+E(x.nick)+'</dd><dt>이메일</dt><dd>'+E(x.mail)+'</dd>'+(x.birth?'<dt>생년월일</dt><dd>'+E(x.birth.replace(/(....)(..)(..)/,'$1. $2. $3.'))+'</dd><dt>휴대폰</dt><dd>'+E(x.tel||'없음')+'</dd>':'')+'<dt>아이</dt><dd>'+E(x.n)+'명</dd><dt>가입</dt><dd>'+D(x.at)+'</dd></dl>';
l.onclick=()=>{if(L.innerHTML){L.innerHTML='';l.textContent='열기';return}send('admin/members','{}',l,e3,d=>{l.textContent='잠그기';if(d.mail)ms.textContent='지금은 '+d.mail+' 로 보내요. 바꾸려면 다시 넣어 주세요.';
L.innerHTML=(d.list.map(x=>'<section><div class=r><h2>'+E(x.name)+'</h2><button class=s data-i="'+E(x.id)+'">보기</button></div>'+card(x)+'</section>').join('')||'<p>아직 가입한 사람이 없어요.</p>')+(d.log.length?'<details><summary>열어 본 기록</summary>'+d.log.map(x=>'<p class=m>'+D(x.t)+' '+E(x.do.replace('open ','정보 열어 봄: ').replace('mail-fail','확인 메일을 보내지 못함').replace('mail-set','메일 보낼 곳 바꿈'))+'</p>').join('')+'</details>':'')})};
L.onclick=x=>{const q=x.target.closest('button');if(q)send('admin/member',JSON.stringify({id:q.dataset.i}),q,e3,d=>{q.closest('section').innerHTML='<h2>'+E(d.name)+'</h2>'+card(d)})};
g.onsubmit=x=>{x.preventDefault();send('admin/mail',JSON.stringify({addr:ga.value,pass:gp.value}),gb,e4,()=>{gp.value='';return '저장했어요. 그 메일함에 시험 메일이 왔는지 확인해 주세요.'})};look()</script>"""

# AI 허브와 결재 메일의 단추가 여는 화면. 승인 열쇠는 주소의 # 뒤에 있어 기록에 남지 않는다.
# 허브에서 누르면(.go) 바로 보내고, 메일에서 열면 한 번 더 눌러야 보낸다(회사 메일은 링크를 기계가 먼저 열어 보기도 한다)
OKPAGE = HEAD + """<title>몽이 업데이트</title><main><img class=fr src=hi.webp alt="손을 흔드는 몽이"><h1 id=h role=status>몽이 업데이트</h1><p id=p class=c></p><button id=b hidden>승인하고 모든 폰에 보내기</button><p class=c><a id=a href=admin style="color:inherit" hidden>관리 화면 열기</a></p></main>
<script>const x=location.hash.slice(1).split('.'),say=(t,u)=>{h.textContent=t;p.textContent=u};
async function go(){b.hidden=true;say('보내는 중이에요','잠깐만 기다려 주세요.');
try{const r=await fetch('ok',{method:'POST',body:JSON.stringify({code:+x[0],key:x[1]})}),d=await r.json();
if(r.ok)return say(d.old?'이미 보낸 버전이에요':d.name+' 버전을 보냈어요',d.old?'지금 폰에 나가 있는 버전은 '+d.name+'이에요.':'지금 이어진 폰 '+d.on+'대에 바로 알림이 가요. 꺼져 있는 폰은 켜지면 받아요.');
a.hidden=false;b.hidden=r.status===403;b.textContent='다시 보내기';say('아직 보내지 못했어요',{403:'승인 열쇠가 맞지 않아요. AI 허브에서 다시 열어 주세요.',409:'새 버전이 아직 서버에 오지 않았어요. 5분쯤 뒤에 다시 눌러 주세요.',429:'잠시 뒤에 다시 해 주세요.'}[r.status]||'잠시 뒤에 다시 눌러 주세요.')}
catch{b.hidden=false;b.textContent='다시 보내기';say('서버에 닿지 않아요','인터넷을 확인하고 다시 눌러 주세요.')}}
async function see(){try{const d=await(await fetch('v1/next',{cache:'no-store'})).json();if(d.now&&d.nowc>=+x[0])return say('이미 보낸 버전이에요','지금 폰에 나가 있는 버전은 '+d.now+'이에요.');b.hidden=false;say(d.code===+x[0]?d.name+' 버전을 보낼까요?':'새 버전을 보낼까요?',d.code===+x[0]?d.notes:'누르면 모든 폰에 알림이 가요.')}catch{b.hidden=false}}
b.onclick=go;if(x.length<2){a.hidden=false;say('승인할 내용이 없어요','AI 허브나 메일의 결재 단추로 다시 열어 주세요.')}else if(x[2]==='go')go();else see()</script>"""


class Room:
    def __init__(self, rid, d):
        self.id, self.d, self.cv = rid, d, threading.Condition()

    def save(self):
        p = os.path.join(DATA, self.id + ".json")
        with open(p + ".tmp", "w") as f:
            json.dump(self.d, f)
            f.flush()
            os.fsync(f.fileno())
        os.replace(p + ".tmp", p)


def room(rid):
    with glock:
        r = rooms.get(rid)
        if r is None:
            try:
                with open(os.path.join(DATA, rid + ".json")) as f:
                    r = rooms[rid] = Room(rid, json.load(f))
            except (OSError, ValueError):
                return None
        return r


class H(http.server.BaseHTTPRequestHandler):
    server_version, sys_version, timeout = "mongi", "", 40

    def log_message(self, *a):
        pass

    def out(self, code, obj=None):
        self.raw(code, json.dumps(obj or {}).encode(), "application/json")

    def raw(self, code, b, kind, extra=()):
        self.send_response(code)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(b)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Cache-Control", "no-store")
        for h in extra:
            self.send_header(*h)
        self.end_headers()
        self.wfile.write(b)

    def body(self, limit):
        n = int(self.headers.get("Content-Length") or 0)
        if n <= 0 or n > limit:
            self.out(413)
            return None
        return self.rfile.read(n).decode("ascii", "strict")

    def slow(self, bad=False):
        ip, now = self.ip(), time.time()
        with glock:
            if len(fails) > 5000:
                fails.clear()
            a = [t for t in fails.get(ip, []) if now - t < 600]
            if bad:
                a.append(now)
            fails[ip] = a
            return len(a) > 30

    def auth(self, rid):
        r = room(rid) if IDRE.match(rid) else None
        tok = (self.headers.get("Authorization") or "")[7:]
        if r and hmac.compare_digest(hashlib.sha256(tok.encode()).hexdigest(), r.d["auth"]):
            return r
        self.slow(True)
        self.out(403)

    def go(self):
        try:
            if self.slow():
                return self.out(429)
            u = urlsplit(self.path)
            q = {k: v[0] for k, v in parse_qs(u.query).items()}
            p = u.path.strip("/").split("/")
            m = self.command
            if p == ["v1", "health"] and m == "GET":
                return self.out(200, {"ok": True, "v": SV})
            if m == "GET" and p == [""]:
                b = '<a class=b id=a href=mongi-diary.apk>앱 내려받기</a><p class=c>버전 %s · %.1fMB · 안드로이드 8 이상</p>' % (
                    re.sub(r"[^0-9.]", "", latest["name"]), latest["size"] / 1e6) if latest else "<p>아직 올라온 설치 파일이 없어요.</p>"
                return self.raw(200, (PAGE.replace("%s", b, 1)).encode(), "text/html; charset=utf-8")
            if m == "GET" and p == ["v1", "latest"]:
                return self.out(200, latest)
            if m == "GET" and p == ["mongi-diary.apk"] and latest:
                if "u" in q and self.note(q):
                    return
                with open(APK, "rb") as f:
                    return self.raw(200, f.read(), "application/vnd.android.package-archive",
                                    [("Content-Disposition", 'attachment; filename="mongi-diary-%d.apk"' % latest["code"])])
            if m == "GET" and len(p) == 1 and p[0] in FILES and latest:
                with zipfile.ZipFile(APK) as z:
                    return self.raw(200, z.read(FILES[p[0]][0]), FILES[p[0]][1])
            if m == "GET" and p == ["j"]:
                return self.raw(200, JOIN.encode(), "text/html; charset=utf-8")
            if m == "POST" and len(p) == 3 and p[:2] == ["v1", "i"] and IDRE.match(p[2]):
                return self.take(p[2])
            if p == ["admin"] and m == "GET":
                return self.raw(200, UPLOAD.encode(), "text/html; charset=utf-8")
            if m == "GET" and p == ["v1", "next"]:
                look_feed()
                return self.out(200, {**{k: waiting[k] for k in ("code", "name", "notes") if k in waiting}, "now": latest.get("name", ""), "nowc": latest.get("code", 0)})
            if m == "GET" and p == ["ok"]:
                return self.raw(200, OKPAGE.encode(), "text/html; charset=utf-8")
            if m == "POST" and p == ["ok"]:
                return self.ticket()
            if p == ["admin", "approve"] and m == "POST":
                return self.approve()
            if p == ["admin"] and m == "POST":
                return self.upload()
            if m == "POST" and len(p) == 2 and p[0] == "admin" and p[1] in ("members", "member", "mail"):
                return self.people(p[1])
            if m == "POST" and len(p) == 2 and p[0] == "v1" and p[1] in ("signup", "login", "forgot", "reset", "vault", "bye"):
                return self.member(p[1])
            if p == ["v1", "rooms"] and m == "POST":
                return self.create()
            if len(p) in (3, 4) and p[:2] == ["v1", "r"]:
                r = self.auth(p[2])
                if not r:
                    return
                what = p[3] if len(p) == 4 else ""
                f = {("PUT", "state"): self.state, ("GET", "events"): self.events, ("POST", "cmd"): self.cmd,
                     ("DELETE", "cmd"): self.ack, ("POST", "invite"): self.invite, ("DELETE", ""): self.drop}.get((m, what))
                if f:
                    return f(r, q)
            self.out(404)
        except (ValueError, KeyError, TypeError):
            self.out(400)
        except (OSError, zipfile.BadZipFile):
            self.close_connection = True

    do_GET = do_POST = do_PUT = do_DELETE = go

    def note(self, q):
        """주소와 연결 열쇠를 품은 설치 파일을 보낸다. 이 서버의 주소가 아니면 넣지 않는다."""
        host = {(self.headers.get(h) or "").split(",")[0].strip().lower() for h in ("Host", "X-Forwarded-Host")}
        u = urlsplit(q["u"])
        if u.scheme not in ("https", "http") or not u.hostname or u.netloc.lower() not in host or u.scheme == "http" and u.hostname != "127.0.0.1" or len(q["u"]) > 200:
            return False
        o = {"u": q["u"].rstrip("/")}
        if re.match(r"^[cp][\w-]{20,60}$", q.get("t", "")):
            o["k"] = q["t"]
        try:
            size, f, parts = tagged(APK, o)
        except (ValueError, struct.error):
            return False
        with f:
            self.send_response(200)
            for k, v in (("Content-Type", "application/vnd.android.package-archive"), ("Content-Length", str(size)), ("Cache-Control", "no-store"),
                         ("X-Content-Type-Options", "nosniff"), ("Referrer-Policy", "no-referrer"), ("Content-Disposition", 'attachment; filename="mongi-diary.apk"')):
                self.send_header(k, v)
            self.end_headers()
            for x in parts:
                if isinstance(x, bytes):
                    self.wfile.write(x)
                    continue
                f.seek(x[0])
                left = x[1] - x[0]
                while left:
                    b = f.read(min(65536, left))
                    self.wfile.write(b)
                    left -= len(b)
        return True

    # ---------- 가입 ----------
    def ip(self):
        ip = self.client_address[0]
        if PROXY == "cf":
            ip = self.headers.get("CF-Connecting-IP") or ip
        elif PROXY == "caddy":
            ip = (self.headers.get("X-Forwarded-For") or ip).split(",")[-1].strip()
        return ip

    def json(self, limit):
        n = int(self.headers.get("Content-Length") or 0)
        if n <= 0 or n > limit:
            self.out(413)
            return None
        o = json.loads(self.rfile.read(n).decode())
        if not isinstance(o, dict):
            raise ValueError
        return o

    def newrooms(self, a):
        """아이마다 방 하나. 이미 있는 방은 같은 출입증일 때만 그대로 쓴다."""
        a = [(d["id"], d["auth"]) for d in a]
        if not 0 < len(a) <= 4 or len({i for i, _ in a}) != len(a) or any(not IDRE.match(i) or not HEX64.match(x) for i, x in a):
            return 400
        fresh = []
        for i, x in a:
            r = room(i)
            if r and not hmac.compare_digest(r.d["auth"], x):
                return 400
            if not r:
                fresh.append(Room(i, {"auth": x, "sn": 0, "state": None, "cn": 0, "cmds": []}))
        if fresh and len([f for f in os.listdir(DATA) if f.endswith(".json")]) + len(fresh) > MAX_ROOMS:
            return 507
        for r in fresh:
            r.save()
            with glock:
                rooms[r.id] = r
        return 0

    def member(self, what):
        if len(MKEY) < 20:
            return self.out(503)
        o = self.json(40000)
        if o is None:
            return
        mail = str(o["mail"]).strip().lower()
        if not MAILRE.match(mail):
            return self.out(400)
        i = mid(mail)
        if what == "signup":
            return self.signup(o, mail, i)
        if what == "forgot":
            box = mailbox()
            if not box:
                return self.out(503)
            if over("f" + i, 5, 3600) or over("fi" + self.ip(), 15, 3600):
                return self.out(429)
            # 가입한 이메일인지 아닌지는 답에 드러내지 않는다
            if getm(i):
                c = "%06d" % secrets.randbelow(1000000)
                with glock:
                    codes[i] = [hmac.new(sub("code"), (i + c).encode(), "sha256").digest(), time.time() + 600, 5]
                threading.Thread(target=self.post, args=(box, mail, c), daemon=True).start()
            return self.out(200, {"ok": True})
        if what == "reset":
            if not HEX64.match(o["key"]):
                return self.out(400)
            with glock:
                c = codes.get(i)
                good = c and time.time() < c[1] and c[2] > 0 and hmac.compare_digest(c[0], hmac.new(sub("code"), (i + str(o["code"])).encode(), "sha256").digest())
                if c:
                    c[2] -= 1
                if good:
                    del codes[i]
            if not good:
                self.slow(True)
                return self.out(403)
            with mlock:
                m = getm(i)
                setkey(m, o["key"])
                m["vault"] = self.vault(o)  # 예전 비밀번호로 잠근 묶음은 더 열 수 없으므로 새것으로 바꾼다
                putm(i, m)
            tries.pop("l" + i, None)
            return self.out(200, {"ok": True})
        # 여기부터는 비밀번호가 맞아야 한다
        if not HEX64.match(o["key"]):
            return self.out(400)
        if over("l" + i, 12, 900):
            return self.out(429)
        m = getm(i)
        ok = hmac.compare_digest(hard(o["key"], m["salt"] if m else "00" * 16), m["key"] if m else "0" * 128)
        if not m or not ok:
            self.slow(True)
            return self.out(403)
        tries.pop("l" + i, None)
        if what == "login":
            return self.out(200, {"vault": m.get("vault", ""), "nick": m["nick"], "n": m["n"]})
        if what == "bye":
            with mlock:
                os.remove(os.path.join(BOX, i + ".m"))
            return self.out(200, {"ok": True})
        if o.get("rooms"):
            e = 507 if len(o["rooms"]) > 4 else self.newrooms(o["rooms"])
            if e:
                return self.out(e)
        with mlock:
            m = getm(i)
            m["vault"], m["n"] = self.vault(o), max(1, min(4, int(o.get("n", m["n"]))))
            putm(i, m)
        self.out(200, {"ok": True})

    @staticmethod
    def vault(o):
        v = str(o.get("vault") or "")
        if len(v) > 20000 or not re.match(r"^[\w-]*$", v):
            raise ValueError
        return v

    @staticmethod
    def post(box, mail, c):
        try:
            send_mail(box, mail, "몽이 다이어리 확인 번호 " + c, "몽이 다이어리 비밀번호를 새로 정하는 확인 번호예요.\n\n%s\n\n10분 동안 쓸 수 있어요. 직접 요청하지 않았다면 이 메일을 지워 주세요. 이 번호는 아무에게도 알려 주지 마세요." % c)
        except (OSError, smtplib.SMTPException, ValueError):
            seen("mail-fail")

    def signup(self, o, mail, i):
        s = {k: re.sub(r"[\x00-\x1f]", "", str(o.get(k) or "")).strip()[:40] for k in ("name", "nick", "birth", "tel")}
        n, y = int(o["n"]), time.localtime().tm_year - int(s["birth"][:4] or 0)
        if not s["name"] or not s["nick"] or not re.match(r"^\d{8}$", s["birth"]) or not 18 < y < 120 or not re.match(r"^(01\d{8,9})?$", s["tel"]) or not 1 <= n <= 4 or o.get("agree") is not True or not HEX64.match(o["key"]):
            return self.out(400)
        time.strptime(s["birth"], "%Y%m%d")
        v = self.vault(o)
        if over("s" + self.ip(), 10, 3600):
            return self.out(429)
        with mlock:
            if getm(i):
                return self.out(409)
            if len(os.listdir(BOX)) > 5000:
                return self.out(507)
            e = self.newrooms(o["rooms"])
            if e:
                return self.out(e)
            m = {**s, "mail": mail, "n": n, "vault": v, "at": int(time.time())}
            setkey(m, o["key"])
            putm(i, m)
        self.out(201, {"ok": True})

    def admin(self):
        if ADMIN and hmac.compare_digest(unquote(self.headers.get("X-Admin") or "").encode(), ADMIN.encode()):
            return True
        self.slow(True)
        self.out(403)
        return False

    def people(self, what):
        """관리자만: 가려진 목록, 한 사람 보기(본 기록을 남김), 확인 메일을 보낼 우편함"""
        if not self.admin():
            return
        o = self.json(2000)
        if o is None:
            return
        if len(MKEY) < 20:
            return self.out(503)
        if what == "members":
            a = []
            for f in os.listdir(BOX):
                if f.endswith(".m"):
                    m = getm(f[:-2])
                    a.append({"id": f[:-2], "name": m["name"][:1] + "**", "nick": m["nick"], "mail": hide(m["mail"]), "n": m["n"], "at": m["at"]})
            log = []
            try:
                with open(os.path.join(BOX, "log")) as f:
                    log = [json.loads(x) for x in f.readlines()[-20:]][::-1]
            except OSError:
                pass
            b = mailbox()
            return self.out(200, {"list": sorted(a, key=lambda x: -x["at"]), "log": log, "mail": b["addr"] if b else ""})
        if what == "member":
            if not IDRE.match(o["id"]):
                return self.out(400)
            m = getm(o["id"])
            if not m:
                return self.out(404)
            seen("open " + m["nick"][:12])
            return self.out(200, {k: m[k] for k in ("name", "nick", "mail", "birth", "tel", "n", "at")})
        b = {"addr": str(o["addr"]).strip().lower(), "pass": re.sub(r"\s", "", str(o["pass"]))}
        if not MAILRE.match(b["addr"]) or not b["pass"]:
            return self.out(400)
        try:  # 정말 보내지는지 본인에게 한 통 보내 본 뒤에만 저장한다
            send_mail(b, b["addr"], "몽이 다이어리 메일 준비 완료", "이제 이 메일로 비밀번호 확인 번호를 보낼 수 있어요.")
        except (OSError, smtplib.SMTPException, ValueError):
            return self.out(502)
        put(os.path.join(BOX, "mail"), lock("mail", b))
        seen("mail-set")
        self.out(200, {"ok": True})

    def upload(self):
        if not self.admin():
            return
        n = int(self.headers.get("Content-Length") or 0)
        if n <= 0 or n > 40_000_000:
            return self.out(413)
        raw = self.rfile.read(n)
        try:
            v = load_apk(raw)
        except (zipfile.BadZipFile, KeyError, ValueError):
            return self.out(400)
        self.publish(v, lambda: put(APK, raw))

    def approve(self):
        """가져와 둔 새 버전을 배포한다. 화면에서 본 버전과 같을 때만."""
        if not self.admin():
            return
        b = self.body(200)
        if b is None:
            return
        v = dict(waiting)
        if not v or json.loads(b)["code"] != v["code"]:
            return self.out(409)
        self.publish(v, lambda: os.replace(NEXT, APK))

    def ticket(self):
        """AI 허브와 결재 메일의 단추. 그 버전의 승인 열쇠를 가진 사람만 그 버전 하나를 배포한다."""
        o = self.json(1000)
        if o is None:
            return
        code, key = int(o["code"]), str(o["key"])
        if latest.get("code", 0) >= code:
            return self.out(200, {"name": latest["name"], "old": True, "on": online[0]})
        if waiting.get("code", 0) < code:
            look_feed(True)
        v = dict(waiting)
        want = okhash(v) if v.get("code") == code else ""
        if not want:
            return self.out(409)
        if not hmac.compare_digest(hashlib.sha256(key.encode()).hexdigest(), want):
            self.slow(True)
            return self.out(403)
        self.publish(v, lambda: os.replace(NEXT, APK))

    def publish(self, v, save):
        with glock:
            if v["code"] <= latest.get("code", 0):
                return self.out(409)
            save()
            latest.update(v)
            if waiting.get("code", 0) <= v["code"]:
                waiting.clear()
        n = online[0]
        ring()
        self.out(200, {**latest, "on": n})
        threading.Thread(target=look_feed, args=(True,), daemon=True).start()  # 딸린 서버 프로그램도 바꾼다

    def create(self):
        if not INVITE or not hmac.compare_digest((self.headers.get("X-Invite") or "").encode(), INVITE.encode()):
            self.slow(True)
            return self.out(403)
        b = self.body(1000)
        if b is None:
            return
        d = json.loads(b)
        if not IDRE.match(d["id"]) or not re.match(r"^[0-9a-f]{64}$", d["auth"]):
            return self.out(400)
        if room(d["id"]):
            return self.out(409)
        if len([f for f in os.listdir(DATA) if f.endswith(".json")]) >= MAX_ROOMS:
            return self.out(507)
        r = Room(d["id"], {"auth": d["auth"], "sn": 0, "state": None, "cn": 0, "cmds": []})
        r.save()
        with glock:
            rooms[r.id] = r
        self.out(201, {"ok": True})

    def state(self, r, q):
        b = self.body(MAX_STATE)
        if b is None:
            return
        with r.cv:
            r.d["sn"] += 1
            r.d["state"] = b
            r.save()
            r.cv.notify_all()
        self.out(200, {"n": r.d["sn"]})

    def cmd(self, r, q):
        b = self.body(MAX_CMD)
        if b is None:
            return
        with r.cv:
            if len(r.d["cmds"]) >= MAX_CMDS:
                return self.out(507)
            r.d["cn"] += 1
            n = r.d["cn"]
            r.d["cmds"].append([n, b])
            r.save()
            r.cv.notify_all()
        self.out(200, {"n": n})

    def invite(self, r, q):
        """연결 링크의 내용(암호문)을 하루 동안 맡는다. 열쇠는 링크의 # 뒤에만 있어서 서버로 오지 않는다."""
        if not IDRE.match(q["id"]):
            return self.out(400)
        b = self.body(8000)
        if b is None:
            return
        with glock:
            n = 0
            for f in os.listdir(DATA):
                if f.endswith(".inv"):
                    x = os.path.join(DATA, f)
                    if time.time() - os.path.getmtime(x) > 86400:
                        os.remove(x)
                    else:
                        n += 1
            if n >= 500:
                return self.out(507)
            with open(os.path.join(DATA, q["id"] + ".inv"), "x") as f:
                json.dump({"t": time.time(), "ct": b, "dev": ""}, f)
        self.out(201)

    def take(self, iid):
        """링크는 처음 연 폰에서만 열린다. 그 폰은 응답을 놓쳤을 때 다시 받을 수 있다."""
        dev = self.body(64)
        if dev is None:
            return
        if not IDRE.match(dev):
            return self.out(400)
        x = os.path.join(DATA, iid + ".inv")
        with glock:
            try:
                with open(x) as f:
                    d = json.load(f)
            except OSError:
                d = None
            good = d and time.time() - d["t"] < 86400 and d["dev"] in ("", dev)
            if good and not d["dev"]:
                d["dev"] = dev
                with open(x + ".tmp", "w") as f:
                    json.dump(d, f)
                os.replace(x + ".tmp", x)
        if not good:
            self.slow(True)
            return self.out(410)
        self.out(200, {"ct": d["ct"]})

    def ack(self, r, q):
        n = int(q["upto"])
        with r.cv:
            r.d["cmds"] = [c for c in r.d["cmds"] if c[0] > n]
            r.save()
        self.out(200)

    def drop(self, r, q):
        with r.cv:
            r.d["gone"] = True
            r.cv.notify_all()
        with glock:
            rooms.pop(r.id, None)
            try:
                os.remove(os.path.join(DATA, r.id + ".json"))
            except OSError:
                pass
        self.out(200)

    def events(self, r, q):
        """SSE. role=child는 명령, role=parent는 상태를 받는다. 새 버전도 여기로 알린다."""
        child, after, ver = q.get("role") == "child", int(q.get("after", 0)), int(q.get("ver", 1 << 30))
        told = int(q.get("next", 1 << 30))  # 승인할 새 버전은 보호자 폰에만 알린다
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        with glock:
            online[0] += 1
        try:
            self.feed(r, child, after, ver, told)
        finally:
            with glock:
                online[0] -= 1

    def feed(self, r, child, after, ver, told):
        end = time.time() + 3000
        while time.time() < end:
            with r.cv:
                def pick():
                    if r.d.get("gone"):
                        return [{"t": "gone"}]
                    if latest.get("code", 0) > ver:
                        return [{"t": "update"}]
                    if not child and waiting.get("code", 0) > told:
                        return [{"t": "next", "code": waiting["code"], "name": waiting["name"]}]
                    if child:
                        return [{"t": "cmd", "n": n, "ct": c} for n, c in r.d["cmds"] if n > after]
                    return [{"t": "state", "n": r.d["sn"], "ct": r.d["state"]}] if r.d["state"] and r.d["sn"] > after else []
                ev = pick()
                if not ev:
                    r.cv.wait(25)
                    ev = pick()
            if not ev:
                ev = [{"t": "ping"}]
            for e in ev:
                self.wfile.write(b"data: " + json.dumps(e).encode() + b"\n\n")
                if e["t"] == "update":
                    ver = 1 << 30
                if e["t"] == "next":
                    told = e["code"]
                after = max(after, e.get("n", 0))
            self.wfile.flush()
            if ev[0]["t"] == "gone":
                return


class S(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads, request_queue_size = True, 64

    def handle_error(self, *a):
        pass


def main():
    os.makedirs(BOX, mode=0o700, exist_ok=True)
    s = S(("0.0.0.0", PORT), H)
    try:  # 설치 파일과 함께 온 앱이 더 새것이면 바꾼다
        new = os.path.join(DATA, "new.apk")
        if os.path.exists(new):
            with open(new, "rb") as f:
                v = load_apk(f.read())
            if v["code"] > load_apk().get("code", 0):
                os.replace(new, APK)
            else:
                os.remove(new)
        latest.update(load_apk())
    except (zipfile.BadZipFile, KeyError, ValueError):
        pass
    try:  # 승인을 기다리던 새 버전
        v = {}
        if os.path.exists(NEXT):
            with open(NEXT, "rb") as f:
                v = load_apk(f.read())
        if v.get("code", 0) > latest.get("code", 0):
            waiting.update(v)
    except (OSError, zipfile.BadZipFile, KeyError, ValueError):
        pass
    if FEED:
        threading.Thread(target=watch, daemon=True).start()
    threading.Thread(target=settled, daemon=True).start()
    print("mongi", PORT, flush=True)
    s.serve_forever()


if __name__ == "__main__":
    main() if os.environ.get("MONGI_RUN") else boot()
