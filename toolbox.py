"""Windows 11 Toolbox  -  pip install psutil  ->  python toolbox.py   (run as Administrator for packet capture)"""
import os, re, sys, json, time, socket, struct, shutil, hashlib, base64, sqlite3, glob, math, difflib, zipfile, ntpath, secrets, ctypes, platform, ipaddress, threading, subprocess, webbrowser
from concurrent.futures import ThreadPoolExecutor
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse, parse_qs
import psutil

PORT, TOKEN, NW = 8765, secrets.token_urlsafe(24), 0x08000000
CAP = {"on": False, "pk": [], "raw": [], "n": 0}

def sh(c, t=30, cwd=None):
    try:
        p = subprocess.run(c, shell=isinstance(c, str), capture_output=True, text=True, timeout=t, cwd=cwd,
                           creationflags=NW, encoding="oem", errors="replace")
        return (p.stdout or "") + (p.stderr or "")
    except Exception as e:
        return str(e)

ps = lambda c, t=30: sh(["powershell", "-NoProfile", "-Command", c], t)

def admin():
    try: return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception: return False

def stats():
    m, d, n, b = psutil.virtual_memory(), psutil.disk_usage(os.path.abspath(os.sep)), psutil.net_io_counters(), psutil.sensors_battery()
    return dict(cpu=psutil.cpu_percent(), cores=psutil.cpu_count(), mem=m.percent, memu=m.used, memt=m.total, disk=d.percent,
                diskf=d.free, bat=b and dict(p=round(b.percent), plug=b.power_plugged), admin=admin(), freq=round((psutil.cpu_freq() or type("F", (), {"current": 0})).current), sent=n.bytes_sent, recv=n.bytes_recv, diskt=d.total, winv=platform.release() + " " + platform.version())

def procs():
    o = []
    for p in psutil.process_iter(["pid", "name", "cpu_percent", "memory_info"]):
        i = p.info
        o.append([i["pid"], i["name"], i["cpu_percent"] or 0, i["memory_info"].rss if i["memory_info"] else 0])
    return sorted(o, key=lambda x: -x[3])[:80]

def diag():
    m, r = psutil.virtual_memory(), {}
    r["CPU"] = f"{platform.processor()}\n{psutil.cpu_count(logical=False)} cores / {psutil.cpu_count()} threads\nLoad {psutil.cpu_percent(1)}%"
    r["Memory"] = f"{m.used/2**30:.1f} / {m.total/2**30:.1f} GiB ({m.percent}%)"
    ds = []
    for p in psutil.disk_partitions():
        try: u = psutil.disk_usage(p.mountpoint); ds.append(f"{p.device} {u.percent}% of {u.total/2**30:.0f} GiB")
        except Exception: pass
    r["Storage"] = "\n".join(ds)
    b = psutil.sensors_battery()
    r["Battery"] = f"{b.percent:.0f}%  {'plugged in' if b.power_plugged else 'on battery'}" if b else "No battery"
    r["Temperature"] = ps("Get-CimInstance -Namespace root/wmi MSAcpi_ThermalZoneTemperature | %{[math]::Round($_.CurrentTemperature/10-273.15,1).ToString()+' C'}").strip() or "Not exposed by hardware (try as admin)"
    r["Fans"] = ps("Get-CimInstance Win32_Fan | %{$_.Name+' '+$_.DesiredSpeed}").strip() or "Not exposed by hardware"
    r["GPU"] = sh("nvidia-smi --query-gpu=name,temperature.gpu,utilization.gpu,memory.used,memory.total --format=csv,noheader").strip()
    return r

def cmd(b):
    cwd, c = b.get("cwd") or os.path.expanduser("~"), b["cmd"].strip()
    if c.lower().startswith("cd "):
        n = os.path.abspath(os.path.join(cwd, c[3:].strip().strip('"')))
        return {"out": "" if os.path.isdir(n) else "The system cannot find the path specified.\n", "cwd": n if os.path.isdir(n) else cwd}
    return {"out": sh(["powershell", "-NoProfile", "-Command", c] if b.get("sh") == "ps" else c, 60, cwd), "cwd": os.path.abspath(cwd)}

def local_net():
    for a in psutil.net_if_addrs().values():
        for x in a:
            if x.family == socket.AF_INET and not x.address.startswith(("127.", "169.254")): return x.address, x.netmask
    raise Exception("No network connection found")

def scan():
    ip, mask = local_net()
    net = ipaddress.ip_network(f"{ip}/{mask}", strict=False)
    ping = lambda h: subprocess.run(["ping", "-n", "1", "-w", "300", str(h)], capture_output=True, creationflags=NW)
    with ThreadPoolExecutor(64) as ex:
        list(ex.map(ping, list(net.hosts())[:512]))
        found = [(a, m) for a, m, t in re.findall(r"(\d+\.\d+\.\d+\.\d+)\s+([0-9a-f-]{17})\s+(\w+)", sh("arp -a")) if t == "dynamic" and ipaddress.ip_address(a) in net]
        def name(x):
            try: return socket.gethostbyaddr(x[0])[0]
            except Exception: return ""
        return [[a, m, n, vend(m)] for (a, m), n in zip(found, ex.map(name, found))]

def wifi():
    raw, nets = sh("netsh wlan show networks mode=bssid"), []
    for blk in re.split(r"\n(?=SSID \d+ :)", raw):
        m = re.match(r"\s*SSID \d+ : (.*)", blk)
        if not m: continue
        auth = (re.findall(r"Authentication\s*:\s*(.*)", blk) or ["?"])[0].strip()
        for bs, sg, ch in re.findall(r"BSSID \d+\s*:\s*(\S+).*?Signal\s*:\s*(\d+)%.*?Channel\s*:\s*(\d+)", blk, re.S):
            nets.append([m.group(1).strip() or "(hidden)", auth, bs, int(sg), ch])
    return {"cur": sh("netsh wlan show interfaces").strip(), "nets": sorted(nets, key=lambda n: -n[3])}

def bt():
    try:
        j = json.loads(ps("Get-PnpDevice -Class Bluetooth | Select FriendlyName,Status | ConvertTo-Json"))
        return j if isinstance(j, list) else [j]
    except Exception: return []

def ls(p):
    p = os.path.abspath(p or os.path.expanduser("~"))
    it = []
    for n in os.listdir(p):
        f = os.path.join(p, n)
        it.append([n, os.path.isdir(f), f])
    return {"path": p, "parent": os.path.dirname(p) or p, "items": sorted(it, key=lambda x: (not x[1], x[0].lower()))}

def find(root, q, content):
    res, t, q = [], time.time(), q.lower()
    for d, _, fs in os.walk(root or os.path.expanduser("~")):
        for f in fs:
            p = os.path.join(d, f)
            if content:
                try:
                    if os.path.getsize(p) < 2e6:
                        with open(p, errors="ignore") as h:
                            if q in h.read().lower(): res.append([p, 0, p])
                except Exception: pass
            elif q in f.lower(): res.append([p, 0, p])
            if len(res) >= 300 or time.time() - t > 20: return res
    return res

# ---- extras: vendors, RAM cleaner, network tools, reports, pcap, AI chat ----
OUI = {"b827eb": "Raspberry Pi", "dca632": "Raspberry Pi", "e45f01": "Raspberry Pi", "005056": "VMware", "000c29": "VMware",
       "080027": "VirtualBox", "00155d": "Hyper-V", "3c5ab4": "Google", "f4f5d8": "Google", "001a11": "Google"}
def vend(m):
    h = m.replace("-", "").lower()
    return OUI.get(h[:6]) or ("Random MAC (likely a phone)" if int(h[:2], 16) & 2 else "")

PROT = {"system", "registry", "csrss.exe", "wininit.exe", "winlogon.exe", "services.exe", "lsass.exe", "smss.exe", "explorer.exe", "dwm.exe", "svchost.exe", "memcompression"}
def ram():
    me, o = psutil.Process().username(), []
    for p in psutil.process_iter(["pid", "name", "username", "memory_info"]):
        i = p.info
        if i["username"] == me and (i["name"] or "").lower() not in PROT and i["pid"] != os.getpid() and i["memory_info"]:
            o.append([i["pid"], i["name"], i["memory_info"].rss])
    return sorted(o, key=lambda x: -x[2])[:20]

def nettool(k, h):
    if k == "speed":
        import urllib.request
        t = time.time(); n = len(urllib.request.urlopen("https://speed.cloudflare.com/__down?bytes=25000000", timeout=30).read())
        return f"Downloaded {n/1e6:.0f} MB at {n*8/1e6/(time.time()-t):.1f} Mbps"
    if not re.match(r"^[\w.\-:]{1,253}$", h): raise Exception("Invalid host")
    if k == "ports":
        if not ipaddress.ip_address(socket.gethostbyname(h)).is_private: raise Exception("Port scan is limited to devices on your own network")
        def p(x):
            c = socket.socket(); c.settimeout(.5)
            try: return x if c.connect_ex((h, x)) == 0 else 0
            finally: c.close()
        with ThreadPoolExecutor(32) as ex: o = [x for x in ex.map(p, [21, 22, 23, 25, 53, 80, 110, 135, 139, 443, 445, 3389, 5900, 8080]) if x]
        return "Open ports: " + (", ".join(map(str, o)) or "none of the common ports")
    return sh({"ping": ["ping", "-n", "4", h], "trace": ["tracert", "-d", "-h", "20", h], "dns": ["nslookup", h]}[k], 90)

def rep(k):
    if k == "startup": return ps("Get-CimInstance Win32_StartupCommand | %{$_.Name+'  |  '+$_.Command}") or "None found"
    if k == "startset": os.startfile("ms-settings:startupapps"); return "Opened Startup apps settings (turn apps on/off there)."
    if k == "services": return "\n".join(f"{s.status():9} {s.name()}  ({s.display_name()})" for s in psutil.win_service_iter())
    if k == "events": return ps("Get-WinEvent -FilterHashtable @{LogName='System','Application';Level=1,2;StartTime=(Get-Date).AddDays(-2)} -MaxEvents 40 | %{'{0}  {1}  [{2}]' -f $_.TimeCreated,$_.ProviderName,$_.Id}", 60) or "No errors in the last 48 hours"
    if k == "drivers": return sh("driverquery /FO TABLE", 60)
    if k == "battery":
        f = os.path.join(os.environ["TEMP"], "battery-report.html")
        out = sh(f'powercfg /batteryreport /output "{f}"')
        if os.path.exists(f): os.startfile(f)
        return out
    d, n, c = os.environ["TEMP"], 0, 0
    for r, _, fs in os.walk(d):
        for f in fs:
            p = os.path.join(r, f)
            try:
                z = os.path.getsize(p)
                if k == "tempclean": os.remove(p)
                n += z; c += 1
            except Exception: pass
    return f"{'Deleted' if k == 'tempclean' else 'Found'} {c} files, {n/1e6:.0f} MB in {d}"

def pcap():
    o = struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 101)
    for _, t, d in CAP["raw"]: o += struct.pack("<IIII", int(t), int(t % 1 * 1e6), len(d), len(d)) + d
    return o

def hexdump(n):
    d = next((x[2] for x in CAP["raw"] if x[0] == n), b"")
    return "\n".join(f"{i:04x}  {d[i:i+16].hex(' '):<48} {''.join(chr(c) if 32 <= c < 127 else '.' for c in d[i:i+16])}" for i in range(0, len(d), 16)) or "Packet no longer buffered"

def chat(b):
    import urllib.request
    rq = urllib.request.Request("http://127.0.0.1:11434/api/chat", json.dumps({"model": b["model"], "messages": b["msgs"], "stream": False}).encode(), {"Content-Type": "application/json"})
    try: return {"text": json.loads(urllib.request.urlopen(rq, timeout=300).read())["message"]["content"]}
    except Exception as e: raise Exception(f"Can't reach Ollama ({e}). Install it from ollama.com, then run: ollama pull {b['model']}")

# ---- v3: tweaks, disk, hashes, hex, ports, GPU, launcher, setup ----
TW = {"telemetry": (r"HKLM\SOFTWARE\Policies\Microsoft\Windows\DataCollection", "AllowTelemetry", 0, None),
      "bing": (r"HKCU\Software\Policies\Microsoft\Windows\Explorer", "DisableSearchBoxSuggestions", 1, None),
      "copilot": (r"HKCU\Software\Policies\Microsoft\Windows\WindowsCopilot", "TurnOffWindowsCopilot", 1, None),
      "suggest": (r"HKCU\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager", "SubscribedContent-338388Enabled", 0, 1),
      "adid": (r"HKCU\Software\Microsoft\Windows\CurrentVersion\AdvertisingInfo", "Enabled", 0, 1),
      "activity": (r"HKLM\SOFTWARE\Policies\Microsoft\Windows\System", "PublishUserActivities", 0, None),
      "ext": (r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "HideFileExt", 0, 1),
      "hidden": (r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "Hidden", 1, 2),
      "taskleft": (r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "TaskbarAl", 0, 1),
      "glom": (r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "TaskbarGlomLevel", 2, 0),
      "transp": (r"HKCU\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize", "EnableTransparency", 0, 1),
      "gamebar": (r"HKCU\Software\Microsoft\Windows\CurrentVersion\GameDVR", "AppCaptureEnabled", 0, 1),
      "gamedvr": (r"HKCU\System\GameConfigStore", "GameDVR_Enabled", 0, 1)}

def tweak(keys, undo):
    cmds = [] if undo else [MAINT["restore"]]
    for k in keys:
        if k in TW:
            p, n, v, rs = TW[k]
            cmds.append(f'reg delete "{p}" /v {n} /f' if undo and rs is None else f'reg add "{p}" /v {n} /t REG_DWORD /d {rs if undo else v} /f')
    return job(cmds)

def dsize(p, end):
    n = 0
    for r, _, fs in os.walk(p):
        for f in fs:
            try: n += os.path.getsize(os.path.join(r, f))
            except Exception: pass
        if time.time() > end: break
    return n

def du(p):
    p = os.path.abspath(p or os.sep); end = time.time() + 40
    items = [os.path.join(p, n) for n in os.listdir(p)]
    def z(x):
        try: return dsize(x, end) if os.path.isdir(x) else os.path.getsize(x)
        except Exception: return 0
    with ThreadPoolExecutor(8) as ex: sz = list(ex.map(z, items))
    return {"path": p, "parent": os.path.dirname(p) or p, "items": sorted([[os.path.basename(i), c, i, os.path.isdir(i)] for i, c in zip(items, sz)], key=lambda x: -x[1])[:40]}

def hashes(p):
    h = {k: hashlib.new(k) for k in ("sha256", "sha1", "md5")}
    with open(p, "rb") as f:
        for c in iter(lambda: f.read(1 << 20), b""):
            for x in h.values(): x.update(c)
    return {k: v.hexdigest() for k, v in h.items()}

def hexfile(p, off):
    with open(p, "rb") as h: h.seek(off); d = h.read(2048)
    return "\n".join(f"{off+i:08x}  {d[i:i+16].hex(' '):<48} {''.join(chr(c) if 32 <= c < 127 else '.' for c in d[i:i+16])}" for i in range(0, len(d), 16)) or "End of file"

def port(p):
    o = []
    for c in psutil.net_connections():
        if c.laddr and c.laddr.port == p:
            try: nm = psutil.Process(c.pid).name() if c.pid else "?"
            except Exception: nm = "?"
            o.append(f"PID {c.pid}  {nm}  {c.laddr.ip}:{p}  {c.status}")
    return "\n".join(o) or "Nothing is using that port"

def gpu():
    try:
        o = sh("nvidia-smi --query-gpu=name,temperature.gpu,utilization.gpu,memory.used,memory.total,fan.speed,power.draw --format=csv,noheader,nounits").strip().splitlines()[0].split(", ")
        return dict(name=o[0], temp=float(o[1]), util=float(o[2]), mu=float(o[3]), mt=float(o[4]), fan=o[5], pw=o[6])
    except Exception: return {"na": "No NVIDIA GPU data (nvidia-smi not found)."}

LF = os.path.join(os.path.expanduser("~"), ".toolbox_launcher.json")
def launch(b):
    try:
        with open(LF, encoding="utf-8") as h: x = json.load(h)
    except Exception: x = []
    op = b["op"]
    if op == "add": x.append([b["name"], b["path"].strip().strip('"')])
    elif op == "del": x.pop(int(b["i"]))
    elif op == "run":
        p = x[int(b["i"])][1]
        if p.lower().endswith(".py"): subprocess.Popen([shutil.which("python") or "py", p], cwd=os.path.dirname(p) or None)
        else: os.startfile(p)
    if op in ("add", "del"):
        with open(LF, "w", encoding="utf-8") as h: json.dump(x, h)
    return x

WG = "--silent --accept-package-agreements --accept-source-agreements"
FROZEN, PY = getattr(sys, "frozen", False), shutil.which("python") or shutil.which("py")
def _mod(m):
    import importlib.util
    return importlib.util.find_spec(m) is not None
SETUP = {"winget": ("winget (needed for the App Installer)", lambda: bool(shutil.which("winget")), None, "Install 'App Installer' from the Microsoft Store"),
         "python": ("Python (to launch your .py tools)", lambda: bool(PY), f"winget install -e --id Python.Python.3.13 {WG}", ""),
         "webview": ("pywebview (standalone window)", lambda: _mod("webview"), None if FROZEN else f'"{sys.executable}" -m pip install pywebview', "Run pip install pywebview, then rebuild the exe"),
         "ollama": ("Ollama (Vision AI chat)", lambda: bool(shutil.which("ollama")), f"winget install -e --id Ollama.Ollama {WG}", ""),
         "model": ("Vision model llama3.2:3b", lambda: "llama3.2" in sh("ollama list"), "ollama pull llama3.2:3b", "Needs Ollama first"),
         "pycaw": ("pycaw (per-app volume mixer)", lambda: _mod("pycaw"), None if FROZEN else f'"{sys.executable}" -m pip install pycaw', "Run pip install pycaw, then rebuild the exe"),
         "audio": ("AudioDeviceCmdlets (audio switcher)", lambda: "AudioDeviceCmdlets" in ps("Get-Module -ListAvailable AudioDeviceCmdlets | Select -First 1 Name | Out-String"), 'powershell -NoProfile -Command "Install-Module AudioDeviceCmdlets -Scope CurrentUser -Force"', ""),
         "lhm": ("LibreHardwareMonitor (real sensor data)", lambda: "LibreHardwareMonitor" in sh("winget list --id LibreHardwareMonitor.LibreHardwareMonitor"), f"winget install -e --id LibreHardwareMonitor.LibreHardwareMonitor {WG}", "Then start it as Administrator"),
         "nvidia": ("NVIDIA driver (GPU monitor)", lambda: bool(shutil.which("nvidia-smi")), None, "Install the driver from nvidia.com")}
def sinfo():
    return [[k, v[0], bool(v[1]()), bool(v[2]), v[3]] for k, v in SETUP.items()]

# ---- v4: network & security ----
HV = re.compile(r"^[\w.\-:]{1,253}$")

def conns():
    o = []
    for c in psutil.net_connections("inet"):
        if not c.laddr: continue
        try: nm = psutil.Process(c.pid).name() if c.pid else ""
        except Exception: nm = ""
        tcp = c.type == socket.SOCK_STREAM
        o.append(["TCP" if tcp else "UDP", f"{c.laddr.ip}:{c.laddr.port}", f"{c.raddr.ip}:{c.raddr.port}" if c.raddr else "", c.status if tcp else "", nm, c.pid or 0])
    n = psutil.net_io_counters()
    return {"rows": sorted(o, key=lambda x: (x[3] != "ESTABLISHED", x[4].lower()))[:500], "sent": n.bytes_sent, "recv": n.bytes_recv}

KF = os.path.join(os.path.expanduser("~"), ".toolbox_known.json")
ND = {"on": False, "new": [], "known": None}
def kn_save():
    with open(KF, "w") as h: json.dump(sorted(ND["known"] or []), h)
def nd_loop():
    if ND["known"] is None:
        try:
            with open(KF) as h: ND["known"] = set(json.load(h))
        except Exception: pass
    while ND["on"]:
        try:
            cur = scan()
            if ND["known"] is None: ND["known"] = {d[1] for d in cur}; kn_save()  # first scan = trusted baseline
            else:
                for d in cur:
                    if d[1] not in ND["known"] and all(d[1] != x[1] for x in ND["new"]): ND["new"].append(d); tell(f"New device on your network: {d[0]} {d[1]} {d[2]}")
        except Exception: pass
        for _ in range(300):
            if not ND["on"]: break
            time.sleep(1)
def ndset(b):
    if b["op"] == "on" and not ND["on"]: ND["on"] = True; threading.Thread(target=nd_loop, daemon=True).start()
    elif b["op"] == "off": ND["on"] = False
    elif b["op"] == "ack": ND["known"] = (ND["known"] or set()) | {d[1] for d in ND["new"]}; ND["new"] = []; kn_save()
    return {"on": ND["on"], "new": ND["new"]}

def wol(mac):
    m = re.sub(r"[^0-9a-fA-F]", "", mac)
    if len(m) != 12: raise Exception("MAC must be 12 hex digits")
    pk = bytes.fromhex("ff" * 6 + m * 16)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        for p in (9, 7): s.sendto(pk, ("255.255.255.255", p))
    return "Magic packet sent. Wake-on-LAN must be enabled in that PC's BIOS and network adapter."

DNSP = {"auto": None, "cloudflare": "1.1.1.1,1.0.0.1", "google": "8.8.8.8,8.8.4.4", "quad9": "9.9.9.9,149.112.112.112"}
def adapters():
    try:
        j = json.loads(ps("Get-NetAdapter | Select Name,Status,LinkSpeed | ConvertTo-Json"))
        return j if isinstance(j, list) else [j]
    except Exception: return []
def adname(n):
    if n not in [a["Name"] for a in adapters()]: raise Exception("Unknown adapter")
    return n.replace("'", "''")
def setdns(name, preset):
    n, a = adname(name), DNSP[preset]
    return ps(f"Set-DnsClientServerAddress -InterfaceAlias '{n}' " + ("-ResetServerAddresses" if a is None else f"-ServerAddresses {a}") + "; ipconfig /flushdns | Out-Null; 'Done. DNS changed (needs Administrator).'")
def adtog(name, on):
    return ps(f"{'Enable' if on else 'Disable'}-NetAdapter -Name '{adname(name)}' -Confirm:$false").strip() or "Done"

def fwlist(q):
    q = re.sub(r"[^\w .\-]", "", q)
    try:
        j = json.loads(ps(f"Get-NetFirewallRule -DisplayName '*{q}*' -ErrorAction SilentlyContinue | Select -First 150 | %{{@{{n=$_.DisplayName;d=[string]$_.Direction;a=[string]$_.Action;e=[string]$_.Enabled}}}} | ConvertTo-Json", 60))
        return j if isinstance(j, list) else [j]
    except Exception: return []
def fwadd(b):
    if b["kind"] == "app":
        p = b["path"].strip().strip('"')
        if not (p.lower().endswith(".exe") and os.path.isfile(p)): raise Exception("Enter the full path of an existing .exe file")
        nm = "Toolbox block " + re.sub(r"[^\w .\-]", "", os.path.basename(p)); p2 = p.replace("'", "''")
        cmd = "; ".join(f"New-NetFirewallRule -DisplayName '{nm}' -Direction {d} -Program '{p2}' -Action Block | Out-Null" for d in ("Outbound", "Inbound"))
    else:
        pt, pr, ac = int(b["port"]), b["proto"], b["action"]
        if not (0 < pt < 65536 and pr in ("TCP", "UDP") and ac in ("Allow", "Block")): raise Exception("Bad port settings")
        cmd = f"New-NetFirewallRule -DisplayName 'Toolbox {ac} {pr} {pt}' -Direction Inbound -Protocol {pr} -LocalPort {pt} -Action {ac} | Out-Null"
    return ps(cmd).strip() or "Rule created."
def fwdel(n):
    if not re.match(r"^Toolbox [\w .\-]+$", n): raise Exception("Only rules created by the toolbox can be removed here")
    return ps(f"Remove-NetFirewallRule -DisplayName '{n}'").strip() or "Removed."

def wsig():
    o = sh("netsh wlan show interfaces"); g = lambda k: (re.findall(r"^\s*" + k + r"\s*:\s*(.*)$", o, re.M) or [None])[0]
    s = g("Signal")
    return {"sig": int(s.strip("% ")) if s else None, "ssid": g("SSID"), "ch": g("Channel")}
def wprof():
    return sorted(set(x.strip() for x in re.findall(r"(?:All User|Current User) Profile\s*:\s*(.*)", sh("netsh wlan show profiles"))))
def wkey(n):
    if n not in wprof(): raise Exception("Unknown profile")
    k = re.findall(r"Key Content\s*:\s*(.*)", sh(["netsh", "wlan", "show", "profile", "name=" + n, "key=clear"]))
    return k[0].strip() if k else "(no stored password, or run the toolbox as Administrator)"

def whois(q, srv="whois.iana.org"):
    with socket.create_connection((srv, 43), 10) as s:
        s.sendall((q + "\r\n").encode()); d = b""
        while (c := s.recv(4096)): d += c
    t = d.decode(errors="replace"); m = re.search(r"refer:\s*(\S+)", t)
    return whois(q, m.group(1)) if m and srv == "whois.iana.org" else t[:6000]

def ninfo(k, v):
    import urllib.request
    get = lambda u: urllib.request.urlopen(urllib.request.Request(u, headers={"User-Agent": "toolbox"}), timeout=10).read().decode()
    if k == "ip":
        j = json.loads(get("https://ipinfo.io/json"))
        return "\n".join(f"{x}: {j.get(x, '')}" for x in ("ip", "hostname", "org", "city", "region", "country"))
    if k == "pf":
        p, ip = int(v), get("https://api.ipify.org").strip()
        lis = any(c.laddr and c.laddr.port == p and c.status == "LISTEN" for c in psutil.net_connections())
        with socket.socket() as s: s.settimeout(4); ok = s.connect_ex((ip, p)) == 0
        return (f"Public IP: {ip}\nSomething listening on port {p} here: {'yes' if lis else 'NO - start the app or server first'}\n"
                f"Reaching {ip}:{p} from this PC: {'OPEN' if ok else 'closed or unreachable'}\n\nSome routers refuse connections to their own public IP, so 'closed' can be a false negative. "
                "For a certain answer use an outside tester such as canyouseeme.org.")
    if k == "arp": return sh("arp -a")
    if k == "route": return sh("route print")
    if k == "dnscache": return sh("ipconfig /displaydns")[:20000]
    if k == "gw": return ps("(Get-NetRoute -DestinationPrefix '0.0.0.0/0' | Sort-Object RouteMetric | Select-Object -First 1).NextHop").strip()
    if k == "resmon": subprocess.Popen(["perfmon", "/res"]); return "Opened Resource Monitor (Network tab shows per-app traffic)."
    if k == "subnet":
        n = ipaddress.ip_network(v, strict=False); h = list(n.hosts()) or [n[0]]
        return f"Network {n.network_address}\nMask {n.netmask}\nBroadcast {n.broadcast_address}\nUsable hosts {len(h)}\nRange {h[0]} - {h[-1]}"
    if not HV.match(v): raise Exception("Enter a host name or IP first")
    if k == "whois": return whois(v)
    if k == "ssl":
        import ssl
        with socket.create_connection((v, 443), 8) as s, ssl.create_default_context().wrap_socket(s, server_hostname=v) as t: c = t.getpeercert()
        d = lambda x: dict(i[0] for i in c[x])
        return f"Subject: {d('subject').get('commonName')}\nIssuer: {d('issuer').get('organizationName')}\nValid from: {c['notBefore']}\nValid until: {c['notAfter']}\nNames: {', '.join(n[1] for n in c.get('subjectAltName', ())[:10])}"
    raise Exception("Unknown tool")

UP = {"h": {}, "on": False}
def up_loop():
    while UP["h"]:
        for h in list(UP["h"]):
            ok = b"TTL=" in subprocess.run(["ping", "-n", "1", "-w", "1500", h], capture_output=True, creationflags=NW).stdout
            L = UP["h"].get(h)
            if L is not None: L.append(int(ok)); del L[:-60]
        time.sleep(15)
    UP["on"] = False
def upmon(b):
    if b["op"] == "add":
        if not HV.match(b["host"]): raise Exception("Invalid host")
        UP["h"].setdefault(b["host"], [])
        if not UP["on"]: UP["on"] = True; threading.Thread(target=up_loop, daemon=True).start()
    elif b["op"] == "del": UP["h"].pop(b["host"], None)
    return {h: v[-60:] for h, v in UP["h"].items()}

# ---- v5: tools catalog, startup, services, power, clipboard, plugins, settings ----
TOOLS = {
 "Security": [
  ("secstat", "Security status", r"Get-MpComputerStatus | Select AntivirusEnabled,RealTimeProtectionEnabled,AntivirusSignatureLastUpdated,QuickScanEndTime | Format-List; Get-NetFirewallProfile | Select Name,Enabled | Format-Table -Auto; 'Secure Boot: ' + (Confirm-SecureBootUEFI -ErrorAction SilentlyContinue); Get-Tpm | Select TpmPresent,TpmReady | Format-List; Get-BitLockerVolume -ErrorAction SilentlyContinue | Select MountPoint,ProtectionStatus | Format-Table -Auto"),
  ("defscan", "Defender quick scan", r"Start-MpScan -ScanType QuickScan; 'Scan finished.'", 900),
  ("susp", "Suspicious processes", r"Get-Process | ?{$_.Path -match 'AppData|Temp'} | %{ '{0} [{1}] {2}' -f $_.Name,(Get-AuthenticodeSignature $_.Path).Status,$_.Path }"),
  ("logins", "Sign-in history (admin)", r"Get-WinEvent -FilterHashtable @{LogName='Security';Id=4624,4625} -MaxEvents 40 | %{ '{0}  {1}' -f $_.TimeCreated,$(if($_.Id -eq 4624){'success'}else{'FAILED'}) }"),
  ("usbhist", "USB device history", r"Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Enum\USBSTOR\*\*' -ErrorAction SilentlyContinue | %{$_.FriendlyName}"),
  ("autorun", "Everything that starts", r"Get-CimInstance Win32_StartupCommand | %{ $_.Name + '  |  ' + $_.Command }; '--- Scheduled tasks ---'; Get-ScheduledTask | ?{$_.State -ne 'Disabled' -and $_.TaskPath -notlike '\Microsoft*'} | %{$_.TaskName}"),
  ("ports", "Open ports audit", r"Get-NetTCPConnection -State Listen | Sort LocalPort | %{ '{0,6}  {1,-20} {2}' -f $_.LocalPort,$_.LocalAddress,(Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).ProcessName }"),
 ],
 "System": [
  ("hw", "Hardware report", r"Get-CimInstance Win32_BaseBoard | Select Manufacturer,Product | Format-List; Get-CimInstance Win32_BIOS | Select Manufacturer,SMBIOSBIOSVersion,ReleaseDate | Format-List; Get-CimInstance Win32_PhysicalMemory | Select BankLabel,Capacity,Speed,Manufacturer | Format-Table -Auto; Get-CimInstance Win32_VideoController | Select Name,DriverVersion | Format-List"),
  ("smart", "Disk health (SMART)", r"Get-PhysicalDisk | Select FriendlyName,MediaType,HealthStatus,Size | Format-Table -Auto; Get-PhysicalDisk | Get-StorageReliabilityCounter | Select DeviceId,Temperature,Wear,PowerOnHours,ReadErrorsTotal | Format-Table -Auto"),
  ("updates", "Installed updates", r"Get-HotFix | Sort InstalledOn -Descending | Select -First 20 HotFixID,InstalledOn,Description | Format-Table -Auto"),
  ("features", "Windows features on (admin)", r"Get-WindowsOptionalFeature -Online | ?{$_.State -eq 'Enabled'} | %{$_.FeatureName}", 120),
  ("activation", "Activation status", r"cscript //nologo C:\Windows\System32\slmgr.vbs /xpr"),
  ("time", "Time sync + zone (admin)", r"w32tm /resync; Get-TimeZone | Format-List Id,DisplayName; Get-Date"),
  ("trim", "SSD TRIM C: (admin)", r"Optimize-Volume -DriveLetter C -ReTrim -Verbose 4>&1", 300),
  ("wsl", "WSL distros", r"wsl --list --verbose"),
  ("vms", "Hyper-V VMs", r"Get-VM | Format-Table -Auto"),
  ("dnsb", "DNS speed test", r"foreach($s in '1.1.1.1','8.8.8.8','9.9.9.9','208.67.222.222'){ $t=(1..3 | %{ (Measure-Command{ Resolve-DnsName example.com -Server $s -DnsOnly -ErrorAction SilentlyContinue }).TotalMilliseconds } | Measure-Object -Average).Average; '{0,-16} {1:N0} ms' -f $s,$t }", 60),
  ("roots", "Trusted root certificates", r"foreach($s in 'CurrentUser','LocalMachine'){ '== '+$s; Get-ChildItem ('Cert:\'+$s+'\Root') | Sort NotBefore -Descending | %{ '{0}  {1}  {2}' -f $_.NotBefore.ToString('yyyy-MM-dd'),$_.Thumbprint.Substring(0,12),$_.Subject } }"),
  ("creds", "Saved Windows credentials (names only)", r"cmdkey /list"),
  ("bitlocker", "BitLocker status", r"Get-BitLockerVolume | Select MountPoint,VolumeStatus,ProtectionStatus,EncryptionPercentage | Format-Table -Auto"),
  ("blkey", "BitLocker recovery key (admin, keep private)", r"Get-BitLockerVolume | %{ $m=$_.MountPoint; $_.KeyProtector | ?{ $_.KeyProtectorType -eq 'RecoveryPassword' } | %{ $m + '  ' + $_.KeyProtectorId + '  ' + $_.RecoveryPassword } }"),
  ("backups", "Backup health", r"'Latest restore points:'; Get-ComputerRestorePoint -ErrorAction SilentlyContinue | Sort SequenceNumber -Descending | Select -First 3 | %{ [Management.ManagementDateTimeConverter]::ToDateTime($_.CreationTime).ToString('yyyy-MM-dd HH:mm') + '  ' + $_.Description }; 'Shadow copies: ' + @(Get-CimInstance Win32_ShadowCopy -ErrorAction SilentlyContinue).Count; 'Documents folder: ' + [Environment]::GetFolderPath('MyDocuments')"),
  ("defthreats", "Defender threat history", r"Get-MpThreatDetection -ErrorAction SilentlyContinue | Sort InitialDetectionTime -Descending | Select -First 20 InitialDetectionTime,ThreatID,ProcessName | Format-Table -Auto; Get-MpThreat -ErrorAction SilentlyContinue | Select ThreatName,SeverityID,IsActive | Format-Table -Auto"),
  ("defupdate", "Update Defender definitions", r"Update-MpSignature; 'Definitions updated.'", 180),
  ("accounts", "Account audit", r"Get-LocalUser | Select Name,Enabled,PasswordNeverExpires,LastLogon | Format-Table -Auto; 'Administrators:'; Get-LocalGroupMember Administrators | Select Name,ObjectClass | Format-Table -Auto; net accounts"),
  ("exposure", "Remote access exposure", r"'Remote Desktop: ' + $(if((Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server').fDenyTSConnections -eq 0){'ON'}else{'off'}); foreach($s in 'WinRM','sshd','RemoteRegistry','TlntSvr','FTPSVC','SNMP','upnphost','SSDPSRV'){ $x=Get-Service $s -ErrorAction SilentlyContinue; if($x){ '{0,-16} {1}' -f $s,$x.Status } }; 'Shares:'; Get-SmbShare | Select Name,Path | Format-Table -Auto"),
  ("psact", "PowerShell activity (script logging)", r"Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-PowerShell/Operational';Id=4104} -MaxEvents 25 -ErrorAction SilentlyContinue | %{ $t=(($_.Message -split [char]10 | Select -First 3) -join ' '); $_.TimeCreated.ToString('yyyy-MM-dd HH:mm') + '  ' + $t.Substring(0,[Math]::Min(180,$t.Length)) }"),
  ("perms", "Camera / mic / location access", r"foreach($c in 'webcam','microphone','location'){ '== '+$c; $b='HKCU:\Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\'+$c; foreach($p in @($b,($b+'\NonPackaged'))){ Get-ChildItem $p -ErrorAction SilentlyContinue | ?{ $_.PSChildName -ne 'NonPackaged' } | %{ $v=Get-ItemProperty $_.PSPath; $t=if($v.LastUsedTimeStop){[DateTime]::FromFileTime($v.LastUsedTimeStop).ToString('yyyy-MM-dd HH:mm')}else{'never'}; '{0,-8} {1,-17} {2}' -f $v.Value,$t,$_.PSChildName } } }"),
  ("exclusions", "Defender exclusions", r"Get-MpPreference | Select ExclusionPath,ExclusionExtension,ExclusionProcess | Format-List"),
  ("wifihist", "Wi-Fi connection history", r"Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-WLAN-AutoConfig/Operational';Id=8001} -MaxEvents 40 -ErrorAction SilentlyContinue | %{ $_.TimeCreated.ToString('yyyy-MM-dd HH:mm') + '  ' + ((($_.Message -split [char]10) | ?{ $_ -match 'SSID' }) -join ' ').Trim() }"),
  ("btbat", "Bluetooth battery levels", r"Get-PnpDevice -Class Bluetooth -Status OK | %{ $b=(Get-PnpDeviceProperty -InstanceId $_.InstanceId -KeyName '{104EA319-6EE2-4701-BD47-8DDBF425BBE5} 2' -ErrorAction SilentlyContinue).Data; if($b -ne $null){ '{0}: {1}%' -f $_.FriendlyName,$b } }"),
  ("mtu", "MTU and adapters", r"netsh interface ipv4 show subinterfaces; ipconfig /all"),
 ],
 "Developer": [
  ("envchk", "Installed dev tools", r"foreach($c in 'python','git','node','npm','java','dotnet','docker','winget'){ if(Get-Command $c -ErrorAction SilentlyContinue){ '{0}: {1}' -f $c,((& $c --version 2>&1) | Select -First 1) } else { '{0}: not installed' -f $c } }"),
  ("pipout", "Outdated pip packages", r"python -m pip list --outdated", 120),
  ("adb", "Android devices (ADB)", r"adb devices -l"),
  ("docker", "Docker containers", r"docker ps -a"),
 ],
}
def tool(k):
    for cat in TOOLS.values():
        for t in cat:
            if t[0] == k: return ps(t[2], t[3] if len(t) > 3 else 90).strip() or "(no output)"
    raise Exception("Unknown tool")

STARTPS = r"""$r=@(); foreach($h in 'HKCU','HKLM'){ $p=$h+':\Software\Microsoft\Windows\CurrentVersion\Run'; $s=$h+':\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run'; $k=Get-Item $p -ErrorAction SilentlyContinue; if($k){ foreach($n in $k.GetValueNames()){ if($n){ $a=(Get-ItemProperty $s -ErrorAction SilentlyContinue).$n; $r+=@{h=$h;n=$n;c=[string]$k.GetValue($n);on=(($a -eq $null) -or $a[0] -eq 2 -or $a[0] -eq 6)} } } } }; ConvertTo-Json -InputObject @($r)"""
def startup():
    try: return json.loads(ps(STARTPS))
    except Exception: return []
def startset(h, n, on):
    if not any(x["h"] == h and x["n"] == n for x in startup()): raise Exception("Unknown startup entry")
    v = ("2" if on else "3") + ",0" * 11
    return ps("$s='" + h + r":\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run'; if(-not (Test-Path $s)){New-Item $s -Force | Out-Null}; Set-ItemProperty $s -Name '" + n.replace("'", "''") + "' -Value ([byte[]](" + v + ")) -Type Binary; 'ok'")

def svcs(): return [[x.name(), x.display_name(), x.status(), x.start_type()] for x in psutil.win_service_iter()]
def svcset(n, act):
    if act not in ("start", "stop") or n not in [x.name() for x in psutil.win_service_iter()]: raise Exception("Unknown service")
    return sh(["sc", act, n]).strip()

def plans():
    o = []
    for line in sh("powercfg /list").splitlines():
        m = re.search(r"GUID:\s*([0-9a-f-]{36})\s*\((.*?)\)", line)
        if m: o.append([m.group(1), m.group(2), line.rstrip().endswith("*")])
    return o
def setplan(g):
    if g == "ultimate": return sh("powercfg -duplicatescheme e9a42b02-d5df-448d-aa00-03f14749eb61")
    if g not in [p[0] for p in plans()]: raise Exception("Unknown plan")
    return sh(["powercfg", "/setactive", g]) or "Power plan changed."
def gamemode(names):
    hp = next((p[0] for p in plans() if "high" in p[1].lower() or "ultimate" in p[1].lower()), None)
    out, nm = [setplan(hp) if hp else "No High performance plan found (use Add Ultimate Performance plan first)."], {x.lower() for x in names}
    for p in psutil.process_iter(["name"]):
        n = (p.info["name"] or "").lower()
        if n in nm and n not in PROT and p.pid != os.getpid():
            try: p.kill(); out.append("Closed " + n)
            except Exception: pass
    return "\n".join(out)

def dio():
    a = {p.pid: (p.info["name"], p.info["io_counters"]) for p in psutil.process_iter(["name", "io_counters"]) if p.info.get("io_counters")}
    time.sleep(1); o = []
    for p in psutil.process_iter(["io_counters"]):
        i = p.info.get("io_counters")
        if i and p.pid in a: o.append([a[p.pid][0], i.read_bytes - a[p.pid][1].read_bytes, i.write_bytes - a[p.pid][1].write_bytes])
    return sorted(o, key=lambda x: -(x[1] + x[2]))[:15]

CB = {"on": False, "h": []}
def cb_get():
    u, k = ctypes.windll.user32, ctypes.windll.kernel32
    u.GetClipboardData.restype = ctypes.c_void_p; k.GlobalLock.restype = ctypes.c_void_p; k.GlobalLock.argtypes = [ctypes.c_void_p]; k.GlobalUnlock.argtypes = [ctypes.c_void_p]
    if not u.OpenClipboard(None): return None
    try:
        h = u.GetClipboardData(13)
        if not h: return None
        p = k.GlobalLock(h)
        try: return ctypes.wstring_at(p)
        finally: k.GlobalUnlock(h)
    finally: u.CloseClipboard()
def cb_loop():
    while CB["on"]:
        t = cb_get()
        if t and (not CB["h"] or CB["h"][0] != t): CB["h"] = ([t] + [x for x in CB["h"] if x != t])[:50]
        time.sleep(1)
def cbset(b):
    if b["op"] == "on" and not CB["on"]: CB["on"] = True; threading.Thread(target=cb_loop, daemon=True).start()
    elif b["op"] == "off": CB["on"] = False
    elif b["op"] == "clear": CB["h"] = []
    elif b["op"] == "copy": ps("Set-Clipboard -Value ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('" + base64.b64encode(b["text"].encode()).decode() + "')))")
    return {"on": CB["on"], "h": CB["h"]}

PD = os.path.join(os.path.dirname(os.path.abspath(sys.argv[0])), "plugins")
def plugins():
    os.makedirs(PD, exist_ok=True)
    if not os.listdir(PD):
        with open(os.path.join(PD, "hello.py"), "w") as h: h.write('def run(arg):\n    return "Hello from a plugin! You typed: " + arg\n')
    return sorted(f[:-3] for f in os.listdir(PD) if f.endswith(".py") and not f.startswith("_"))
def plug(name, arg):
    if name not in plugins(): raise Exception("Unknown plugin")
    import importlib.util
    sp = importlib.util.spec_from_file_location("tbp_" + name, os.path.join(PD, name + ".py")); m = importlib.util.module_from_spec(sp); sp.loader.exec_module(m)
    return str(m.run(arg))

SF = os.path.join(os.path.expanduser("~"), ".toolbox_settings.json")
def settings(b=None):
    try:
        with open(SF, encoding="utf-8") as h: s = json.load(h)
    except Exception: s = {}
    if b:
        s.update({k: b[k] for k in ("webhook", "accent", "gwmac", "font", "hc", "off", "vtkey", "native") if k in b})
        with open(SF, "w", encoding="utf-8") as h: json.dump(s, h)
    return s
def notify(msg):
    import urllib.request
    if not re.match(r"^https://(discord|discordapp)\.com/api/webhooks/", settings().get("webhook", "")): raise Exception("Paste a Discord webhook URL in Settings first")
    urllib.request.urlopen(urllib.request.Request(settings()["webhook"], json.dumps({"content": "Toolbox: " + msg[:1800]}).encode(), {"Content-Type": "application/json", "User-Agent": "toolbox"}), timeout=10)
    return "Sent."
def tell(msg):
    try: notify(msg)
    except Exception: pass

# ---- v6: history, watchers, discovery, map, usb test, sensors, audio, lock ----
def ping(h, n=3):
    out = subprocess.run(["ping", "-n", str(n), "-w", "1000", h], capture_output=True, text=True, creationflags=NW, encoding="oem", errors="replace").stdout
    ts = [int(m.group(1)) for l in out.splitlines() if "TTL=" in l for m in [re.search(r"[=<](\d+)\s*ms", l)] if m]
    return (sum(ts) / len(ts) if ts else None, 100 * (n - len(ts)) / n, ts)

DB = os.path.join(os.path.expanduser("~"), ".toolbox_history.db")
def dbq(sql, a=()):
    c = sqlite3.connect(DB, timeout=10)
    try:
        c.execute("create table if not exists h(t real, cpu real, ram real, disk real, gpu real, lat real, loss real, dn real, up real)")
        r = c.execute(sql, a).fetchall(); c.commit(); return r
    finally: c.close()
def hist_loop():
    last, lt = psutil.net_io_counters(), time.time()
    while True:
        time.sleep(30)
        try:
            n, now = psutil.net_io_counters(), time.time(); dt = now - lt
            dn, up = (n.bytes_recv - last.bytes_recv) / dt, (n.bytes_sent - last.bytes_sent) / dt; last, lt = n, now
            lat, loss, _ = ping("1.1.1.1", 2)
            dbq("insert into h values(?,?,?,?,?,?,?,?,?)", (now, psutil.cpu_percent(), psutil.virtual_memory().percent, psutil.disk_usage(os.sep).percent, gpu().get("temp"), lat, loss, dn, up))
        except Exception: pass
def histq(hours):
    rows = dbq("select t,cpu,ram,disk,gpu,lat,loss from h where t>? order by t", (time.time() - hours * 3600,))
    return rows[::max(1, len(rows) // 200)]
def regress():
    now, sel = time.time(), "select avg(cpu),avg(ram),avg(disk),avg(lat),avg(loss),count(*) from h where t>? and t<=?"
    A, B_ = dbq(sel, (now - 86400, now + 1))[0], dbq(sel, (now - 7 * 86400, now - 86400))[0]
    if not A[5] or B_[5] < 20: return "Not enough history yet. Keep the toolbox running for a day or two."
    out = ["Last 24 h compared with the 6 days before:"]
    for n, a, b in zip(["CPU %", "RAM %", "Disk %", "Latency ms", "Packet loss %"], A, B_):
        if a is not None and b is not None: out.append(f"{n:15} {b:7.1f} -> {a:7.1f}" + ("   <-- worse" if a - b > max(5, b * .25) else ""))
    return "\n".join(out) + "\n\nChanges in the last 7 days:\n" + (ps("Get-HotFix | ?{$_.InstalledOn -gt (Get-Date).AddDays(-7)} | %{'Update ' + $_.HotFixID + ' on ' + $_.InstalledOn}; Get-WinEvent -FilterHashtable @{LogName='Application';ProviderName='MsiInstaller';Id=11707} -MaxEvents 10 -ErrorAction SilentlyContinue | %{ $_.TimeCreated.ToString() + ' ' + ($_.Message -split [char]10)[0] }", 60).strip() or "none found")
def netq():
    t, lo = [], []
    for h in ("1.1.1.1", "8.8.8.8"):
        _, l, ts = ping(h, 8); t += ts; lo.append(l)
    if not t: return "No replies at all. You seem to be offline (or ping is blocked)."
    avg, jit, loss = sum(t) / len(t), sum(abs(x - y) for x, y in zip(t, t[1:])) / max(1, len(t) - 1), sum(lo) / len(lo)
    sc = max(0, min(100, round(100 - loss * 5 - max(0, avg - 30) * .3 - jit * 1.5)))
    return f"Network quality score: {sc}/100 ({'Excellent' if sc >= 90 else 'Good' if sc >= 75 else 'Fair' if sc >= 55 else 'Poor'})\nLatency {avg:.0f} ms, jitter {jit:.1f} ms, packet loss {loss:.0f}%"

CR = {"list": [], "new": 0}
CRASH = r"""$r=@(Get-WinEvent -FilterHashtable @{LogName='Application';Id=1000;StartTime=(Get-Date).AddMinutes(-3)} -ErrorAction SilentlyContinue | %{ @{t=$_.TimeCreated.ToString('s');m=(($_.Message -split [char]10)[0..1] -join ' ')} }); ConvertTo-Json -InputObject @($r)"""
def crash_loop():
    seen = set()
    while True:
        time.sleep(60)
        try:
            for e in json.loads(ps(CRASH, 40) or "[]"):
                k = (e["t"], e["m"])
                if k not in seen: seen.add(k); CR["list"] = ([e] + CR["list"])[:50]; CR["new"] += 1; tell("App crash: " + e["m"][:300])
        except Exception: pass

FIMF = os.path.join(os.path.expanduser("~"), ".toolbox_fim.json")
def fim_scan(p):
    o = {}
    for r, _, fs in os.walk(p):
        for f in fs:
            if len(o) >= 5000: return o
            fp = os.path.join(r, f)
            try:
                st = os.stat(fp)
                if st.st_size < 50e6:
                    with open(fp, "rb") as h: o[fp] = [hashlib.sha256(h.read()).hexdigest(), st.st_size]
            except Exception: pass
    return o
def fim(b):
    try:
        with open(FIMF, encoding="utf-8") as h: d = json.load(h)
    except Exception: d = {}
    op, rep = b["op"], None
    if op == "add":
        if not os.path.isdir(b["path"]): raise Exception("Folder not found")
        d[b["path"]] = fim_scan(b["path"])
    elif op == "del": d.pop(b["path"], None)
    elif op in ("check", "accept"):
        rep = []
        for p in list(d):
            now, old = fim_scan(p), d[p]
            rep += [f"CHANGED  {f}" for f in now if f in old and now[f][0] != old[f][0]] + [f"NEW      {f}" for f in now if f not in old] + [f"DELETED  {f}" for f in old if f not in now]
            if op == "accept": d[p] = now
        rep = ["Baseline updated."] if op == "accept" else rep or ["No changes since the baseline."]
    with open(FIMF, "w", encoding="utf-8") as h: json.dump(d, h)
    return {"dirs": list(d), "report": rep}

OWF = os.path.join(os.path.expanduser("~"), ".toolbox_outbound.json")
OW = {"on": False, "known": None, "new": []}
def ow_loop():
    try:
        with open(OWF, encoding="utf-8") as h: OW["known"] = set(json.load(h)); learn = 0
    except Exception: OW["known"] = set(); learn = time.time() + 120
    while OW["on"]:
        try:
            for c in psutil.net_connections("inet"):
                if c.status != "ESTABLISHED" or not c.raddr: continue
                ip = ipaddress.ip_address(c.raddr.ip)
                if ip.is_private or ip.is_loopback: continue
                try: nm = psutil.Process(c.pid).name()
                except Exception: continue
                k = nm + "|" + c.raddr.ip
                if k not in OW["known"]:
                    OW["known"].add(k)
                    if time.time() > learn: OW["new"].append([nm, c.raddr.ip, c.raddr.port, time.strftime("%H:%M")]); tell(f"{nm} contacted a new server {c.raddr.ip}:{c.raddr.port}")
            with open(OWF, "w", encoding="utf-8") as h: json.dump(sorted(OW["known"]), h)
        except Exception: pass
        time.sleep(5)
def owset(b):
    if b["op"] == "on" and not OW["on"]: OW["on"] = True; threading.Thread(target=ow_loop, daemon=True).start()
    elif b["op"] == "off": OW["on"] = False
    elif b["op"] == "ack": OW["new"] = []
    return {"on": OW["on"], "new": OW["new"]}

def arpcheck():
    gw = ps("(Get-NetRoute -DestinationPrefix '0.0.0.0/0' | Sort-Object RouteMetric | Select-Object -First 1).NextHop").strip()
    ent = [(i, m) for i, m, t in re.findall(r"(\d+\.\d+\.\d+\.\d+)\s+([0-9a-f-]{17})\s+(\w+)", sh("arp -a")) if t == "dynamic"]
    macs, out = {}, []
    for i, m in ent: macs.setdefault(m, []).append(i)
    out += [f"WARNING: {m} answers for several IPs ({', '.join(v)}). Possible ARP spoofing, or a router or VM doing proxy ARP." for m, v in macs.items() if len(v) > 1]
    gm, old = dict(ent).get(gw), settings().get("gwmac")
    if gm:
        if old and old != gm: out.append(f"WARNING: the router's MAC changed from {old} to {gm}. That can mean ARP spoofing, or just a new router.")
        settings({"gwmac": gm})
    return "\n".join(out) or f"No signs of ARP spoofing. Router {gw} is {gm or 'not in the ARP table yet'}."

FWF = os.path.join(os.path.expanduser("~"), ".toolbox_fwatch.json")
FWR = {"rules": None, "log": [], "on": False}
CATS = {"Images": ".jpg .jpeg .png .gif .webp .bmp .heic", "Documents": ".pdf .doc .docx .txt .xlsx .pptx .csv", "Archives": ".zip .rar .7z .tar .gz", "Installers": ".exe .msi .msix", "Video": ".mp4 .mkv .mov .avi", "Audio": ".mp3 .wav .flac .m4a"}
def fw_loop():
    seen, done = {}, set()
    while FWR["on"]:
        for r in list(FWR["rules"] or []):
            try:
                for f in os.listdir(r["path"]):
                    fp = os.path.join(r["path"], f)
                    if f in r["base"] or fp in done or not os.path.isfile(fp): continue
                    sz = os.path.getsize(fp)
                    if seen.get(fp) != sz: seen[fp] = sz; continue  # wait until the size stops changing
                    done.add(fp)
                    if r["action"] == "notify": msg = "New file: " + fp; tell(msg)
                    else:
                        ext = os.path.splitext(f)[1].lower()
                        dest = r["to"] if r["action"] == "move" else os.path.join(r["path"], next((c for c, e in CATS.items() if ext in e.split()), "Other"))
                        os.makedirs(dest, exist_ok=True); t, n = os.path.join(dest, f), 1
                        while os.path.exists(t): t = os.path.join(dest, f"{n}_{f}"); n += 1
                        shutil.move(fp, t); msg = f"Moved {f} to {dest}"
                    FWR["log"] = [time.strftime("%H:%M  ") + msg] + FWR["log"][:49]
            except Exception: pass
        time.sleep(5)
def fwatch(b):
    if FWR["rules"] is None:
        try:
            with open(FWF, encoding="utf-8") as h: FWR["rules"] = json.load(h)
        except Exception: FWR["rules"] = []
    op = b["op"]
    if op == "add":
        if not os.path.isdir(b["path"]): raise Exception("Folder not found")
        if b["action"] == "move" and not b.get("to"): raise Exception("Enter a folder to move files to")
        FWR["rules"].append({"path": b["path"], "action": b["action"], "to": b.get("to", ""), "base": os.listdir(b["path"])})
    elif op == "del": FWR["rules"].pop(int(b["i"]))
    elif op == "on" and not FWR["on"]: FWR["on"] = True; threading.Thread(target=fw_loop, daemon=True).start()
    elif op == "off": FWR["on"] = False
    if op in ("add", "del"):
        with open(FWF, "w", encoding="utf-8") as h: json.dump(FWR["rules"], h)
    return {"on": FWR["on"], "rules": [{k: v for k, v in r.items() if k != "base"} for r in FWR["rules"]], "log": FWR["log"]}

def _mc(payload, addr):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(1)
    s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2); s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(local_net()[0]))
    s.sendto(payload, addr); end = time.time() + 4; got = []
    while time.time() < end:
        try: got.append(s.recvfrom(4096))
        except socket.timeout: pass
    s.close(); return got
def ssdp():
    seen = {}
    for d, a in _mc(b'M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: "ssdp:discover"\r\nMX: 2\r\nST: ssdp:all\r\n\r\n', ("239.255.255.250", 1900)):
        t = d.decode(errors="replace"); g = lambda k: (re.findall(k + r":\s*(.*)", t, re.I) or [""])[0].strip()
        seen[(a[0], g("ST"))] = f"{a[0]:15} {g('SERVER')[:45]}  {g('ST')}  {g('LOCATION')}"
    return "\n".join(sorted(seen.values())) or "No UPnP/SSDP devices answered."
def mdns():
    q = b"\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00" + b"".join(bytes([len(x)]) + x.encode() for x in ("_services", "_dns-sd", "_udp", "local")) + b"\x00\x00\x0c\x80\x01"
    found = {}
    for d, a in _mc(q, ("224.0.0.251", 5353)):
        found.setdefault(a[0], set()).update(x.decode() for x in re.findall(rb"_[a-z0-9\-]{2,}", d) if x not in (b"_tcp", b"_udp", b"_services", b"_dns-sd"))
    return "\n".join(f"{ip:15} {', '.join(sorted(v))}" for ip, v in sorted(found.items())) or "No mDNS devices answered."
def dhcp():
    return "\n".join(l for l in sh("ipconfig /all").splitlines() if re.search(r"adapter|DHCP|Lease|IPv4|Default Gateway|DNS Servers", l, re.I))
def smb(k, v):
    v = v.strip().replace("/", "\\")
    if k == "view":
        if v and not HV.match(v): raise Exception("Invalid host")
        return sh(["net", "view", "\\\\" + v, "/all"]) if v else ps("Get-SmbShare | Format-Table Name,Path,Description -Auto | Out-String") + sh("net use")
    if not re.match(r"^[\w.\-]+\\[\w $.\-]+$", v): raise Exception("Type host/share, for example NAS/Photos")
    os.startfile("\\\\" + v); return "Opened in Explorer."
def vpns():
    try: return json.loads(ps("ConvertTo-Json -InputObject @(Get-VpnConnection -ErrorAction SilentlyContinue | %{ @{n=$_.Name;s=[string]$_.ConnectionStatus;a=$_.ServerAddress} })"))
    except Exception: return []
def vpnset(n, on):
    if n not in [v["n"] for v in vpns()]: raise Exception("Unknown VPN")
    return sh(["rasdial", n] + ([] if on else ["/disconnect"])).strip()

def tracegeo(h):
    import urllib.request
    if not HV.match(h): raise Exception("Invalid host")
    hops = []
    for line in sh(["tracert", "-d", "-h", "25", "-w", "1500", h], 150).splitlines():
        m = re.match(r"\s*(\d+)\s+(.*?)\s+(\d+\.\d+\.\d+\.\d+)\s*$", line)
        if not m: continue
        ip, geo = m.group(3), {}
        if not ipaddress.ip_address(ip).is_private:
            try: geo = json.loads(urllib.request.urlopen("https://ipinfo.io/" + ip + "/json", timeout=6).read())
            except Exception: pass
        ll = (geo.get("loc") or ",").split(",")
        ms = re.findall(r"(\d+)\s*ms", m.group(2))
        hops.append([int(m.group(1)), ip, ms[0] if ms else "", geo.get("city", ""), geo.get("country", ""), ll[0], ll[1], geo.get("org", "")])
    return hops

def drives():
    o = []
    for p in psutil.disk_partitions():
        try: u = psutil.disk_usage(p.mountpoint); o.append([p.mountpoint, p.fstype, "removable" if "removable" in p.opts else "", u.total, u.free])
        except Exception: pass
    return sorted(o, key=lambda x: not x[2])
def usbtest(drive, mb):
    d = drive[:3]
    if d not in [x[0] for x in drives()]: raise Exception("Unknown drive")
    mb = max(1, min(int(mb), shutil.disk_usage(d).free // 2**20 - 8)); f, blk = os.path.join(d, "toolbox_test.tmp"), 1 << 20
    pat = lambda i: hashlib.sha256(str(i).encode()).digest() * (blk // 32)
    try:
        t = time.time()
        with open(f, "wb") as h:
            for i in range(mb): h.write(pat(i))
            h.flush(); os.fsync(h.fileno())
        w, t, bad = time.time() - t, time.time(), []
        with open(f, "rb") as h:
            for i in range(mb):
                if h.read(blk) != pat(i): bad.append(i)
        r = time.time() - t
    finally:
        if os.path.exists(f): os.remove(f)
    return (f"Tested {mb} MB on {d}\nWrite speed: {mb/max(w, .001):.1f} MB/s\nRead speed: {mb/max(r, .001):.1f} MB/s (can look high because of caching)\n"
            + (f"FAILED: {len(bad)} blocks came back wrong (first at {bad[0]} MB). The drive is failing, or its real capacity is smaller than advertised." if bad else "All blocks verified OK."))

def prev(p):
    ext = os.path.splitext(p)[1].lower()
    mt = {".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".gif": "image/gif", ".webp": "image/webp", ".bmp": "image/bmp", ".pdf": "application/pdf"}.get(ext)
    if not mt or os.path.getsize(p) > 15e6: raise Exception("No preview for this file type (or file over 15 MB)")
    with open(p, "rb") as h: return {"url": f"data:{mt};base64," + base64.b64encode(h.read()).decode(), "type": "pdf" if ext == ".pdf" else "img"}

def sensors():
    try: return json.loads(ps("ConvertTo-Json -InputObject @(Get-CimInstance -Namespace root/LibreHardwareMonitor -ClassName Sensor -ErrorAction Stop | %{ @{p=$_.Parent;t=$_.SensorType;n=$_.Name;v=[math]::Round($_.Value,1)} })", 30))
    except Exception: return {"na": "LibreHardwareMonitor isn't running. Install it from Setup, start it as Administrator, then come back."}
def audio():
    try: return json.loads(ps("ConvertTo-Json -InputObject @(Get-AudioDevice -List | %{ @{id=$_.ID;n=$_.Name;t=[string]$_.Type;d=[bool]$_.Default} })"))
    except Exception: return {"na": "Audio switching needs the AudioDeviceCmdlets module. Install it from Setup."}
def audset(i):
    if i not in [d["id"] for d in audio()]: raise Exception("Unknown device")
    return ps("Set-AudioDevice -ID '" + i.replace("'", "''") + "' | Out-Null; 'Switched.'")

LK = {"ok": False}
def lock_hash(pw, salt): return hashlib.pbkdf2_hmac("sha256", pw.encode(), bytes.fromhex(salt), 200000).hex()
def sset(d):
    s = settings(); s.update(d)
    with open(SF, "w", encoding="utf-8") as h: json.dump(s, h)
LOGF = os.path.join(os.path.expanduser("~"), ".toolbox.log")
def logerr(r, e):
    try:
        with open(LOGF, "a", encoding="utf-8") as h: h.write(f"{time.strftime('%Y-%m-%d %H:%M:%S')}  /{r}  {e}\n")
    except Exception: pass

# ---- v8: installed apps, debloater, drivers & updates, proxy & hosts, volume mixer ----
UNK = {"HKLM": (0, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"), "WOW": (0, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"), "HKCU": (1, r"Software\Microsoft\Windows\CurrentVersion\Uninstall")}
def _hive(i):
    import winreg
    return winreg.HKEY_LOCAL_MACHINE if i == 0 else winreg.HKEY_CURRENT_USER
def rv(sk, n):
    import winreg
    try: return winreg.QueryValueEx(sk, n)[0]
    except OSError: return None
def apps():
    import winreg
    out, seen = [], set()
    for tag, (hv, path) in UNK.items():
        try: k = winreg.OpenKey(_hive(hv), path)
        except OSError: continue
        for i in range(winreg.QueryInfoKey(k)[0]):
            try: sub = winreg.EnumKey(k, i); sk = winreg.OpenKey(k, sub)
            except OSError: continue
            nm, ver = rv(sk, "DisplayName"), rv(sk, "DisplayVersion")
            if not nm or rv(sk, "SystemComponent") == 1 or rv(sk, "ParentKeyName") or (nm, ver) in seen: continue
            seen.add((nm, ver))
            try: sz = int(rv(sk, "EstimatedSize") or 0) * 1024
            except Exception: sz = 0
            out.append({"id": f"{tag}|{sub}", "n": str(nm), "v": str(ver or ""), "p": str(rv(sk, "Publisher") or ""), "d": str(rv(sk, "InstallDate") or ""), "s": sz,
                        "l": str(rv(sk, "InstallLocation") or ""), "u": bool(rv(sk, "QuietUninstallString") or rv(sk, "UninstallString"))})
    return sorted(out, key=lambda x: x["n"].lower())
def appkey(id):
    import winreg
    tag, sub = id.split("|", 1)
    if tag not in UNK or "\\" in sub: raise Exception("Unknown app")
    hv, path = UNK[tag]
    return winreg.OpenKey(_hive(hv), path + "\\" + sub)
def appuninst(id):
    sk = appkey(id); cmd = rv(sk, "QuietUninstallString") or rv(sk, "UninstallString")
    if not cmd: raise Exception("This app has no uninstaller registered")
    subprocess.Popen(cmd, shell=True)
    return "Started the uninstaller. Follow any prompts that appear."
def appsize(id):
    loc = rv(appkey(id), "InstallLocation")
    if not loc or not os.path.isdir(loc): raise Exception("No install folder is recorded for this app")
    return dsize(loc, time.time() + 25)

BLOAT = [("Clipchamp.Clipchamp", "Clipchamp video editor", "safe"), ("Microsoft.BingNews", "News", "safe"), ("Microsoft.BingWeather", "Weather", "safe"), ("Microsoft.BingSearch", "Bing search app", "safe"),
 ("Microsoft.MicrosoftSolitaireCollection", "Solitaire Collection", "safe"), ("Microsoft.WindowsFeedbackHub", "Feedback Hub", "safe"), ("Microsoft.GetHelp", "Get Help", "safe"), ("Microsoft.Getstarted", "Tips", "safe"),
 ("Microsoft.MicrosoftOfficeHub", "Microsoft 365 hub", "safe"), ("Microsoft.People", "People", "safe"), ("Microsoft.PowerAutomateDesktop", "Power Automate", "safe"), ("Microsoft.Todos", "Microsoft To Do", "safe"),
 ("Microsoft.WindowsMaps", "Maps", "safe"), ("Microsoft.YourPhone", "Phone Link", "safe"), ("Microsoft.ZuneMusic", "Media Player / Groove", "safe"), ("Microsoft.ZuneVideo", "Movies & TV", "safe"),
 ("MicrosoftTeams", "Microsoft Teams (personal)", "safe"), ("MSTeams", "Microsoft Teams (personal)", "safe"), ("Microsoft.549981C3F5F10", "Cortana", "safe"), ("Microsoft.MixedReality.Portal", "Mixed Reality Portal", "safe"),
 ("Microsoft.Microsoft3DViewer", "3D Viewer", "safe"), ("Microsoft.SkypeApp", "Skype", "safe"), ("Microsoft.OutlookForWindows", "New Outlook", "safe"), ("Microsoft.Windows.DevHome", "Dev Home", "safe"),
 ("Microsoft.XboxApp", "Xbox (old app)", "safe"), ("Microsoft.GamingApp", "Xbox app", "careful"), ("Microsoft.XboxGamingOverlay", "Xbox Game Bar", "careful"), ("Microsoft.XboxGameOverlay", "Xbox Game Overlay", "careful"),
 ("Microsoft.XboxSpeechToTextOverlay", "Xbox speech overlay", "careful"), ("Microsoft.Xbox.TCUI", "Xbox sign-in UI", "careful"), ("Microsoft.XboxIdentityProvider", "Xbox identity (Game Pass needs it)", "careful"),
 ("Microsoft.WindowsSoundRecorder", "Sound Recorder", "careful"), ("Microsoft.WindowsAlarms", "Alarms & Clock", "careful"), ("MicrosoftCorporationII.QuickAssist", "Quick Assist", "careful"),
 ("MicrosoftCorporationII.MicrosoftFamily", "Microsoft Family", "careful"), ("Microsoft.Windows.Photos", "Photos", "careful"), ("Microsoft.ScreenSketch", "Snipping Tool", "careful"),
 ("Microsoft.WindowsCamera", "Camera", "careful"), ("Microsoft.MicrosoftStickyNotes", "Sticky Notes", "careful"),
 ("Disney", "Disney+", "safe"), ("SpotifyAB.SpotifyMusic", "Spotify", "safe"), ("Netflix", "Netflix", "safe"), ("CandyCrush", "Candy Crush", "safe"), ("king.com", "King games", "safe"), ("TikTok", "TikTok", "safe"),
 ("Facebook", "Facebook", "safe"), ("Instagram", "Instagram", "safe"), ("Twitter", "Twitter / X", "safe"), ("AmazonVideo.PrimeVideo", "Prime Video", "safe"), ("LinkedIn", "LinkedIn", "safe"),
 ("Duolingo", "Duolingo", "safe"), ("Hulu", "Hulu", "safe"), ("Roblox", "Roblox", "safe"), ("McAfee", "McAfee trial", "safe"), ("Norton", "Norton trial", "safe")]
BLF = os.path.join(os.path.expanduser("~"), ".toolbox_debloat.json")
def bloat_list():
    try: pk = json.loads(ps("ConvertTo-Json -InputObject @(Get-AppxPackage | ?{ -not $_.IsFramework -and -not $_.NonRemovable } | %{ @{n=$_.Name;v=[string]$_.Version} })", 90))
    except Exception: pk = []
    out = []
    for p in pk:
        for pat, fr, risk in BLOAT:
            if pat.lower() in p["n"].lower(): out.append({"n": p["n"], "f": fr, "r": risk, "v": p["v"]}); break
    return sorted(out, key=lambda x: (x["r"], x["f"].lower())), len(pk)
def bloat_rem():
    try:
        with open(BLF, encoding="utf-8") as h: return json.load(h)
    except Exception: return []
def bloat_save(r):
    with open(BLF, "w", encoding="utf-8") as h: json.dump(r, h)
def bloat_state():
    a, n = bloat_list()
    return {"apps": a, "other": n - len(a), "removed": bloat_rem()}
def bloat_remove(names, allusers):
    cur = {x["n"]: x for x in bloat_list()[0]}
    ok = [n for n in names if re.match(r"^[\w.\-]+$", n) and n in cur]
    if not ok: raise Exception("Nothing selected, or those apps are already gone")
    rem = bloat_rem()
    for n in ok:
        if not any(x["n"] == n for x in rem): rem.append({"n": n, "f": cur[n]["f"]})
    bloat_save(rem)
    cmds = [MAINT["restore"]]
    for n in ok:
        c = f"Get-AppxPackage -Name '{n}' | Remove-AppxPackage -ErrorAction SilentlyContinue"
        if allusers: c = f"Get-AppxPackage -AllUsers -Name '{n}' | Remove-AppxPackage -AllUsers -ErrorAction SilentlyContinue; Get-AppxProvisionedPackage -Online | ?{{$_.DisplayName -eq '{n}'}} | Remove-AppxProvisionedPackage -Online | Out-Null"
        cmds.append(f'powershell -NoProfile -Command "{c}" & echo Removed {n}')
    return job(cmds)
def bloat_restore(n):
    if not re.match(r"^[\w.\-]+$", n): raise Exception("Bad package name")
    out = ps(f"$p=Get-AppxPackage -AllUsers -Name '{n}'; if($p){{ $p | %{{ Add-AppxPackage -DisableDevelopmentMode -Register ($_.InstallLocation + '\\AppxManifest.xml') }}; 'Restored.' }} else {{ 'GONE' }}", 120).strip()
    if "Restored." in out and "GONE" not in out:
        bloat_save([x for x in bloat_rem() if x["n"] != n]); return "Restored."
    return "Open the Store to reinstall it (the app files are gone)." if "GONE" in out else out[-300:]
def storeopen(n):
    import urllib.parse
    fr = next((f for p, f, r in BLOAT if p.lower() in n.lower()), n)
    os.startfile("ms-windows-store://search/?query=" + urllib.parse.quote(fr)); return "Opened the Microsoft Store."

def drivers():
    try: return json.loads(ps("ConvertTo-Json -InputObject @(Get-CimInstance Win32_PnPSignedDriver | ?{ $_.DeviceName -and $_.DriverDate } | %{ @{n=$_.DeviceName;m=[string]$_.Manufacturer;v=[string]$_.DriverVersion;d=$_.DriverDate.ToString('yyyy-MM-dd');c=[string]$_.DeviceClass} })", 90))
    except Exception: return []
WUSCAN = r"""$s=New-Object -ComObject Microsoft.Update.Session;$r=$s.CreateUpdateSearcher().Search('IsInstalled=0 and IsHidden=0');ConvertTo-Json -InputObject @($r.Updates | %{ @{t=$_.Title;k=($_.KBArticleIDs -join ',');drv=($_.Type -eq 2);sz=[int64]$_.MaxDownloadSize;id=$_.Identity.UpdateID} })"""
def wuscan():
    try: return json.loads(ps(WUSCAN, 300))
    except Exception: raise Exception("Windows Update search failed. Try again, or run the toolbox as Administrator.")
WUINST = r"""$ids=@(%IDS%);$s=New-Object -ComObject Microsoft.Update.Session;$r=$s.CreateUpdateSearcher().Search('IsInstalled=0 and IsHidden=0');$c=New-Object -ComObject Microsoft.Update.UpdateColl;foreach($u in $r.Updates){if($ids -contains $u.Identity.UpdateID){[void]$c.Add($u);Write-Output ('Queued: '+$u.Title)}};if($c.Count -eq 0){Write-Output 'Nothing to install.';exit};Write-Output 'Downloading...';$d=$s.CreateUpdateDownloader();$d.Updates=$c;[void]$d.Download();Write-Output 'Installing...';$i=$s.CreateUpdateInstaller();$i.Updates=$c;$x=$i.Install();Write-Output ('Result code: '+$x.ResultCode+' (2 = success)');if($x.RebootRequired){Write-Output 'A restart is required to finish.'}"""
def wuinstall(ids):
    ids = [i for i in ids if re.match(r"^[0-9a-fA-F-]{36}$", i)]
    if not ids: raise Exception("Select at least one update first")
    f = os.path.join(os.environ.get("TEMP", "."), "toolbox_wu.ps1")
    with open(f, "w", encoding="utf-8") as h: h.write(WUINST.replace("%IDS%", ",".join(f"'{i}'" for i in ids)))
    return job([f'powershell -NoProfile -ExecutionPolicy Bypass -File "{f}"'])
PAUSEK = r"SOFTWARE\Microsoft\WindowsUpdate\UX\Settings"
PKEYS = ["PauseUpdatesStartTime", "PauseUpdatesExpiryTime", "PauseFeatureUpdatesStartTime", "PauseFeatureUpdatesEndTime", "PauseQualityUpdatesStartTime", "PauseQualityUpdatesEndTime"]
def wustatus():
    import winreg
    try: return {"until": winreg.QueryValueEx(winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, PAUSEK), "PauseUpdatesExpiryTime")[0]}
    except OSError: return {"until": ""}
def wupause(weeks):
    import winreg, datetime
    k = winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, PAUSEK, 0, winreg.KEY_SET_VALUE)
    if weeks:
        now = datetime.datetime.now(datetime.timezone.utc); end = now + datetime.timedelta(weeks=max(1, min(5, int(weeks)))); f = lambda t: t.strftime("%Y-%m-%dT%H:%M:%SZ")
        for n in PKEYS: winreg.SetValueEx(k, n, 0, winreg.REG_SZ, f(now) if "Start" in n else f(end))
    else:
        for n in PKEYS:
            try: winreg.DeleteValue(k, n)
            except OSError: pass
    return wustatus()
def wuhist():
    try: return json.loads(ps("$s=New-Object -ComObject Microsoft.Update.Session;ConvertTo-Json -InputObject @($s.CreateUpdateSearcher().QueryHistory(0,40) | %{ @{t=$_.Title;d=$_.Date.ToString('yyyy-MM-dd');r=[int]$_.ResultCode} })", 90))
    except Exception: return []
def wuun(kb):
    if not re.match(r"^\d{5,8}$", kb): raise Exception("Enter just the KB number, for example 5034123")
    subprocess.Popen(["wusa", "/uninstall", "/kb:" + kb]); return "Started. Windows will ask you to confirm."
def weblink(k):
    u = {"nvidia": "https://www.nvidia.com/Download/index.aspx", "amd": "https://www.amd.com/en/support/download/drivers.html", "intel": "https://www.intel.com/content/www/us/en/download-center/home.html"}.get(k)
    if not u: raise Exception("Unknown link")
    os.startfile(u); return "Opened in your browser."

IS = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
def proxy_get():
    import winreg
    k = winreg.OpenKey(winreg.HKEY_CURRENT_USER, IS)
    return {"on": bool(rv(k, "ProxyEnable")), "server": rv(k, "ProxyServer") or "", "bypass": rv(k, "ProxyOverride") or "", "pac": rv(k, "AutoConfigURL") or "", "winhttp": sh("netsh winhttp show proxy").strip()}
def proxy_set(b):
    import winreg
    k, op = winreg.OpenKey(winreg.HKEY_CURRENT_USER, IS, 0, winreg.KEY_SET_VALUE), b["op"]
    if op == "off":
        winreg.SetValueEx(k, "ProxyEnable", 0, winreg.REG_DWORD, 0)
        try: winreg.DeleteValue(k, "AutoConfigURL")
        except OSError: pass
    elif op == "on":
        srv = b["server"].strip()
        if not re.match(r"^[\w.\-:=;/ ]{3,200}$", srv): raise Exception("Enter a proxy like 127.0.0.1:8080")
        winreg.SetValueEx(k, "ProxyServer", 0, winreg.REG_SZ, srv); winreg.SetValueEx(k, "ProxyEnable", 0, winreg.REG_DWORD, 1)
        if b.get("bypass"): winreg.SetValueEx(k, "ProxyOverride", 0, winreg.REG_SZ, b["bypass"][:500])
    elif op == "pac":
        u = b["pac"].strip()
        if not re.match(r"^https?://\S{3,300}$", u): raise Exception("Enter a PAC address starting with http:// or https://")
        winreg.SetValueEx(k, "AutoConfigURL", 0, winreg.REG_SZ, u)
    elif op == "winhttpreset": sh("netsh winhttp reset proxy")
    ctypes.windll.wininet.InternetSetOptionW(0, 39, 0, 0); ctypes.windll.wininet.InternetSetOptionW(0, 37, 0, 0)
    return proxy_get()

HOSTS = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "drivers", "etc", "hosts")
HEX = re.compile(r"^(#?)\s*(\S+)\s+([A-Za-z0-9_.\-]+)\s*(#.*)?$")
def hosts_parse(lines):
    o = []
    inblk = False
    for i, l in enumerate(lines):
        if l.strip() == "# BEGIN toolbox-blocklist": inblk = True; continue
        if l.strip() == "# END toolbox-blocklist": inblk = False; continue
        if inblk: continue
        m = HEX.match(l.strip())
        if m:
            try: ipaddress.ip_address(m.group(2))
            except ValueError: continue
            o.append({"i": i, "on": not m.group(1), "ip": m.group(2), "h": m.group(3)})
    return o
def hosts(b):
    def read():
        with open(HOSTS, encoding="utf-8", errors="replace") as h: return h.read().splitlines()
    def save(ls):
        if not os.path.exists(bak): shutil.copyfile(HOSTS, bak)
        with open(HOSTS, "w", encoding="utf-8", newline="") as h: h.write("\r\n".join(ls) + "\r\n")
        sh("ipconfig /flushdns")
    lines, op, bak = read(), b.get("op", "list"), HOSTS + ".toolbox.bak"
    if op in ("add", "block"):
        ip = "0.0.0.0" if op == "block" else b["ip"].strip(); hn = b["host"].strip().lower(); ipaddress.ip_address(ip)
        if not re.match(r"^[a-z0-9_.\-]{1,253}$", hn): raise Exception("Invalid host name")
        save(lines + [f"{ip}\t{n}" for n in [hn] + (["www." + hn] if op == "block" and not hn.startswith("www.") else [])])
    elif op in ("del", "toggle"):
        i = int(b["i"])
        if i not in [e["i"] for e in hosts_parse(lines)]: raise Exception("Entry not found")
        if op == "del": lines.pop(i)
        else: lines[i] = lines[i].lstrip()[1:].lstrip() if lines[i].lstrip().startswith("#") else "#" + lines[i]
        save(lines)
    elif op == "restore":
        if not os.path.exists(bak): raise Exception("No backup yet (the first change creates one)")
        shutil.copyfile(bak, HOSTS); sh("ipconfig /flushdns")
    return {"entries": hosts_parse(read()), "bak": os.path.exists(bak)}

def mixer(b):
    try:
        import comtypes
        from pycaw.pycaw import AudioUtilities
    except Exception: raise Exception("The volume mixer needs pycaw. Run: pip install pycaw (then rebuild the exe).")
    comtypes.CoInitialize()
    try:
        ss = AudioUtilities.GetAllSessions()
        if b.get("op") == "set":
            for s_ in ss:
                if s_.ProcessId == int(b["pid"]):
                    v = s_.SimpleAudioVolume
                    if "vol" in b: v.SetMasterVolume(max(0.0, min(1.0, float(b["vol"]))), None)
                    if "mute" in b: v.SetMute(1 if b["mute"] else 0, None)
        out, seen = [], set()
        for s_ in ss:
            if s_.ProcessId in seen: continue
            seen.add(s_.ProcessId); v = s_.SimpleAudioVolume
            out.append({"pid": s_.ProcessId, "n": s_.Process.name() if s_.Process else ("System sounds" if s_.ProcessId == 0 else "pid " + str(s_.ProcessId)),
                        "vol": round(v.GetMasterVolume() * 100), "mute": bool(v.GetMute()), "act": s_.State == 1})
        return out
    finally: comtypes.CoUninitialize()

# ---- v9: lite mode, self-check, change history, scheduler, security, finders, env, dev tools, games, stress ----
TB_VERSION = "9.0"
LITE_OFF = "pc wx cb db sm sv fw bl wu px rm tr ap dn wa pg lc ds nw ia cf ev".split()
LITE = os.environ.get("TOOLBOX_LITE") == "1" or "lite" in os.path.basename(sys.argv[0]).lower() or os.path.exists(os.path.join(os.path.dirname(os.path.abspath(sys.argv[0])), "lite.flag"))
def off_mods(): return (set(LITE_OFF) | {"~"}) if LITE else set(settings().get("off", []))
RMAP = {"capstart": ["pc"], "cap": ["pc"], "capstop": ["pc"], "pkt": ["pc"], "pcap": ["pc"], "wprof": ["wx"], "wkey": ["wx"], "cb": ["cb"], "tweak": ["db"], "startset": ["sm"], "svcset": ["sv"],
        "fwadd": ["fw"], "fwdel": ["fw"], "bloatrm": ["bl"], "bloatre": ["bl"], "wuinst": ["wu"], "wupause": ["wu"], "wuun": ["wu"], "proxy": ["px"], "hosts": ["px"], "kill": ["tm", "rm"],
        "cmd": ["tr"], "install": ["ap"], "dnsset": ["dn"], "adtog": ["dn"], "fwatch": ["wa"], "fim": ["wa"], "ow": ["wa"], "plug": ["pg"], "launch": ["lc"], "vpnset": ["ds"],
        "wol": ["nw"], "ndset": ["nw"], "appun": ["ia"], "finderdel": ["cf"], "cachedel": ["cf"], "envset": ["ev"]}

def selfcheck():
    ok, wn, bd = "ok", "warn", "fail"
    has = lambda c: bool(shutil.which(c))
    try: ui = ctypes.windll.kernel32.GetUserDefaultUILanguage() & 0x3FF
    except Exception: ui = 9
    wifi = bool(re.search(r"^\s*Name\s*:", sh("netsh wlan show interfaces"), re.M)) or any(re.search(r"wi-?fi|wireless|wlan", n, re.I) for n in psutil.net_if_addrs())
    try:
        with socket.create_connection(("1.1.1.1", 443), 3): net = True
    except Exception: net = False
    return [{"c": c, "s": s_, "d": d} for c, s_, d in [
        ("Administrator rights", ok if admin() else wn, "Needed for firewall, services, DNS, updates and packet capture"),
        ("Windows", ok, platform.platform()),
        ("Windows language", ok if ui == 9 else wn, "English" if ui == 9 else "Not English: tools that read command output may show nothing"),
        ("PowerShell", ok if has("powershell") else bd, "Used by most tools"),
        ("winget", ok if has("winget") else wn, "Needed for the App Installer and app updates"),
        ("NVIDIA GPU", ok if has("nvidia-smi") else wn, "GPU Monitor and the temperature alert"),
        ("Wi-Fi adapter", ok if wifi else wn, "Wi-Fi tools need one"),
        ("Battery", ok if psutil.sensors_battery() else wn, "Desktop PC: the battery card shows the GPU instead"),
        ("Internet", ok if net else wn, "Icons, public IP, speed test and traceroute locations need it"),
        ("Ollama (Vision AI)", ok if has("ollama") else wn, "Vision chat and the model manager"),
        ("LibreHardwareMonitor", ok if isinstance(sensors(), list) else wn, "Real temperature and fan data"),
        ("pycaw (volume mixer)", ok if _mod("pycaw") else wn, "Per-app volume"),
        ("pywebview", ok if _mod("webview") else wn, "Opens in its own window (otherwise in your browser)"),
        ("Running as", ok, ("exe" if FROZEN else "Python script") + (" - Lite edition" if LITE else ""))]]
def support():
    try:
        with open(LOGF, encoding="utf-8", errors="replace") as h: log = "".join(h.readlines()[-40:])
    except OSError: log = ""
    return (f"Windows 11 Toolbox {TB_VERSION} on {platform.platform()}\nLite: {LITE}\nTurned off: {', '.join(sorted(off_mods())) or 'nothing'}\n\n"
            + "\n".join(f"[{c['s']}] {c['c']}: {c['d']}" for c in selfcheck()) + "\n\nLast errors:\n" + (log or "(none)"))

HF = os.path.join(os.path.expanduser("~"), ".toolbox_changes.jsonl")
def hist_add(label, detail, undo=None):
    with open(HF, "a", encoding="utf-8") as h: h.write(json.dumps({"t": time.strftime("%Y-%m-%d %H:%M:%S"), "a": label, "d": str(detail)[:300], "u": undo, "done": False}) + "\n")
def hist_all():
    try:
        with open(HF, encoding="utf-8") as h: return [json.loads(l) for l in h if l.strip()]
    except Exception: return []
def hist_pre(r, b):
    try:
        if r == "setplan": return {"plan": next((p[0] for p in plans() if p[2]), None)}
        if r == "proxy" and b: return {"proxy": proxy_get()}
        if r == "envset": return {"env": next((x["v"] for x in envget()[b["scope"]] if x["n"] == b["name"]), None)}
    except Exception: pass
    return None
def hist_auto(r, b, pre):
    try:
        L = None
        if r == "tweak": L = ("Tweaks " + ("reverted" if b["undo"] else "applied"), ", ".join(b["keys"]), {"k": "tweak", "keys": b["keys"], "undo": 0 if b["undo"] else 1})
        elif r == "startset": L = ("Startup item " + ("enabled" if b["on"] else "disabled"), b["n"], {"k": "startset", "h": b["h"], "n": b["n"], "on": not b["on"]})
        elif r == "svcset": L = ("Service " + b["act"], b["n"], {"k": "svcset", "n": b["n"], "act": "stop" if b["act"] == "start" else "start"})
        elif r == "setplan": L = ("Power plan changed", b["g"], {"k": "setplan", "g": pre["plan"]} if pre and pre.get("plan") else None)
        elif r == "proxy" and b: L = ("Proxy: " + b["op"], b.get("server") or b.get("pac") or "", {"k": "proxy", "state": pre["proxy"]} if pre else None)
        elif r == "wupause" and b: L = ("Updates " + ("paused" if b.get("weeks") else "resumed"), str(b.get("weeks", "")), {"k": "wupause", "weeks": 0} if b.get("weeks") else None)
        elif r == "envset": L = ("Environment variable " + ("removed" if b.get("value") is None else "set"), f"{b['scope']}: {b['name']}", {"k": "envset", "scope": b["scope"], "name": b["name"], "value": pre["env"]} if pre else None)
        elif r == "hosts" and b.get("op", "list") != "list": L = ("Hosts file: " + b["op"], b.get("host", ""))
        elif r == "fwadd": L = ("Firewall rule added", b.get("path") or f"{b.get('proto')} {b.get('port')} {b.get('action')}")
        elif r == "fwdel": L = ("Firewall rule removed", b["name"])
        elif r == "bloatrm": L = ("Apps removed", ", ".join(b["names"]))
        elif r == "bloatre": L = ("App restored", b["n"])
        elif r == "wuinst": L = ("Updates installed", f"{len(b['ids'])} update(s)")
        elif r == "wuun": L = ("Update uninstalled", "KB" + b["kb"])
        elif r == "appun": L = ("Uninstaller started", b["id"])
        elif r == "kill": L = ("Process ended", "pid " + str(b["pid"]))
        elif r == "rbin" and b.get("op") in ("empty", "restore"): L = ("Recycle Bin: " + b["op"], b.get("p", ""))
        elif r == "maint": L = ("Maintenance run", ", ".join(b["keys"]))
        elif r == "dnsset": L = ("DNS changed", f"{b['name']}: {b['preset']}")
        elif r == "adtog": L = ("Adapter " + ("enabled" if b["on"] else "disabled"), b["name"])
        elif r == "install": L = ("Apps installed", ", ".join(b["ids"]))
        elif r == "write": L = ("File saved", b["path"])
        elif r == "finderdel": L = ("Moved to Recycle Bin", f"{len(b['paths'])} item(s)")
        elif r == "cachedel": L = ("Caches cleaned", ", ".join(b["ids"]))
        elif r == "quar" and b.get("op") in ("add", "restore", "delete"): L = ("Quarantine: " + b["op"], b.get("path") or b.get("id", ""))
        elif r == "shred": L = ("File shredded", b["path"])
        elif r == "blocklist" and b.get("op") in ("add", "remove"): L = ("Blocklist " + b["op"], b.get("url", ""))
        elif r == "traceclean": L = ("Privacy traces cleaned", ", ".join(b["ids"]))
        elif r == "upnp" and b.get("op") == "del": L = ("UPnP port closed", f"{b['proto']} {b['port']}")
        elif r == "secfix" and b["id"] not in HREG: L = ("Security fix applied", b["id"])
        if L: hist_add(*L)
    except Exception: pass
def proxy_restore(st):
    proxy_set({"op": "on", "server": st["server"], "bypass": st["bypass"]} if st["on"] else {"op": "off"})
    if st["pac"]: proxy_set({"op": "pac", "pac": st["pac"]})
def undo(i):
    rec = hist_all()
    if not 0 <= i < len(rec) or not rec[i].get("u") or rec[i].get("done"): raise Exception("This change can't be undone automatically")
    u = rec[i]["u"]; k = u["k"]
    if k == "tweak": tweak(u["keys"], u["undo"])
    elif k == "startset": startset(u["h"], u["n"], u["on"])
    elif k == "svcset": svcset(u["n"], u["act"])
    elif k == "setplan": setplan(u["g"])
    elif k == "proxy": proxy_restore(u["state"])
    elif k == "wupause": wupause(u["weeks"])
    elif k == "envset": envset(u["scope"], u["name"], u["value"])
    elif k == "regfix": regundo(u)
    else: raise Exception("Unknown undo type")
    rec[i]["done"] = True
    with open(HF, "w", encoding="utf-8") as h: h.write("".join(json.dumps(x) + "\n" for x in rec))
    hist_add("Undid: " + rec[i]["a"], rec[i]["d"]); return "Undone."

SKF = os.path.join(os.path.expanduser("~"), ".toolbox_sched.json")
SKL = None
def sk_load():
    global SKL
    if SKL is None:
        try:
            with open(SKF, encoding="utf-8") as h: SKL = json.load(h)
        except Exception: SKL = []
    return SKL
def sk_save():
    with open(SKF, "w", encoding="utf-8") as h: json.dump(SKL, h)
SCH_TASKS = {"dns": ("Flush DNS cache", lambda: job([MAINT["dns"]])), "temp": ("Clean Temp files", lambda: rep("tempclean")), "trim": ("Trim RAM", lambda: trim()),
             "restore": ("Create restore point", lambda: job([MAINT["restore"]])), "fim": ("File integrity check", lambda: "\n".join(fim({"op": "check"})["report"])),
             "netq": ("Network quality test", lambda: netq()), "arp": ("Rogue device check", lambda: arpcheck()), "upcheck": ("Check for app updates", lambda: job([MAINT["upcheck"]])),
             "rbin": ("Empty Recycle Bin", lambda: (rbin({"op": "empty"}), "Recycle Bin emptied")[1]), "persist": ("Persistence & hosts/DNS check", lambda: persist("compare"))}
def sk_run(t):
    t["last"] = time.time(); t["day"] = time.strftime("%Y-%m-%d"); sk_save()
    label, fn = SCH_TASKS[t["task"]]
    try: res = fn()
    except Exception as e: res = "Failed: " + str(e)
    txt = res if isinstance(res, str) else json.dumps(res)
    hist_add("Scheduled: " + label, txt[:200])
    if any(w in txt for w in ("WARNING", "CHANGED", "NEW ", "DELETED", "REMOVED")): tell(label + ": " + txt[:300])
def sk_due(t, now=None):
    now = now or time.time(); lt = time.localtime(now)
    if t["every"] == "daily":
        hh, mm = map(int, t["at"].split(":")); return lt.tm_hour * 60 + lt.tm_min >= hh * 60 + mm and t.get("day") != time.strftime("%Y-%m-%d", lt)
    return now - t.get("last", 0) >= t["n"] * (3600 if t["every"] == "hours" else 60)
def sk_loop():
    while True:
        time.sleep(30)
        try:
            for t in list(sk_load()):
                if sk_due(t): sk_run(t)
        except Exception: pass
def autostart(on=None):
    nm = "WindowsToolbox"
    if on is True:
        cmd = f'"{sys.executable}"' if FROZEN else f'"{shutil.which("pythonw") or sys.executable}" "{os.path.abspath(sys.argv[0])}"'
        sh(["schtasks", "/create", "/tn", nm, "/tr", cmd, "/sc", "onlogon", "/rl", "highest", "/f"])
    elif on is False: sh(["schtasks", "/delete", "/tn", nm, "/f"])
    return subprocess.run(["schtasks", "/query", "/tn", nm], capture_output=True, creationflags=NW).returncode == 0
def sched(b):
    op, L = b.get("op", "list"), sk_load()
    if op == "add":
        if b["task"] not in SCH_TASKS or b["every"] not in ("minutes", "hours", "daily") or not re.match(r"^\d{1,2}:\d{2}$", b.get("at", "03:00")): raise Exception("Bad schedule")
        L.append({"id": secrets.token_hex(4), "task": b["task"], "every": b["every"], "n": max(1, int(b.get("n", 1))), "at": b.get("at", "03:00"), "last": time.time(), "day": ""}); sk_save()
    elif op == "del": L[:] = [x for x in L if x["id"] != b["id"]]; sk_save()
    elif op == "run":
        t = next((x for x in L if x["id"] == b["id"]), None)
        if t: sk_run(t)
    elif op == "autoset": autostart(bool(b["on"]))
    return {"tasks": [dict(x, label=SCH_TASKS[x["task"]][0]) for x in L], "catalog": {k: v[0] for k, v in SCH_TASKS.items()}, "auto": autostart()}
def cli(k):
    if k not in SCH_TASKS: print("Tasks:", ", ".join(SCH_TASKS)); return 1
    r = SCH_TASKS[k][1]()
    while JOB["run"]: time.sleep(1)
    print(JOB["log"] or (r if isinstance(r, str) else json.dumps(r, indent=1))); return 0

SECPS = r"""$o=@();function A($i,$n,$ok,$d){$script:o+=@{id=$i;n=$n;ok=$ok;d=[string]$d}}
try{$m=Get-MpComputerStatus -ErrorAction Stop;A 'rt' 'Defender real-time protection' ([bool]$m.RealTimeProtectionEnabled) '';$a=((Get-Date)-$m.AntivirusSignatureLastUpdated).Days;A 'sig' 'Virus definitions up to date' ($a -le 7) ("$a day(s) old")}catch{A 'rt' 'Defender real-time protection' $null 'Not available (another antivirus is probably in charge)'}
try{$f=@(Get-NetFirewallProfile);A 'fw' 'Windows Firewall on for all networks' (@($f|?{-not $_.Enabled}).Count -eq 0) ''}catch{}
$u=(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -ErrorAction SilentlyContinue).EnableLUA;A 'uac' 'User Account Control (UAC)' ($u -eq 1) ''
try{A 'sb' 'Secure Boot' ([bool](Confirm-SecureBootUEFI)) ''}catch{A 'sb' 'Secure Boot' $null 'Not supported on this PC'}
try{A 'tpm' 'TPM present' ([bool](Get-Tpm).TpmPresent) ''}catch{A 'tpm' 'TPM present' $null ''}
try{$b=Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction Stop;A 'bl' 'System drive encrypted (BitLocker)' ($b.ProtectionStatus -eq 'On') ''}catch{A 'bl' 'System drive encrypted (BitLocker)' $null 'Not available on this edition'}
$r=(Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -ErrorAction SilentlyContinue).fDenyTSConnections;A 'rdp' 'Remote Desktop is off' ($r -eq 1) ''
try{A 'smb1' 'SMBv1 is off' (-not (Get-SmbServerConfiguration).EnableSMB1Protocol) ''}catch{}
try{A 'guest' 'Guest account is off' (-not (Get-LocalUser -Name Guest -ErrorAction Stop).Enabled) ''}catch{}
$rb=(Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') -or (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending');A 'reboot' 'No restart is pending' (-not $rb) ''
try{$h=(Get-HotFix|Sort InstalledOn -Descending|Select -First 1).InstalledOn;$d=((Get-Date)-$h).Days;A 'upd' 'Windows updated in the last 45 days' ($d -le 45) ("last update $d day(s) ago")}catch{}
ConvertTo-Json -InputObject @($o)"""
def seccheck():
    try: return json.loads(ps(SECPS, 120))
    except Exception: raise Exception("The security check failed. Try again as Administrator.")
SECFIX = {"fw": "Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled True", "rt": "Set-MpPreference -DisableRealtimeMonitoring $false", "sig": "Update-MpSignature",
          "smb1": "Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force", "guest": "Disable-LocalUser -Name Guest",
          "rdp": 'reg add "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server" /v fDenyTSConnections /t REG_DWORD /d 1 /f',
          "uac": 'reg add "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System" /v EnableLUA /t REG_DWORD /d 1 /f'}
def secfix(i):
    if i in HREG:
        u = regfix(i); hist_add("Security fix: " + i, "registry", u); return "Applied. A restart may be needed for it to take effect."
    if i not in SECFIX: raise Exception("No automatic fix for this item")
    c = SECFIX[i]
    return job([MAINT["restore"], c if c.startswith("reg ") else f'powershell -NoProfile -Command "{c}"'])
PBF = os.path.join(os.path.expanduser("~"), ".toolbox_persist.json")
def persist_snapshot():
    try:
        with open(HOSTS, "rb") as f: hh = hashlib.sha256(f.read()).hexdigest()
    except Exception: hh = None
    return {"services": sorted(f"{x.name()} ({x.start_type()})" for x in psutil.win_service_iter()),
            "tasks": sorted(x.strip() for x in ps("Get-ScheduledTask | %{ $_.TaskPath + $_.TaskName }", 90).splitlines() if x.strip()),
            "startup": sorted(f"{x['h']}: {x['n']} = {x['c']}" for x in startup()), "hosts": hh,
            "dns": ps("Get-DnsClientServerAddress -AddressFamily IPv4 | ?{$_.ServerAddresses} | %{$_.InterfaceAlias+': '+($_.ServerAddresses -join ', ')}").strip()}
def persist(op):
    now = persist_snapshot()
    if op == "save":
        with open(PBF, "w", encoding="utf-8") as h: json.dump(now, h)
        return "Baseline saved. Use Compare later to see what changed."
    try:
        with open(PBF, encoding="utf-8") as h: old = json.load(h)
    except Exception: raise Exception("No baseline yet. Press Save baseline first.")
    out = []
    for k in ("services", "tasks", "startup"):
        out += [f"NEW {k}: {x}" for x in sorted(set(now[k]) - set(old[k]))] + [f"REMOVED {k}: {x}" for x in sorted(set(old[k]) - set(now[k]))]
    if now["hosts"] != old.get("hosts"): out.append("CHANGED: the hosts file differs from the baseline")
    if now["dns"] != old.get("dns"): out.append("CHANGED: DNS servers differ from the baseline")
    return "\n".join(out) or "No changes since the baseline."
def wifiaudit():
    out = []
    for n in wprof():
        t = sh(["netsh", "wlan", "show", "profile", "name=" + n])
        a, c = (re.findall(r"Authentication\s*:\s*(.*)", t) or ["?"])[0].strip(), (re.findall(r"Cipher\s*:\s*(.*)", t) or ["?"])[0].strip()
        risk = "WEAK (WEP)" if "wep" in c.lower() else "OPEN (no password)" if a.lower() == "open" else "OLD (WPA-TKIP)" if "tkip" in c.lower() else "ok"
        out.append(f"{risk:20} {n}  [{a} / {c}]")
    return "\n".join(sorted(out, key=lambda x: x.startswith("ok"))) or "No saved Wi-Fi networks"

class _SFO(ctypes.Structure):
    _fields_ = [("hwnd", ctypes.c_void_p), ("wFunc", ctypes.c_uint), ("pFrom", ctypes.c_wchar_p), ("pTo", ctypes.c_wchar_p), ("fFlags", ctypes.c_ushort), ("fAnyOperationsAborted", ctypes.c_int), ("hNameMappings", ctypes.c_void_p), ("lpszProgressTitle", ctypes.c_wchar_p)]
def trash(p):
    op = _SFO(); op.wFunc = 3; op.pFrom = p + "\0"; op.fFlags = 0x0040 | 0x0010 | 0x0004 | 0x0400  # DELETE, ALLOWUNDO | NOCONFIRM | SILENT | NOERRORUI
    r = ctypes.windll.shell32.SHFileOperationW(ctypes.byref(op))
    if r: raise Exception(f"Could not move to the Recycle Bin (code {r})")
FND = {"paths": set()}
SKIPD = {"$recycle.bin", "system volume information", "windows", "program files", "program files (x86)", "appdata", "node_modules", ".git"}
def _walk(root, end):
    for r, ds, fs in os.walk(root):
        ds[:] = [d for d in ds if d.lower() not in SKIPD]
        yield r, fs
        if time.time() > end: return
def dup_scan(root, mb, end):
    by = {}
    for r, fs in _walk(root, end):
        for f in fs:
            p = os.path.join(r, f)
            try: z = os.path.getsize(p)
            except OSError: continue
            if z >= mb * 1048576: by.setdefault(z, []).append(p)
    rows, g = [], 0
    for z, ps_ in sorted(by.items(), key=lambda x: -x[0]):
        if len(ps_) < 2: continue
        hs = {}
        for p in ps_:
            try:
                with open(p, "rb") as f:
                    h = hashlib.sha256()
                    for c in iter(lambda: f.read(1 << 20), b""): h.update(c)
                hs.setdefault(h.hexdigest(), []).append(p)
            except OSError: pass
        for v in hs.values():
            if len(v) > 1:
                g += 1; rows += [{"p": p, "s": z, "m": os.path.getmtime(p), "g": g} for p in v]
        if len(rows) > 600 or time.time() > end + 60: break
    return rows
def large_scan(root, mb, days, end):
    rows, cut = [], time.time() - days * 86400
    for r, fs in _walk(root, end):
        for f in fs:
            p = os.path.join(r, f)
            try: st = os.stat(p)
            except OSError: continue
            if st.st_size >= mb * 1048576 and (not days or st.st_mtime < cut): rows.append({"p": p, "s": st.st_size, "m": st.st_mtime, "g": 0})
    return sorted(rows, key=lambda x: -x["s"])[:300]
def empty_scan(root, end):
    rows = []
    for r, _, _f in os.walk(root, topdown=False):
        if time.time() > end: break
        try:
            if r != root and not os.listdir(r): rows.append({"p": r, "s": 0, "m": os.path.getmtime(r), "g": 0})
        except OSError: pass
    return rows[:500]
def broken_scan(root):
    j = ps("$sh=New-Object -ComObject WScript.Shell; ConvertTo-Json -InputObject @(Get-ChildItem -LiteralPath '" + root.replace("'", "''") + "' -Recurse -Filter *.lnk -ErrorAction SilentlyContinue | Select -First 800 | %{ $t=$sh.CreateShortcut($_.FullName).TargetPath; if($t -and -not (Test-Path -LiteralPath $t)){ @{p=$_.FullName;t=$t} } })", 120)
    try: return [{"p": x["p"], "s": 0, "m": os.path.getmtime(x["p"]), "g": 0} for x in json.loads(j)]
    except Exception: return []
def finder(b):
    root = os.path.abspath(b.get("path") or os.path.expanduser("~"))
    if not os.path.isdir(root): raise Exception("Folder not found")
    end, k = time.time() + 90, b["kind"]
    rows = dup_scan(root, float(b.get("mb", 1)), end) if k == "dup" else large_scan(root, float(b.get("mb", 200)), int(b.get("days", 0)), end) if k == "large" else empty_scan(root, end) if k == "empty" else broken_scan(root) if k == "broken" else None
    if rows is None: raise Exception("Unknown finder")
    FND["paths"] = {x["p"] for x in rows}; return rows
def finderdel(paths):
    n = 0
    for p in paths:
        if p in FND["paths"] and os.path.exists(p): trash(p); FND["paths"].discard(p); n += 1
    return f"Moved {n} item(s) to the Recycle Bin."
LA = os.environ.get("LOCALAPPDATA", r"C:\nonexistent")
CACHES = {"edge": ("Microsoft Edge cache", [LA + r"\Microsoft\Edge\User Data\*\Cache", LA + r"\Microsoft\Edge\User Data\*\Code Cache", LA + r"\Microsoft\Edge\User Data\*\GPUCache"]),
          "chrome": ("Google Chrome cache", [LA + r"\Google\Chrome\User Data\*\Cache", LA + r"\Google\Chrome\User Data\*\Code Cache", LA + r"\Google\Chrome\User Data\*\GPUCache"]),
          "firefox": ("Firefox cache", [LA + r"\Mozilla\Firefox\Profiles\*\cache2"]), "pip": ("pip cache", [LA + r"\pip\Cache"]), "npm": ("npm cache", [LA + r"\npm-cache"]),
          "nuget": ("NuGet cache", [LA + r"\NuGet\v3-cache"]), "dx": ("DirectX shader cache", [LA + r"\D3DSCache"]), "nv": ("NVIDIA shader cache", [LA + r"\NVIDIA\DXCache", LA + r"\NVIDIA\GLCache"]),
          "thumb": ("Explorer thumbnail cache", [LA + r"\Microsoft\Windows\Explorer\thumbcache_*.db"])}
def _cd(k): return [p for pat in CACHES[k][1] for p in glob.glob(pat)]
def _sz(p): return dsize(p, time.time() + 10) if os.path.isdir(p) else os.path.getsize(p)
def caches(): return [{"id": k, "n": v[0], "s": sum(_sz(p) for p in _cd(k))} for k, v in CACHES.items()]
def cachedel(ids):
    freed = 0
    for k in ids:
        if k not in CACHES: continue
        for p in _cd(k):
            try:
                z = _sz(p)
                shutil.rmtree(p, ignore_errors=True) if os.path.isdir(p) else os.remove(p); freed += z
            except OSError: pass
    return f"Freed about {freed/1e6:.0f} MB. Close the browser first for the best result."

ENVK = {"user": (1, "Environment"), "system": (0, r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment")}
def envget():
    import winreg
    out = {}
    for sc, (hv, path) in ENVK.items():
        k, vs = winreg.OpenKey(_hive(hv), path), []
        for i in range(winreg.QueryInfoKey(k)[1]):
            n, v, _t = winreg.EnumValue(k, i); d = {"n": n, "v": str(v)}
            if n.upper() == "PATH":
                seen, e = set(), []
                for p in str(v).split(";"):
                    if not p.strip(): continue
                    key = os.path.expandvars(p).rstrip("\\").lower(); e.append({"p": p, "dead": not os.path.isdir(os.path.expandvars(p)), "dup": key in seen}); seen.add(key)
                d["e"] = e
            vs.append(d)
        out[sc] = vs
    return out
def envset(scope, name, value):
    import winreg
    if scope not in ENVK or not re.match(r"^[\w()\-.]{1,100}$", name): raise Exception("Bad variable name")
    hv, path = ENVK[scope]; k = winreg.OpenKey(_hive(hv), path, 0, winreg.KEY_SET_VALUE)
    if value is None: winreg.DeleteValue(k, name)
    else: winreg.SetValueEx(k, name, 0, winreg.REG_EXPAND_SZ if "%" in value else winreg.REG_SZ, value)
    ctypes.windll.user32.SendMessageTimeoutW(0xFFFF, 0x1A, 0, "Environment", 2, 5000, None)
    return envget()

def apireq(b):
    import urllib.request, urllib.error
    m, u = b.get("method", "GET").upper(), b["url"].strip()
    if m not in ("GET", "POST", "PUT", "DELETE", "PATCH", "HEAD") or not re.match(r"^https?://", u): raise Exception("Use a method and a URL starting with http:// or https://")
    hd = {k.strip(): v.strip() for k, v in (l.split(":", 1) for l in b.get("headers", "").splitlines() if ":" in l)}
    rq = urllib.request.Request(u, (b.get("body") or "").encode() if m not in ("GET", "HEAD") else None, hd, method=m); t = time.time()
    try: r = urllib.request.urlopen(rq, timeout=20); code, h, body = r.status, dict(r.headers), r.read(200000)
    except urllib.error.HTTPError as e: code, h, body = e.code, dict(e.headers), e.read(200000)
    return f"HTTP {code}  ({(time.time() - t) * 1000:.0f} ms)\n" + "\n".join(f"{k}: {v}" for k, v in h.items()) + "\n\n" + body.decode(errors="replace")
def gitq(path, k):
    if not os.path.isdir(path) or k not in ("status", "log", "branch"): raise Exception("Pick a project folder and status, log or branch")
    return sh(["git", "-C", path] + {"status": ["status", "-sb"], "log": ["log", "--oneline", "-15"], "branch": ["branch", "-vv"]}[k], 20)
def tail(path):
    if not os.path.isfile(path): raise Exception("File not found")
    with open(path, "rb") as f:
        f.seek(0, 2); f.seek(max(0, f.tell() - 65536)); return f.read().decode(errors="replace").splitlines()[-200:]
def ollama(b):
    op, n = b.get("op", "list"), b.get("name", "")
    if op == "list": return sh("ollama list", 20)
    if not re.match(r"^[\w.\-:/]{1,100}$", n): raise Exception("Bad model name")
    return job([f"ollama pull {n}"]) if op == "pull" else sh(["ollama", "rm", n], 60)

def games():
    out = []
    try:
        import winreg
        sp = winreg.QueryValueEx(winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Valve\Steam"), "SteamPath")[0]; libs = {os.path.normpath(sp)}
        try:
            with open(os.path.join(sp, "steamapps", "libraryfolders.vdf"), encoding="utf-8", errors="replace") as h: libs |= {os.path.normpath(x.replace("\\\\", "\\")) for x in re.findall(r'"path"\s+"([^"]+)"', h.read())}
        except OSError: pass
        for l in libs:
            for f in glob.glob(os.path.join(l, "steamapps", "appmanifest_*.acf")):
                with open(f, encoding="utf-8", errors="replace") as h: t = h.read()
                g = lambda k: (re.findall(r'"' + k + r'"\s+"([^"]*)"', t) or [""])[0]
                if g("appid").isdigit(): out.append({"src": "Steam", "id": g("appid"), "n": g("name"), "s": int(g("SizeOnDisk") or 0)})
    except Exception: pass
    for f in glob.glob(os.path.join(os.environ.get("ProgramData", r"C:\ProgramData"), "Epic", "EpicGamesLauncher", "Data", "Manifests", "*.item")):
        try:
            with open(f, encoding="utf-8") as h: j = json.load(h)
            out.append({"src": "Epic", "id": j.get("AppName", ""), "n": j.get("DisplayName", ""), "s": int(j.get("InstallSize", 0))})
        except Exception: pass
    return sorted(out, key=lambda x: -x["s"])
def gamego(src, id):
    if src == "Steam" and id.isdigit(): os.startfile("steam://rungameid/" + id)
    elif src == "Epic" and re.match(r"^[\w\-.]+$", id): os.startfile(f"com.epicgames.launcher://apps/{id}?action=launch&silent=true")
    else: raise Exception("Can't launch this game")
    return "Launching..."
ST_ = {"on": False, "end": 0}
def stress(b):
    op = b["op"]
    if op == "stop": ST_["on"] = False; return {"on": False, "left": 0}
    if ST_["on"]: raise Exception("A stress test is already running")
    secs = max(5, min(300, int(b.get("secs", 30)))); ST_.update(on=True, end=time.time() + secs)
    if op == "cpu":
        def w():
            buf = os.urandom(1 << 20)
            while ST_["on"] and time.time() < ST_["end"]: hashlib.sha256(buf).digest()
        for _ in range(psutil.cpu_count() or 2): threading.Thread(target=w, daemon=True).start()
    elif op == "ram":
        mb = max(64, min(int(b.get("mb", 1024)), int(psutil.virtual_memory().available / 2**20 * 0.6)))
        def w():
            blocks = []
            for _ in range(mb // 64):
                if not ST_["on"]: break
                blocks.append(bytearray(b"\xaa" * (64 << 20)))
            while ST_["on"] and time.time() < ST_["end"]: time.sleep(.5)
            blocks.clear()
        threading.Thread(target=w, daemon=True).start()
    else: ST_["on"] = False; raise Exception("Unknown test")
    def guard():
        while ST_["on"] and time.time() < ST_["end"]:
            time.sleep(2)
            if gpu().get("temp", 0) >= 90: ST_["on"] = False; tell("Stress test stopped: the GPU reached 90 C")
        ST_["on"] = False
    threading.Thread(target=guard, daemon=True).start()
    return {"on": True, "left": secs}

# ---- v10: Vision (local AI): assistant, files, screen, report, hand shortcuts ----
def _ollama_chat(model, messages, json_mode=False, timeout=300):
    import urllib.request
    body = {"model": model, "messages": messages, "stream": False}
    if json_mode: body["format"] = "json"
    rq = urllib.request.Request("http://127.0.0.1:11434/api/chat", json.dumps(body).encode(), {"Content-Type": "application/json"})
    try: return json.loads(urllib.request.urlopen(rq, timeout=timeout).read())["message"]["content"]
    except Exception as e: raise Exception(f"Can't reach Ollama, or the model failed ({e}). Install Ollama from ollama.com and run: ollama pull {model}")

def _job_wait(k):
    job([MAINT[k]]); t = time.time()
    while JOB["run"] and time.time() - t < 120: time.sleep(1)
    return "\n".join(JOB["log"].strip().splitlines()[-4:]) or "Done"
def diag_system():
    s_ = stats(); top = sorted(procs(), key=lambda x: -x[3])[:8]
    return (f"CPU {s_['cpu']}% ({s_['cores']} cores), memory {s_['mem']}% ({s_['memu']/2**30:.1f} of {s_['memt']/2**30:.1f} GB), system drive {s_['disk']}% full\nTop apps by memory:\n"
            + "\n".join(f"  {n} (pid {p}) {m/2**20:.0f} MB" for p, n, c, m in top))
def diag_disk():
    o = []
    for p in psutil.disk_partitions():
        try: u = psutil.disk_usage(p.mountpoint); o.append(f"{p.device} {u.percent}% used, {u.free/2**30:.0f} GB free of {u.total/2**30:.0f} GB")
        except Exception: pass
    return "\n".join(o)
def diag_network():
    return netq() + "\nDNS servers:\n" + (ps("Get-DnsClientServerAddress -AddressFamily IPv4 | ?{$_.ServerAddresses} | %{$_.InterfaceAlias+': '+($_.ServerAddresses -join ', ')}").strip() or "unknown")
def _set_high():
    hi = next((x for x in plans() if re.search("high|ultimate", x[1], re.I)), None)
    if not hi: raise Exception("No High performance power plan exists yet (add the Ultimate plan in Power & Game Mode)")
    setplan(hi[0]); return "Switched to " + hi[1]
def _end(arg):
    p = psutil.Process(int(arg)); nm = p.name()
    if nm.lower() in PROT or p.pid == os.getpid(): raise Exception("That process is protected")
    p.kill(); return "Ended " + nm
def _trim_txt():
    r = trim(); return f"Trimmed {r['n']} processes, {r['freed']/2**20:.0f} MB more RAM available"
VACT = {"diag_system": ("Check CPU, memory and the biggest apps", "diag", lambda a: diag_system()),
        "diag_network": ("Test network quality and DNS", "diag", lambda a: diag_network()),
        "diag_disk": ("Check free disk space", "diag", lambda a: diag_disk()),
        "diag_startup": ("List apps that start with Windows", "diag", lambda a: "\n".join(f"{x['n']} ({'on' if x['on'] else 'off'})" for x in startup()) or "none found"),
        "diag_errors": ("Read recent errors from the event log", "diag", lambda a: tool("events")),
        "diag_gpu": ("Check GPU temperature and load", "diag", lambda a: json.dumps(gpu())),
        "diag_security": ("Run the security checklist", "diag", lambda a: "\n".join(f"{'OK ' if x['ok'] else 'n/a' if x['ok'] is None else 'BAD'} {x['n']}" for x in seccheck())),
        "fix_dns": ("Flush the DNS cache", "fix", lambda a: _job_wait("dns")),
        "fix_winsock": ("Reset Winsock (a restart is needed after)", "fix", lambda a: _job_wait("winsock")),
        "fix_explorer": ("Restart Windows Explorer", "fix", lambda a: _job_wait("explorer")),
        "fix_trim": ("Release memory held by apps", "fix", lambda a: _trim_txt()),
        "fix_temp": ("Delete temp files", "fix", lambda a: rep("tempclean")),
        "fix_restore": ("Create a restore point", "fix", lambda a: _job_wait("restore")),
        "fix_highperf": ("Switch to the High performance power plan", "fix", lambda a: _set_high()),
        "fix_end": ("End a process", "fix", lambda a: _end(a))}
VPROMPT = """You are Vision, the assistant inside a Windows toolbox. The user states a goal. Make a SHORT plan (at most 5 steps) using ONLY these actions:
{catalog}
Rules: run read-only diagnostics before fixes. Never invent actions. Use open_tool when a toolbox tool would help (arg = one of these tool keys: {tools}). fix_end needs arg = a process id taken from earlier results.
Reply ONLY with JSON like {"say": "one or two plain sentences", "steps": [{"action": "diag_system", "arg": "", "why": "short reason"}]}. If nothing fits, return an empty steps list and explain in "say"."""
def vplan(b):
    goal = b["goal"].strip()[:500]
    if not goal: raise Exception("Describe what you want first")
    cat = "\n".join(f"- {k}: {v[0]}" for k, v in VACT.items()) + "\n- open_tool: open a toolbox tool"
    res = "\n".join(f"[{r['label']}]\n{str(r['out'])[:1200]}" for r in b.get("results", [])[-4:])
    msgs = [{"role": "system", "content": VPROMPT.replace("{catalog}", cat).replace("{tools}", b.get("tools", "")[:1500])},
            {"role": "user", "content": f"Goal: {goal}\nThis PC right now: {diag_system().split(chr(10) + 'Top')[0]}\n" + (f"Results so far:\n{res}\n" if res else "")}]
    try: j = json.loads(_ollama_chat(b.get("model") or "llama3.2:3b", msgs, json_mode=True))
    except json.JSONDecodeError: raise Exception("Vision's answer wasn't a usable plan. Try rewording it, or use a larger model.")
    steps = []
    for st in (j.get("steps") or [])[:5]:
        a, arg, why = str(st.get("action", "")), str(st.get("arg", ""))[:60], str(st.get("why", ""))[:200]
        if a in VACT:
            label, kind, _fn = VACT[a]
            if a == "fix_end":
                try:
                    pr = psutil.Process(int(arg)); nm = pr.name()
                    if nm.lower() in PROT or pr.pid == os.getpid(): continue
                    label = f"End process {nm} (pid {arg})"
                except Exception: continue
            steps.append({"a": a, "arg": arg, "why": why, "label": label, "kind": kind})
        elif a == "open_tool" and re.match(r"^[a-z]{2}$", arg): steps.append({"a": a, "arg": arg, "why": why, "label": "Open a tool: " + arg, "kind": "nav"})
    return {"say": str(j.get("say", ""))[:600], "steps": steps}
def vrun(a, arg):
    if a not in VACT: raise Exception("Unknown action")
    label, kind, fn = VACT[a]
    if kind == "fix" and LITE: raise Exception("Fix actions are turned off in the Lite edition")
    out = fn(arg)
    if kind == "fix": hist_add("Vision action: " + label, arg)
    return out if isinstance(out, str) else json.dumps(out)

TXT_EXT = {".txt", ".md", ".log", ".csv", ".json", ".py", ".js", ".ini", ".cfg", ".yaml", ".yml", ".xml", ".html", ".htm", ".bat", ".ps1", ".sql", ".conf", ".toml"}
def vdoc(b):
    path, q = b["path"].strip().strip('"'), b["q"].strip()
    if not q or not os.path.exists(path): raise Exception("Enter a question and an existing file or folder")
    files = [path] if os.path.isfile(path) else [os.path.join(r, f) for r, _, fs in os.walk(path) for f in fs if os.path.splitext(f)[1].lower() in TXT_EXT][:300]
    chunks = []
    for f in files:
        try:
            if os.path.getsize(f) > 3e6: continue
            with open(f, encoding="utf-8", errors="replace") as h: t = h.read()
        except OSError: continue
        chunks += [(f, t[max(0, i - 200): i + 1400]) for i in range(0, max(1, len(t)), 1200)]
    if not chunks: raise Exception("No readable text files found there")
    toks, df = [re.findall(r"\w{3,}", c.lower()) for _, c in chunks], {}
    for ts in toks:
        for w in set(ts): df[w] = df.get(w, 0) + 1
    qw, N = set(re.findall(r"\w{3,}", q.lower())), len(chunks)
    sc = [sum(math.log(1 + N / df[w]) for w in set(ts) if w in qw) for ts in toks]
    top = [i for i in sorted(range(N), key=lambda i: -sc[i])[:4] if sc[i] > 0]
    if not top: return {"answer": "I couldn't find anything related to that in those files.", "sources": []}
    ctx = "\n\n".join(f"[{os.path.basename(chunks[i][0])}]\n{chunks[i][1]}" for i in top)
    ans = _ollama_chat(b.get("model") or "llama3.2:3b", [{"role": "system", "content": "Answer the question using ONLY the excerpts. If they do not contain the answer, say so. Mention the file names you used."}, {"role": "user", "content": f"Excerpts:\n{ctx}\n\nQuestion: {q}"}])
    return {"answer": ans, "sources": sorted({os.path.basename(chunks[i][0]) for i in top})}

SHOTPS = r"""Add-Type -AssemblyName System.Windows.Forms,System.Drawing;$v=[System.Windows.Forms.SystemInformation]::VirtualScreen;$b=New-Object System.Drawing.Bitmap($v.Width,$v.Height);$g=[System.Drawing.Graphics]::FromImage($b);$g.CopyFromScreen($v.Left,$v.Top,0,0,$b.Size);$w=[Math]::Min(1280,$v.Width);$h=[int]($v.Height*$w/$v.Width);$r=New-Object System.Drawing.Bitmap($w,$h);$g2=[System.Drawing.Graphics]::FromImage($r);$g2.DrawImage($b,0,0,$w,$h);$r.Save('%OUT%',[System.Drawing.Imaging.ImageFormat]::Png)"""
def screenshot():
    f = os.path.join(os.environ.get("TEMP", "."), "toolbox_shot.png")
    ps(SHOTPS.replace("%OUT%", f.replace("'", "''")), 30)
    if not os.path.exists(f): raise Exception("Couldn't capture the screen")
    with open(f, "rb") as h: data = h.read()
    os.remove(f); return base64.b64encode(data).decode()
def vshot(b):
    path = b.get("path", "").strip().strip('"')
    if path:
        if os.path.splitext(path)[1].lower() not in (".png", ".jpg", ".jpeg", ".bmp", ".gif", ".webp") or not os.path.isfile(path) or os.path.getsize(path) > 15e6: raise Exception("Pick a PNG or JPG image under 15 MB")
        with open(path, "rb") as h: img = base64.b64encode(h.read()).decode()
    else: img = screenshot()
    ans = _ollama_chat(b.get("model") or "moondream", [{"role": "user", "content": b.get("q") or "Describe what is on this screen and point out anything that looks wrong.", "images": [img]}], timeout=600)
    return {"answer": ans, "img": img}

def vreport(send=False, model=None):
    now = time.time(); h = dbq("select avg(cpu),avg(ram),max(cpu),max(ram),avg(lat),avg(loss),max(gpu),count(*) from h where t>?", (now - 86400,))[0]; f = lambda v, d=0: round(v or 0, d)
    since = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(now - 86400))
    changes = [f"{r['t']} {r['a']}: {r['d']}" for r in hist_all() if r["t"] >= since and not r["a"].startswith("Scheduled")][-8:]
    facts = (f"Last 24 hours ({h[7]} samples): CPU average {f(h[0])}% (peak {f(h[2])}%), memory average {f(h[1])}% (peak {f(h[3])}%), network latency {f(h[4])} ms, packet loss {f(h[5], 1)}%, hottest GPU {f(h[6])} C.\n"
             f"Right now: {diag_system()}\nApp crashes seen: {len(CR['list'])}" + ("".join("\n  - " + e["m"][:100] for e in CR["list"][:3])) + "\nChanges made by the toolbox:\n" + ("\n".join("  " + c for c in changes) or "  none"))
    try: txt = _ollama_chat(model or "llama3.2:3b", [{"role": "system", "content": "You write a short, friendly daily PC health report for a non-expert. At most 6 lines. Start with a one-line verdict. Mention anything worth attention. Use only the facts you are given."}, {"role": "user", "content": facts}], timeout=180)
    except Exception: txt = "(Vision wasn't available, so these are the raw facts.)\n" + facts
    if send: tell("Daily PC report\n" + txt)
    return txt
SCH_TASKS["vreport"] = ("Vision daily health report (to Discord)", lambda: vreport(True))

HANDF = os.path.join(os.path.expanduser("~"), ".toolbox_hand.json")
HEV, HLAST = {"seq": 0, "go": None}, {}
def hand_key():
    s_ = settings(); k = s_.get("handkey")
    if not k: k = secrets.token_urlsafe(24); sset({"handkey": k})
    with open(HANDF, "w", encoding="utf-8") as h: json.dump({"port": PORT, "key": k}, h)
    return k
def _vk(code):
    ctypes.windll.user32.keybd_event(code, 0, 0, 0); ctypes.windll.user32.keybd_event(code, 0, 2, 0); return "Sent"
def _hand_go(k): HEV["seq"] += 1; HEV["go"] = k; return "Opened " + k
def hand_game():
    p = plans(); cur = next((x for x in p if x[2]), None); hi = next((x for x in p if re.search("high|ultimate", x[1], re.I)), None); bal = next((x for x in p if "balanced" in x[1].lower()), None)
    if cur and hi and cur[0] == hi[0] and bal: setplan(bal[0]); return "Balanced power plan"
    if hi: setplan(hi[0]); return "High performance power plan"
    raise Exception("No High performance plan found")
HAND_ACTIONS = {"trim": ("Release memory (Trim RAM)", lambda: _trim_txt()), "dns": ("Flush DNS cache", lambda: _job_wait("dns")), "gamemode": ("Toggle game mode (power plan)", hand_game),
                "mute": ("Mute / unmute volume", lambda: _vk(0xAD)), "volup": ("Volume up", lambda: _vk(0xAF)), "voldown": ("Volume down", lambda: _vk(0xAE)),
                "playpause": ("Play / pause media", lambda: _vk(0xB3)), "nexttrack": ("Next track", lambda: _vk(0xB0)), "prevtrack": ("Previous track", lambda: _vk(0xB1)),
                "lock": ("Lock the PC", lambda: (ctypes.windll.user32.LockWorkStation(), "Locked")[1])}
def hand_run(act):
    if act.startswith("open:"):
        if not re.match(r"^[a-z]{2}$", act[5:]): raise Exception("Bad tool")
        return _hand_go(act[5:])
    if act not in HAND_ACTIONS: raise Exception("Unknown action")
    out = str(HAND_ACTIONS[act][1]())[:200]; hist_add("Hand shortcut: " + HAND_ACTIONS[act][0], act); return out
def hand_trigger(host, key, b):
    import hmac
    if host.split(":")[0] not in ("127.0.0.1", "localhost"): raise Exception("forbidden")
    s_ = settings()
    if not hmac.compare_digest(str(key or ""), str(s_.get("handkey") or "\0")): raise Exception("bad key")
    if s_.get("pwhash") and not LK["ok"]: raise Exception("locked")
    sign = str(b.get("sign", ""))[:40]; act = (s_.get("hand") or {}).get(sign)
    if not act: return {"ok": False, "msg": f"No shortcut is mapped to '{sign}'"}
    if time.time() - HLAST.get(sign, 0) < 0.6: return {"ok": True, "msg": "ignored (too fast)"}
    HLAST[sign] = time.time()
    try: return {"ok": True, "msg": hand_run(act)}
    except Exception as e: return {"ok": False, "msg": str(e)}
def handcfg(b):
    if b and "mapping" in b:
        m = {str(k)[:40]: v for k, v in b["mapping"].items() if k and (v in HAND_ACTIONS or re.match(r"^open:[a-z]{2}$", str(v)))}
        sset({"hand": m})
    hand_key()
    return {"file": HANDF, "mapping": settings().get("hand") or {}, "actions": {k: v[0] for k, v in HAND_ACTIONS.items()}}

# ---- v11: security suite ----
_WIN = {"w": None, "m": False, "native": True}
class WinApi:
    def minimize(self): _WIN["w"].minimize()
    def maximize(self):
        _WIN["m"] = not _WIN["m"]
        _WIN["w"].maximize() if _WIN["m"] else _WIN["w"].restore()
        return _WIN["m"]
    def fullscreen(self): _WIN["w"].toggle_fullscreen(); return True
    def pin(self, on): _WIN["w"].on_top = bool(on); return bool(on)
    def close(self): _WIN["w"].destroy()

SYSROOT = os.environ.get("SystemRoot", r"C:\Windows")
SYS32 = ntpath.normpath(ntpath.join(SYSROOT, "System32")).lower()
EXPECT = {"svchost.exe": (SYS32, "services.exe"), "lsass.exe": (SYS32, "wininit.exe"), "csrss.exe": (SYS32, None), "winlogon.exe": (SYS32, None), "services.exe": (SYS32, "wininit.exe"),
          "smss.exe": (SYS32, None), "wininit.exe": (SYS32, None), "taskhostw.exe": (SYS32, "svchost.exe"), "spoolsv.exe": (SYS32, "services.exe"), "dwm.exe": (SYS32, None),
          "explorer.exe": (ntpath.normpath(SYSROOT).lower(), None), "fontdrvhost.exe": (SYS32, None), "sihost.exe": (SYS32, "svchost.exe"), "runtimebroker.exe": (SYS32, "svchost.exe")}
SINGLE = {"lsass.exe", "services.exe", "wininit.exe"}
def fakeprocs():
    out, cnt = [], {}
    for p in psutil.process_iter(["pid", "name", "exe", "ppid"]):
        i = p.info; n = (i["name"] or "").lower(); exe = (i["exe"] or "").lower()
        if n in EXPECT:
            d, par = EXPECT[n]; cnt[n] = cnt.get(n, 0) + 1
            if exe and ntpath.dirname(ntpath.normpath(exe)) != d: out.append(f"RUNNING FROM THE WRONG FOLDER: {n} (pid {i['pid']}) at {i['exe']}")
            if par:
                try: pn = psutil.Process(i["ppid"]).name().lower()
                except Exception: pn = ""
                if pn and pn != par: out.append(f"UNEXPECTED PARENT: {n} (pid {i['pid']}) was started by {pn}, normally {par}")
        elif n.endswith(".exe") and any(difflib.SequenceMatcher(None, n, k).ratio() >= 0.88 for k in EXPECT): out.append(f"LOOKALIKE NAME: {n} (pid {i['pid']}) at {i['exe']}")
    out += [f"TOO MANY COPIES: {n} runs {c} times (should be 1)" for n, c in cnt.items() if n in SINGLE and c > 1]
    return out or ["No fake system processes found."]

WRITABLE = re.compile(r"\\(users|programdata|temp|appdata|downloads|public)\\", re.I)
KNOWN = re.compile(r"\\(Google\\(Update|Chrome)|Microsoft\\(OneDrive|Teams|EdgeUpdate|Edge)|Mozilla|Dropbox|Zoom|Discord|Spotify|Steam|NVIDIA|Adobe|Logitech|Razer)", re.I)
def hunt():
    import winreg
    out = []
    w = ps("Get-WmiObject -Namespace root\\subscription -Class __EventFilter -ErrorAction SilentlyContinue | %{ 'filter ' + $_.Name }; Get-WmiObject -Namespace root\\subscription -Class CommandLineEventConsumer -ErrorAction SilentlyContinue | %{ 'command consumer ' + $_.Name + ' -> ' + $_.CommandLineTemplate }; Get-WmiObject -Namespace root\\subscription -Class ActiveScriptEventConsumer -ErrorAction SilentlyContinue | %{ 'script consumer ' + $_.Name }", 60).strip()
    out += ["WMI subscription (a persistence trick): " + l for l in w.splitlines() if l.strip()]
    try:
        k = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options")
        for i in range(winreg.QueryInfoKey(k)[0]):
            sub = winreg.EnumKey(k, i); d = rv(winreg.OpenKey(k, sub), "Debugger")
            if d: out.append(f"IFEO debugger hijack: {sub} is replaced by {d}")
    except OSError: pass
    try:
        k = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows"); a = rv(k, "AppInit_DLLs")
        if a and rv(k, "LoadAppInit_DLLs") == 1: out.append("AppInit_DLLs is injecting: " + str(a))
        k = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon")
        shl, ui = str(rv(k, "Shell") or ""), str(rv(k, "Userinit") or "")
        if shl.lower() != "explorer.exe": out.append("Winlogon Shell is not explorer.exe: " + shl)
        if ui.lower().rstrip(",") != SYS32 + "\\userinit.exe": out.append("Winlogon Userinit is unusual: " + ui)
    except OSError: pass
    for s_ in psutil.win_service_iter():
        try: bp = s_.binpath() or ""
        except Exception: continue
        if WRITABLE.search(bp) and not KNOWN.search(bp): out.append(f"Service runs from a user-writable folder: {s_.name()} -> {bp}")
    for l in ps("Get-ScheduledTask | %{ $n=$_.TaskName; foreach($a in $_.Actions){ if($a.Execute){ $n + ' | ' + $a.Execute + ' ' + $a.Arguments } } }", 90).splitlines():
        if (WRITABLE.search(l) and not KNOWN.search(l)) or re.search(r"powershell.*(-enc|-w(indowstyle)? hidden|bypass)|mshta|regsvr32.*http|certutil.*-urlcache|bitsadmin", l, re.I): out.append("Scheduled task: " + l.strip())
    for x in startup():
        if WRITABLE.search(x["c"]) and not KNOWN.search(x["c"]): out.append(f"Startup item in a user-writable folder: {x['n']} -> {x['c']}")
    return out or ["Nothing suspicious found in the usual hiding places. (Known software vendors are skipped.)"]

PW_ = {"on": False, "base": None, "new": []}
def pw_loop():
    while PW_["on"]:
        try:
            now = persist_snapshot()
            if PW_["base"] is not None:
                for k in ("services", "tasks", "startup"):
                    for x in sorted(set(now[k]) - set(PW_["base"][k])):
                        msg = f"New {'startup item' if k == 'startup' else k[:-1]}: {x}"; PW_["new"].append({"t": time.strftime("%H:%M"), "m": msg}); tell(msg)
            PW_["base"] = now
        except Exception: pass
        for _ in range(120):
            if not PW_["on"]: break
            time.sleep(1)
def pwset(b):
    if b["op"] == "on" and not PW_["on"]: PW_.update(on=True, base=None); threading.Thread(target=pw_loop, daemon=True).start()
    elif b["op"] == "off": PW_["on"] = False
    elif b["op"] == "clear": PW_["new"] = []
    return {"on": PW_["on"], "new": PW_["new"][-50:]}

def entropy(data):
    if not data: return 0.0
    c = [0] * 256
    for x in data: c[x] += 1
    n = len(data); return -sum(v / n * math.log2(v / n) for v in c if v)
def vt_lookup(sha, key):
    import urllib.request, urllib.error
    rq = urllib.request.Request("https://www.virustotal.com/api/v3/files/" + sha, headers={"x-apikey": key, "User-Agent": "toolbox"})
    try:
        j = json.loads(urllib.request.urlopen(rq, timeout=15).read())["data"]["attributes"]["last_analysis_stats"]
        return f"{j.get('malicious', 0)} malicious, {j.get('suspicious', 0)} suspicious, {j.get('harmless', 0)} harmless, {j.get('undetected', 0)} undetected"
    except urllib.error.HTTPError as e: return "not in the VirusTotal database yet" if e.code == 404 else f"lookup failed (HTTP {e.code})"
    except Exception as e: return "lookup failed: " + str(e)
def checkfile(path, vtkey=None):
    path = path.strip().strip('"')
    if not os.path.isfile(path): raise Exception("File not found")
    h = hashes(path)
    with open(path, "rb") as f: head = f.read(2 << 20)
    q = path.replace("'", "''")
    lines = [f"File: {path}", f"Size: {os.path.getsize(path):,} bytes", f"SHA-256: {h['sha256']}", f"MD5: {h['md5']}", f"Entropy (first 2 MB): {entropy(head):.2f}  (above about 7.2 often means packed or encrypted)",
             "Signature: " + (ps("$s=Get-AuthenticodeSignature -LiteralPath '" + q + "'; $s.Status.ToString() + ' | ' + $s.SignerCertificate.Subject", 30).strip() or "unknown")]
    mw = ps("Get-Content -LiteralPath '" + q + "' -Stream Zone.Identifier -ErrorAction SilentlyContinue", 15).strip()
    lines.append("Downloaded from the internet (Mark of the Web): " + (("yes - " + mw.replace("\n", " ")[:160]) if "ZoneId" in mw else "no mark found"))
    ext = os.path.splitext(path)[1].lower()
    if head[:2] == b"MZ" and ext not in (".exe", ".dll", ".scr", ".sys", ".ocx", ".cpl", ".drv", ".efi"): lines.append(f"WARNING: this is a Windows program, but its extension is '{ext}' (a common disguise)")
    if re.search(r"\.(pdf|docx?|xlsx?|jpe?g|png|txt|zip)\.(exe|scr|bat|cmd|js|vbs|ps1|lnk)$", path, re.I): lines.append("WARNING: double extension (looks like a document but runs as a program)")
    lines.append("VirusTotal: " + (vt_lookup(h["sha256"], vtkey) if vtkey else "add a free API key in Settings to look this file up (only its hash is sent)"))
    return "\n".join(lines)
QD = os.path.join(os.path.expanduser("~"), ".toolbox_quarantine")
def quar(b):
    os.makedirs(QD, exist_ok=True); meta = os.path.join(QD, "index.json")
    try:
        with open(meta, encoding="utf-8") as h: idx = json.load(h)
    except Exception: idx = []
    op = b.get("op", "list")
    if op == "add":
        p = os.path.abspath(b["path"].strip().strip('"'))
        if not os.path.isfile(p): raise Exception("File not found")
        if p.lower().startswith(SYSROOT.lower()): raise Exception("Won't quarantine files inside the Windows folder")
        dest = os.path.join(QD, secrets.token_hex(6) + ".quar"); shutil.move(p, dest)
        idx.append({"id": os.path.basename(dest), "orig": p, "t": time.strftime("%Y-%m-%d %H:%M"), "sha": hashes(dest)["sha256"]})
    elif op in ("restore", "delete"):
        e = next((x for x in idx if x["id"] == b["id"]), None)
        if not e: raise Exception("That item isn't in quarantine")
        f = os.path.join(QD, e["id"])
        if op == "restore": os.makedirs(os.path.dirname(e["orig"]), exist_ok=True); shutil.move(f, e["orig"])
        else: os.remove(f)
        idx.remove(e)
    with open(meta, "w", encoding="utf-8") as h: json.dump(idx, h)
    return idx
def shred(path):
    p = os.path.abspath(path.strip().strip('"'))
    if not os.path.isfile(p) or p.lower().startswith(SYSROOT.lower()): raise Exception("Pick a file outside the Windows folder")
    n = os.path.getsize(p)
    with open(p, "r+b") as f:
        for _ in range(3):
            f.seek(0); left = n
            while left > 0: c = min(left, 1 << 20); f.write(os.urandom(c)); left -= c
            f.flush(); os.fsync(f.fileno())
        f.truncate(0)
    nn = os.path.join(os.path.dirname(p), secrets.token_hex(8)); os.rename(p, nn); os.remove(nn)
    return "Overwritten 3 times and deleted. On an SSD, old copies can survive in wear-levelled cells; full-disk encryption is the real protection."
def sandbox(path):
    from xml.sax.saxutils import escape
    p = os.path.abspath(path.strip().strip('"'))
    if not os.path.exists(p): raise Exception("Path not found")
    if not os.path.exists(os.path.join(SYSROOT, "System32", "WindowsSandbox.exe")): raise Exception("Windows Sandbox isn't installed. It needs Windows Pro or Enterprise: turn on the 'Windows Sandbox' feature.")
    folder = p if os.path.isdir(p) else os.path.dirname(p)
    f = os.path.join(os.environ.get("TEMP", "."), "toolbox.wsb")
    with open(f, "w", encoding="utf-8") as h: h.write(f"<Configuration><Networking>Disable</Networking><MappedFolders><MappedFolder><HostFolder>{escape(folder)}</HostFolder><ReadOnly>true</ReadOnly></MappedFolder></MappedFolders></Configuration>")
    os.startfile(f); return "Opening Windows Sandbox with networking off. The folder is read-only inside it."
RISKY_EXT = {".exe", ".msi", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".jse", ".wsf", ".scr", ".jar", ".lnk", ".iso", ".dll", ".hta", ".docm", ".xlsm"}
def dlscan():
    d = os.path.join(os.path.expanduser("~"), "Downloads")
    files = [os.path.join(d, f) for f in os.listdir(d) if os.path.splitext(f)[1].lower() in RISKY_EXT][:60] if os.path.isdir(d) else []
    if not files: return []
    arr = ",".join("'" + f.replace("'", "''") + "'" for f in files)
    try: return json.loads(ps(f"ConvertTo-Json -InputObject @(foreach($f in @({arr})){{ $s=Get-AuthenticodeSignature -LiteralPath $f; @{{p=$f;s=$s.Status.ToString();by=[string]$s.SignerCertificate.Subject;web=[bool](Get-Content -LiteralPath $f -Stream Zone.Identifier -ErrorAction SilentlyContinue)}} }})", 120))
    except Exception: return []
BROAD = {"<all_urls>", "webRequest", "webRequestBlocking", "cookies", "history", "tabs", "nativeMessaging", "debugger", "clipboardRead", "management", "proxy", "downloads", "browsingData", "*://*/*", "http://*/*", "https://*/*"}
def extaudit():
    out = []
    for br, base in (("Chrome", LA + r"\Google\Chrome\User Data"), ("Edge", LA + r"\Microsoft\Edge\User Data")):
        for m in glob.glob(base + r"\*\Extensions\*\*\manifest.json"):
            try:
                with open(m, encoding="utf-8-sig") as h: j = json.load(h)
            except Exception: continue
            perms = [x for x in (j.get("permissions") or []) + (j.get("host_permissions") or []) if isinstance(x, str)]; broad = sorted({x for x in perms if x in BROAD})
            out.append({"b": br, "n": str(j.get("name", "?")), "v": str(j.get("version", "")), "id": m.split("\\Extensions\\")[1].split("\\")[0], "p": broad, "risk": len(broad)})
    return sorted(out, key=lambda x: -x["risk"])
CRIT = re.compile(r"chrome|edge|firefox|java|adobe|acrobat|reader|7-zip|winrar|vlc|zoom|teams|discord|python|node|git|openssl|putty|filezilla|office|libreoffice|notepad\+\+", re.I)
def parse_winget(t):
    hi = next((i for i, l in enumerate(t) if l.startswith("Name") and "Id" in l), None)
    if hi is None: return {"rows": [], "raw": "\n".join(t[-4:])}
    h = t[hi]; cols = [h.index(x) for x in ("Name", "Id", "Version", "Available") if x in h]; rows = []
    if len(cols) == 4:
        for l in t[hi + 2:]:
            if not l.strip() or re.match(r"^\d+ upgrades? available", l.strip()): break
            av = l[cols[3]:].split()
            rows.append({"n": l[cols[0]:cols[1]].strip(), "id": l[cols[1]:cols[2]].strip(), "v": l[cols[2]:cols[3]].strip(), "a": av[0] if av else "", "crit": bool(CRIT.search(l[cols[0]:cols[2]]))})
    return {"rows": sorted(rows, key=lambda r: not r["crit"]), "raw": ""}
def outdated(): return parse_winget(sh("winget upgrade --accept-source-agreements", 120).splitlines())
def recent_files():
    out, home = [], os.path.expanduser("~")
    for d in ("Downloads", "Desktop", "Documents"):
        for r, ds, fs in os.walk(os.path.join(home, d)):
            for f in fs:
                p = os.path.join(r, f)
                try: out.append((os.path.getmtime(p), p, os.path.getsize(p)))
                except OSError: pass
            if len(out) > 20000: break
    return [{"m": m, "p": p, "s": z} for m, p, z in sorted(out, reverse=True)[:150]]

SECEXTRA = r"""function RV($p,$n){(Get-ItemProperty -Path $p -ErrorAction SilentlyContinue).$n}
A 'hvci' 'Memory integrity (core isolation)' ((RV 'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity' 'Enabled') -eq 1) ''
A 'lsa' 'LSA protection (credential theft defence)' (@(1,2) -contains (RV 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'RunAsPPL')) ''
$l=RV 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'LmCompatibilityLevel';A 'ntlm' 'Old NTLMv1 and LM logins refused' (($l -eq $null) -or ($l -ge 3)) ''
A 'llmnr' 'LLMNR name spoofing disabled' ((RV 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' 'EnableMulticast') -eq 0) ''
A 'psblock' 'PowerShell script logging on' ((RV 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' 'EnableScriptBlockLogging') -eq 1) ''
A 'autorun' 'AutoRun off for all drives' ((RV 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoDriveTypeAutoRun') -eq 255) ''
$sc=RV 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer' 'SmartScreenEnabled';A 'smartscreen' 'SmartScreen app check on' ($sc -ne 'Off') ''
try{$p=Get-MpPreference -ErrorAction Stop;A 'cfa' 'Controlled Folder Access (ransomware shield)' ($p.EnableControlledFolderAccess -eq 1) '';A 'pua' 'Blocks potentially unwanted apps' ($p.PUAProtection -eq 1) '';A 'cloud' 'Cloud-delivered protection' ($p.MAPSReporting -gt 0) '';A 'asr' 'Attack Surface Reduction rules' (@($p.AttackSurfaceReductionRules_Ids).Count -ge 5) ''}catch{}
try{A 'tamper' 'Defender tamper protection' ([bool](Get-MpComputerStatus -ErrorAction Stop).IsTamperProtected) ''}catch{}
try{A 'smbsign' 'SMB signing required' ([bool](Get-SmbServerConfiguration).RequireSecuritySignature) ''}catch{}
try{$n=@(Get-LocalGroupMember -Group Administrators -ErrorAction Stop).Count;A 'admins' 'Few administrator accounts' ($n -le 2) ("$n account(s)")}catch{}
$ub=RV 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'ConsentPromptBehaviorAdmin';A 'uacl' 'UAC asks before admin actions' (@(2,5) -contains $ub) ''"""
SECPS = SECPS.replace("ConvertTo-Json -InputObject @($o)", SECEXTRA + "\nConvertTo-Json -InputObject @($o)")
ASR = "BE9BA2D9-53EA-4CDC-84E5-9B1EEEE46550,D4F940AB-401B-4EFC-AADC-AD5F3C50688A,9E6C4E1F-7D60-472F-BA1A-A39EF669E4B2,3B576869-A4EC-4529-8536-B80A7769E899,D3E037E1-3EB8-44C8-A917-57927947596D,5BEB7EFE-FD9A-4556-801D-275E5FFC04CC"
SECFIX.update({"cfa": "Set-MpPreference -EnableControlledFolderAccess Enabled", "pua": "Set-MpPreference -PUAProtection Enabled", "cloud": "Set-MpPreference -MAPSReporting Advanced",
               "smbsign": "Set-SmbServerConfiguration -RequireSecuritySignature $true -Force", "asr": f"Add-MpPreference -AttackSurfaceReductionRules_Ids {ASR} -AttackSurfaceReductionRules_Actions " + ",".join(["Enabled"] * 6)})
HREG = {"hvci": ("HKLM", r"SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity", "Enabled", 1), "lsa": ("HKLM", r"SYSTEM\CurrentControlSet\Control\Lsa", "RunAsPPL", 1),
        "ntlm": ("HKLM", r"SYSTEM\CurrentControlSet\Control\Lsa", "LmCompatibilityLevel", 5), "llmnr": ("HKLM", r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient", "EnableMulticast", 0),
        "psblock": ("HKLM", r"SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging", "EnableScriptBlockLogging", 1), "autorun": ("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer", "NoDriveTypeAutoRun", 255),
        "rdp": ("HKLM", r"SYSTEM\CurrentControlSet\Control\Terminal Server", "fDenyTSConnections", 1), "uac": ("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "EnableLUA", 1)}
HWARN = {"hvci": "Needs compatible hardware; some old drivers stop working. Restart required.", "lsa": "Can stop old security software or drivers from loading. Restart required.", "cfa": "May block some apps from saving to Documents or Pictures until you allow them.",
         "asr": "May block some Office macros or scripts you rely on.", "ntlm": "Old devices (NAS, printers) that only speak NTLMv1 will stop connecting.", "uac": "Restart required.", "llmnr": "Rarely used, but old local-name lookups can change.", "rdp": "Turns off Remote Desktop to this PC."}
def regfix(i):
    import winreg
    _h, path, name, val = HREG[i]
    k = winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, path, 0, winreg.KEY_SET_VALUE | winreg.KEY_QUERY_VALUE)
    try: old = winreg.QueryValueEx(k, name)[0]
    except OSError: old = None
    winreg.SetValueEx(k, name, 0, winreg.REG_DWORD, val); return {"k": "regfix", "id": i, "old": old}
def regundo(u):
    import winreg
    _h, path, name, _v = HREG[u["id"]]
    k = winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, path, 0, winreg.KEY_SET_VALUE)
    if u["old"] is None:
        try: winreg.DeleteValue(k, name)
        except OSError: pass
    else: winreg.SetValueEx(k, name, 0, winreg.REG_DWORD, u["old"])
def seccheck():
    try: j = json.loads(ps(SECPS, 150))
    except Exception: raise Exception("The security check failed. Try again as Administrator.")
    for x in j: x["fix"] = x["id"] in SECFIX or x["id"] in HREG; x["warn"] = HWARN.get(x["id"], "")
    return j

def fwaudit():
    t = ps("Get-NetFirewallRule -Enabled True -Direction Inbound -Action Allow -ErrorAction SilentlyContinue | Select -First 250 | %{ $p=$_ | Get-NetFirewallPortFilter; $a=$_ | Get-NetFirewallApplicationFilter; $r=$_ | Get-NetFirewallAddressFilter; $f=if(($p.LocalPort -eq 'Any') -and ($p.Protocol -eq 'Any') -and ($r.RemoteAddress -eq 'Any')){'WIDE OPEN  '}else{''}; $f + $_.DisplayName + ' | ' + $p.Protocol + ' ' + $p.LocalPort + ' | from ' + $r.RemoteAddress + ' | ' + $a.Program }", 240)
    return sorted((l for l in t.splitlines() if l.strip()), key=lambda l: not l.startswith("WIDE OPEN")) or ["No inbound allow rules found (or Administrator is needed)."]
def fwlog(op):
    f = os.path.join(SYSROOT, "System32", "LogFiles", "Firewall", "pfirewall.log")
    if op == "enable": return ps("Set-NetFirewallProfile -Profile Domain,Public,Private -LogBlocked True -LogAllowed False -LogMaxSizeKilobytes 4096; 'Logging of blocked connections is on.'").strip()
    if not os.path.exists(f): return "No firewall log yet. Press 'Turn on logging', use the PC for a while, then check again."
    with open(f, encoding="utf-8", errors="replace") as h: ls = h.read().splitlines()
    return "\n".join([l for l in ls if " DROP " in l][-150:]) or "No blocked connections logged yet."
def eviltwin():
    nets, saved, by, out = wifi()["nets"], {}, {}, []
    for n in wprof(): saved[n] = (re.findall(r"Authentication\s*:\s*(.*)", sh(["netsh", "wlan", "show", "profile", "name=" + n])) or [""])[0].strip()
    for ssid, auth, bssid, sig, ch in nets: by.setdefault(ssid, []).append((auth, bssid, sig))
    for ssid, L in by.items():
        if len({a for a, _b, _s in L}) > 1: out.append(f"SUSPICIOUS: '{ssid}' is broadcast with different security settings: {', '.join(sorted({a for a, _b, _s in L}))}")
        if saved.get(ssid) and any(a != saved[ssid] for a, _b, _s in L): out.append(f"CHECK: '{ssid}' is saved as {saved[ssid]} but is now offered as {L[0][0]} (a downgrade can mean an imposter)")
        if len(L) > 1 and ssid in saved: out.append(f"NOTE: '{ssid}' (a network you use) has {len(L)} access points: " + ", ".join(f"{b_} ({s_}%)" for _a, b_, s_ in L) + ". Normal for mesh or repeaters; unexpected otherwise.")
    return out or ["No evil-twin signs among the visible networks."]
def _igd_service(xml_bytes, loc):
    import xml.etree.ElementTree as ET, urllib.parse
    ns = "{urn:schemas-upnp-org:device-1-0}"
    for svc in ET.fromstring(xml_bytes).iter(ns + "service"):
        st = svc.findtext(ns + "serviceType", "")
        if "WANIPConnection" in st or "WANPPPConnection" in st: return urllib.parse.urljoin(loc, svc.findtext(ns + "controlURL", "")), st
    raise Exception("The router doesn't offer a port mapping service")
def upnp_find():
    import urllib.request
    loc = None
    for d, _a in _mc(b'M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: "ssdp:discover"\r\nMX: 2\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n', ("239.255.255.250", 1900)):
        m = re.search(r"LOCATION:\s*(\S+)", d.decode(errors="replace"), re.I)
        if m: loc = m.group(1); break
    if not loc: raise Exception("No UPnP router answered. UPnP may be off, which is the safest setting.")
    return _igd_service(urllib.request.urlopen(loc, timeout=6).read(), loc)
def upnp_soap(url, st, action, args):
    import urllib.request
    body = f'<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body><u:{action} xmlns:u="{st}">' + "".join(f"<{k}>{v}</{k}>" for k, v in args.items()) + f"</u:{action}></s:Body></s:Envelope>"
    return urllib.request.urlopen(urllib.request.Request(url, body.encode(), {"Content-Type": 'text/xml; charset="utf-8"', "SOAPAction": f'"{st}#{action}"'}), timeout=6).read().decode(errors="replace")
def upnp(b):
    url, st = upnp_find()
    if b.get("op") == "del":
        port, proto = int(b["port"]), b["proto"]
        if proto not in ("TCP", "UDP") or not 0 < port < 65536: raise Exception("Bad port")
        upnp_soap(url, st, "DeletePortMapping", {"NewRemoteHost": "", "NewExternalPort": port, "NewProtocol": proto})
    out = []
    for i in range(64):
        try: t = upnp_soap(url, st, "GetGenericPortMappingEntry", {"NewPortMappingIndex": i})
        except Exception: break
        g = lambda k: (re.findall(rf"<{k}>(.*?)</{k}>", t) or [""])[0]
        out.append({"port": g("NewExternalPort"), "proto": g("NewProtocol"), "ip": g("NewInternalClient"), "iport": g("NewInternalPort"), "desc": g("NewPortMappingDescription")})
    return out
def dnsleak():
    import urllib.request
    ips = re.findall(r"Address(?:es)?:\s*([0-9a-fA-F.:]+)", sh("nslookup whoami.akamai.net", 20))
    if not ips: raise Exception("Couldn't test DNS (no answer)")
    last = ips[-1]
    try: j = json.loads(urllib.request.urlopen(urllib.request.Request("https://ipinfo.io/" + last + "/json", headers={"User-Agent": "toolbox"}), timeout=8).read()); who = f"{j.get('org', '')}, {j.get('country', '')}"
    except Exception: who = "unknown owner"
    return f"Your DNS questions leave through {last} ({who}).\nIf you use a VPN, this should belong to the VPN or a DNS provider you chose. If it is your internet provider, DNS is leaking around the VPN."
BL_BEGIN, BL_END = "# BEGIN toolbox-blocklist", "# END toolbox-blocklist"
def _hosts_save(ls):
    bak = HOSTS + ".toolbox.bak"
    if not os.path.exists(bak): shutil.copyfile(HOSTS, bak)
    with open(HOSTS, "w", encoding="utf-8", newline="") as h: h.write("\r\n".join(ls) + "\r\n")
    sh("ipconfig /flushdns")
def _strip_bl(ls):
    out, skip = [], False
    for l in ls:
        if l.strip() == BL_BEGIN: skip = True; continue
        if l.strip() == BL_END: skip = False; continue
        if not skip: out.append(l)
    return out
def blocklist(b):
    import urllib.request
    with open(HOSTS, encoding="utf-8", errors="replace") as h: lines = h.read().splitlines()
    op, has = b.get("op", "status"), BL_BEGIN in [l.strip() for l in lines]
    if op == "add":
        u = b.get("url", "").strip()
        if not re.match(r"^https://\S{5,300}$", u): raise Exception("Enter an https:// address of a hosts-format blocklist")
        raw = urllib.request.urlopen(urllib.request.Request(u, headers={"User-Agent": "toolbox"}), timeout=30).read(12_000_000).decode(errors="replace"); doms = set()
        for l in raw.splitlines():
            m = re.match(r"^(?:0\.0\.0\.0|127\.0\.0\.1)\s+([a-z0-9_.\-]+)\s*(?:#.*)?$", l.strip(), re.I)
            if m and m.group(1).lower() not in ("localhost", "localhost.localdomain", "local", "broadcasthost", "ip6-localhost", "ip6-loopback", "0.0.0.0"): doms.add(m.group(1).lower())
        doms = sorted(doms)[:int(b.get("max", 30000))]
        if not doms: raise Exception("That list had no usable entries")
        _hosts_save(_strip_bl(lines) + [BL_BEGIN] + ["0.0.0.0 " + d for d in doms] + [BL_END]); return {"on": True, "n": len(doms)}
    if op == "remove": _hosts_save(_strip_bl(lines)); return {"on": False, "n": 0}
    return {"on": has, "n": (len(lines) - len(_strip_bl(lines)) - 2) if has else 0}
def lanrisk():
    risky = {21: "FTP (passwords sent in the clear)", 23: "Telnet (no encryption)", 445: "SMB file sharing", 3389: "Remote Desktop", 5900: "VNC remote screen", 80: "unencrypted web admin page", 554: "camera video stream (RTSP)"}
    def probe(d):
        res = []
        for p, why in risky.items():
            with socket.socket() as c:
                c.settimeout(.4)
                if c.connect_ex((d[0], p)) == 0: res.append(f"{p}: {why}")
        return {"ip": d[0], "name": d[2] or d[3] or d[1], "open": res}
    with ThreadPoolExecutor(16) as ex: return [r for r in ex.map(probe, scan()) if r["open"]]
PLAIN = {21: "FTP", 23: "Telnet", 25: "SMTP", 80: "HTTP", 110: "POP3", 143: "IMAP", 389: "LDAP", 5900: "VNC"}
def plaintext():
    c = {}
    for _n, _t, src, dst, proto, _ln, info in CAP["pk"]:
        m = re.match(r"(\d+) -> (\d+)", info or "")
        if m and proto in ("TCP", "HTTP"):
            sp_, dp_ = int(m.group(1)), int(m.group(2))
            for pt, host in ((sp_, src), (dp_, dst)):
                if pt in PLAIN: c[(PLAIN[pt], host)] = c.get((PLAIN[pt], host), 0) + 1
    return [{"proto": k[0], "host": k[1], "n": v} for k, v in sorted(c.items(), key=lambda x: -x[1])]
CAN = {"socks": {}, "log": []}
def _can_loop(p, s):
    while p in CAN["socks"]:
        try: c, a = s.accept()
        except OSError: break
        c.close(); msg = f"Canary port {p} was contacted by {a[0]}"; CAN["log"].append(f"{time.strftime('%H:%M:%S')}  {msg}"); tell(msg)
def canary(b):
    op = b.get("op", "list")
    if op == "start":
        for p in b["ports"]:
            p = int(p)
            if not 1024 < p < 65536 or p in CAN["socks"] or p in (PORT, 11434): continue
            s_ = socket.socket(); s_.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try: s_.bind(("0.0.0.0", p)); s_.listen(5)
            except OSError: s_.close(); continue
            CAN["socks"][p] = s_; threading.Thread(target=_can_loop, args=(p, s_), daemon=True).start()
    elif op == "stop":
        for s_ in list(CAN["socks"].values()): s_.close()
        CAN["socks"].clear()
    return {"ports": sorted(CAN["socks"]), "log": CAN["log"][-100:]}

def privacy_state():
    import winreg
    def g(hv, path, name):
        try: return winreg.QueryValueEx(winreg.OpenKey(_hive(hv), path), name)[0]
        except OSError: return None
    t = g(0, r"SOFTWARE\Policies\Microsoft\Windows\DataCollection", "AllowTelemetry")
    loc = g(0, r"SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location", "Value")
    return [{"id": "telemetry", "n": "Diagnostic data (telemetry) limited", "ok": t == 0, "d": f"level {t}" if t is not None else "default"},
            {"id": "adid", "n": "Advertising ID off", "ok": g(1, r"Software\Microsoft\Windows\CurrentVersion\AdvertisingInfo", "Enabled") == 0, "d": ""},
            {"id": "activity", "n": "Activity history off", "ok": g(0, r"SOFTWARE\Policies\Microsoft\Windows\System", "PublishUserActivities") == 0, "d": ""},
            {"id": "suggest", "n": "Suggested content and ads in Start off", "ok": g(1, r"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager", "SubscribedContent-338388Enabled") == 0, "d": ""},
            {"id": "bing", "n": "Web results in Start search off", "ok": g(1, r"Software\Policies\Microsoft\Windows\Explorer", "DisableSearchBoxSuggestions") == 1, "d": ""},
            {"id": "copilot", "n": "Copilot off", "ok": g(1, r"Software\Policies\Microsoft\Windows\WindowsCopilot", "TurnOffWindowsCopilot") == 1, "d": ""},
            {"id": "", "n": "Location access", "ok": loc == "Deny", "d": str(loc or "not set")}]
APPD = os.environ.get("APPDATA", r"C:\nonexistent")
TRACES = {"recent": ("Recent files list", [APPD + r"\Microsoft\Windows\Recent\*.lnk"]), "jump": ("Jump lists", [APPD + r"\Microsoft\Windows\Recent\AutomaticDestinations\*", APPD + r"\Microsoft\Windows\Recent\CustomDestinations\*"]),
          "edgeck": ("Edge cookies (close Edge first)", [LA + r"\Microsoft\Edge\User Data\*\Network\Cookies", LA + r"\Microsoft\Edge\User Data\*\Cookies"]),
          "chromeck": ("Chrome cookies (close Chrome first)", [LA + r"\Google\Chrome\User Data\*\Network\Cookies", LA + r"\Google\Chrome\User Data\*\Cookies"])}
SPECIAL = {"runmru": "Run dialog history", "typedpaths": "Typed Explorer paths", "dns": "DNS cache", "clip": "Clipboard"}
def trace_scan():
    out = [{"id": k, "n": v[0], "s": sum(os.path.getsize(p) for pat in v[1] for p in glob.glob(pat) if os.path.isfile(p))} for k, v in TRACES.items()]
    return out + [{"id": k, "n": v, "s": -1} for k, v in SPECIAL.items()]
def _delvals(hv, path):
    import winreg
    k = winreg.OpenKey(_hive(hv), path, 0, winreg.KEY_SET_VALUE | winreg.KEY_QUERY_VALUE)
    for n in [winreg.EnumValue(k, i)[0] for i in range(winreg.QueryInfoKey(k)[1])]:
        try: winreg.DeleteValue(k, n)
        except OSError: pass
def trace_clean(ids):
    out = []
    for k in ids:
        if k in TRACES:
            n = 0
            for pat in TRACES[k][1]:
                for p in glob.glob(pat):
                    try: os.remove(p); n += 1
                    except OSError: pass
            out.append(f"{TRACES[k][0]}: removed {n} file(s)")
        elif k == "runmru": _delvals(1, r"Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU"); out.append("Run history cleared")
        elif k == "typedpaths": _delvals(1, r"Software\Microsoft\Windows\CurrentVersion\Explorer\TypedPaths"); out.append("Typed paths cleared")
        elif k == "dns": sh("ipconfig /flushdns"); out.append("DNS cache flushed")
        elif k == "clip": ps("Set-Clipboard -Value ' '"); out.append("Clipboard cleared")
    return "\n".join(out) or "Nothing selected"
CM = {"on": False, "use": {}, "log": [], "usb": None}
def _consent_users(kind):
    import winreg
    out, base = {}, "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\CapabilityAccessManager\\ConsentStore\\" + kind
    for sub in ("", "\\NonPackaged"):
        try: k = winreg.OpenKey(winreg.HKEY_CURRENT_USER, base + sub)
        except OSError: continue
        for i in range(winreg.QueryInfoKey(k)[0]):
            nm = winreg.EnumKey(k, i)
            if nm == "NonPackaged": continue
            try: sk = winreg.OpenKey(k, nm)
            except OSError: continue
            if (rv(sk, "LastUsedTimeStart") or 0) > (rv(sk, "LastUsedTimeStop") or 0): out[nm.replace("#", "\\")] = True
    return out
def _cm_say(msg): CM["log"].append(f"{time.strftime('%H:%M:%S')}  {msg}"); tell(msg)
def cm_loop():
    while CM["on"]:
        try:
            now = {(kind, app): True for kind in ("webcam", "microphone") for app in _consent_users(kind)}
            for k in now:
                if k not in CM["use"]: _cm_say(f"{'Camera' if k[0] == 'webcam' else 'Microphone'} is now in use by {k[1].split(chr(92))[-1]}")
            CM["use"] = now
            usb = {p.mountpoint for p in psutil.disk_partitions() if "removable" in p.opts}
            if CM["usb"] is not None:
                for u in usb - CM["usb"]: _cm_say(f"USB drive connected: {u}")
            CM["usb"] = usb
        except Exception: pass
        time.sleep(3)
def cmset(b):
    if b["op"] == "on" and not CM["on"]: CM.update(on=True, use={}, usb=None); threading.Thread(target=cm_loop, daemon=True).start()
    elif b["op"] == "off": CM["on"] = False
    elif b["op"] == "clear": CM["log"] = []
    return {"on": CM["on"], "now": [f"{'Camera' if k[0] == 'webcam' else 'Microphone'}: {k[1].split(chr(92))[-1]}" for k in CM["use"]], "log": CM["log"][-50:]}
def scrub(path):
    p = os.path.abspath(path.strip().strip('"')); ext = os.path.splitext(p)[1].lower()
    if not os.path.isfile(p): raise Exception("File not found")
    out = os.path.splitext(p)[0] + "_clean" + ext
    if ext in (".jpg", ".jpeg"):
        with open(p, "rb") as f: d = f.read()
        if d[:2] != b"\xff\xd8": raise Exception("Not a valid JPEG")
        o, i, n_ = b"\xff\xd8", 2, 0
        while i < len(d):
            if d[i] != 0xFF: o += d[i:]; break
            m = d[i + 1]
            if m in (0xDA, 0xD9): o += d[i:]; break
            ln = int.from_bytes(d[i + 2:i + 4], "big"); seg = d[i:i + 2 + ln]
            if m in (0xE1, 0xED, 0xFE): n_ += 1
            else: o += seg
            i += 2 + ln
        with open(out, "wb") as f: f.write(o)
        return f"Saved {out}. Removed {n_} metadata block(s): location, camera, software and comments. (Photo rotation info is removed too, so some viewers may show it sideways.)"
    if ext in (".docx", ".xlsx", ".pptx"):
        with zipfile.ZipFile(p) as zi, zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zo:
            for it in zi.infolist():
                data = zi.read(it.filename)
                if it.filename in ("docProps/core.xml", "docProps/app.xml"):
                    t = data.decode("utf-8", "replace")
                    for tag in ("dc:creator", "cp:lastModifiedBy", "Company", "Manager", "dc:title", "dc:subject", "cp:keywords", "dc:description"): t = re.sub(rf"(<{tag}[^>]*>).*?(</{tag}>)", r"\1\2", t, flags=re.S)
                    data = t.encode("utf-8")
                zo.writestr(it, data)
        return f"Saved {out}. Author, company, title and keywords were emptied."
    raise Exception("This supports JPG photos and Word, Excel and PowerPoint files")
def destinations():
    try:
        with open(OWF, encoding="utf-8") as h: known = json.load(h)
    except Exception: return []
    g = {}
    for k in known:
        n, _s, ip = k.partition("|"); g.setdefault(n, []).append(ip)
    return sorted(({"app": n, "ips": sorted(v)} for n, v in g.items()), key=lambda x: -len(x["ips"]))
VF = os.path.join(os.path.expanduser("~"), ".toolbox_vault.json")
def vault(b):
    if b.get("op") == "set":
        if len(json.dumps(b["blob"])) > 5_000_000: raise Exception("Vault too large")
        with open(VF, "w", encoding="utf-8") as h: json.dump(b["blob"], h)
        return {"ok": True}
    try:
        with open(VF, encoding="utf-8") as h: return {"blob": json.load(h)}
    except Exception: return {"blob": None}

SEV = {4625: "Failed sign-in", 4720: "New user account created", 4722: "User account enabled", 4724: "Password reset attempt", 4732: "Member added to a security group", 4698: "Scheduled task created", 7045: "New service installed", 1102: "Security log cleared", 4719: "Audit policy changed"}
XEPS = r"""$s=(Get-Date).AddMinutes(-%MIN%);$o=@();try{$o+=Get-WinEvent -FilterHashtable @{LogName='Security';Id=4625,4720,4722,4724,4732,4698,1102,4719;StartTime=$s} -MaxEvents 80 -ErrorAction Stop}catch{};try{$o+=Get-WinEvent -FilterHashtable @{LogName='System';Id=7045;StartTime=$s} -MaxEvents 20 -ErrorAction Stop}catch{};try{$o+=Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Windows Defender/Operational';Id=1116,1117;StartTime=$s} -MaxEvents 20 -ErrorAction Stop}catch{};ConvertTo-Json -InputObject @($o | Sort TimeCreated -Descending | %{ @{t=$_.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss');id=[int]$_.Id;m=(($_.Message -split [char]10)[0..2] -join ' ').Trim()} })"""
def xevents(mins=1440):
    try: j = json.loads(ps(XEPS.replace("%MIN%", str(int(mins))), 90))
    except Exception: return []
    for e in j: e["w"] = SEV.get(e["id"], "Defender detection" if e["id"] in (1116, 1117) else "Event")
    return j
XE = {"on": False, "seen": set(), "new": []}
def xe_loop():
    first = True
    while XE["on"]:
        try:
            for e in xevents(10 if first else 6):
                k = (e["t"], e["id"], e["m"][:60])
                if k in XE["seen"]: continue
                XE["seen"].add(k)
                if not first: XE["new"].append(e); tell(f"Security event: {e['w']} - {e['m'][:140]}")
            first = False
        except Exception: pass
        for _ in range(60):
            if not XE["on"]: break
            time.sleep(1)
def xeset(b):
    if b["op"] == "on" and not XE["on"]: XE["on"] = True; threading.Thread(target=xe_loop, daemon=True).start()
    elif b["op"] == "off": XE["on"] = False
    elif b["op"] == "clear": XE["new"] = []
    return {"on": XE["on"], "new": XE["new"][-50:]}
def auditpol():
    guids = ("{0CCE9215-69AE-11D9-BED3-505054503030}", "{0CCE9235-69AE-11D9-BED3-505054503030}", "{0CCE9237-69AE-11D9-BED3-505054503030}", "{0CCE9227-69AE-11D9-BED3-505054503030}", "{0CCE922F-69AE-11D9-BED3-505054503030}")
    hist_add("Audit policy enabled", "logon, accounts, groups, scheduled tasks, policy changes")
    return "\n".join(sh(["auditpol", "/set", "/subcategory:" + g_, "/success:enable", "/failure:enable"]).strip() for g_ in guids)
def vsec(send=False, model=None):
    try: c = seccheck()
    except Exception: c = []
    k = [x for x in c if x["ok"] is not None]; bad = [x["n"] for x in k if not x["ok"]]; ev = xevents(10080)[:15]
    facts = (f"Security score: {sum(1 for x in k if x['ok'])} of {len(k)} checks passed. Failing: {', '.join(bad) or 'none'}.\nSuspicious process check: {'; '.join(fakeprocs())[:300]}\nSecurity events in the last 7 days:\n" + ("\n".join(f"  {e['t']} {e['w']}" for e in ev) or "  none"))
    try: txt = _ollama_chat(model or "llama3.2:3b", [{"role": "system", "content": "You write a short weekly PC security summary for a non-expert. At most 7 lines. Start with a one-line verdict, then the top 2 or 3 things to do. Use only the facts given."}, {"role": "user", "content": facts}], timeout=180)
    except Exception: txt = "(Vision wasn't available, so these are the raw facts.)\n" + facts
    if send: tell("Weekly security summary\n" + txt)
    return txt
SCH_TASKS["vsec"] = ("Vision weekly security summary (to Discord)", lambda: vsec(True))
RMAP.update({k: ["~"] for k in ("quar", "shred", "sandbox", "blocklist", "canary", "upnp", "xeset", "xeaudit", "secfix", "traceclean", "cmset", "pwset")})

# ---- dashboard helpers: RAM trim, native Windows tools ----
def trim():
    k, pa = ctypes.windll.kernel32, ctypes.windll.psapi
    k.OpenProcess.restype = ctypes.c_void_p; k.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
    pa.EmptyWorkingSet.argtypes = [ctypes.c_void_p]; k.CloseHandle.argtypes = [ctypes.c_void_p]
    before, n = psutil.virtual_memory().available, 0
    for p in psutil.process_iter():
        h = k.OpenProcess(0x0100 | 0x0400, 0, p.pid)  # SET_QUOTA | QUERY_INFORMATION
        if h:
            if pa.EmptyWorkingSet(h): n += 1
            k.CloseHandle(h)
    time.sleep(.5)
    return {"n": n, "freed": max(0, psutil.virtual_memory().available - before)}
NATIVE = {"tm": "taskmgr.exe", "sv": "services.msc", "fw": "wf.msc", "bt": "ms-settings:bluetooth", "sm": "ms-settings:startupapps", "fl": "explorer.exe",
          "rb": "shell:RecycleBinFolder", "dk": "resmon.exe", "cn": "resmon.exe", "rp": "msinfo32.exe", "se": "mmsys.cpl", "dg": "dxdiag.exe",
          "cb": "ms-settings:clipboard", "pw": "powercfg.cpl", "da": "cleanmgr.exe", "dn": "ncpa.cpl", "wf": "ms-settings:network-wifi", "ia": "appwiz.cpl", "wu": "ms-settings:windowsupdate", "bl": "ms-settings:appsfeatures", "px": "ms-settings:network-proxy", "ct": "joy.cpl", "vx": "ms-settings:apps-volume"}
def native(k):
    if not k: return list(NATIVE)
    if k not in NATIVE: raise Exception("No built-in Windows tool for this module")
    os.startfile(NATIVE[k]); return "Opened " + NATIVE[k]

# ---- recycle bin ----
RBL = r"""ConvertTo-Json -InputObject @((New-Object -ComObject Shell.Application).Namespace(10).Items() | Select -First 500 | %{ @{n=$_.Name;f=[string]$_.ExtendedProperty('System.Recycle.DeletedFrom');s=[int64]$_.Size;d=[string]$_.ExtendedProperty('System.Recycle.DateDeleted');p=$_.Path} })"""
def rb_list():
    try: return json.loads(ps(RBL, 60))
    except Exception: return []
def rbin(b):
    op = b.get("op", "list")
    if op == "empty": ps("Clear-RecycleBin -Force -ErrorAction SilentlyContinue", 120)
    elif op == "restore":
        if b["p"] not in [x["p"] for x in rb_list()]: raise Exception("Item not found (it may already be gone)")
        ps("(New-Object -ComObject Shell.Application).Namespace(10).Items() | ?{ $_.Path -eq '" + b["p"].replace("'", "''") + "' } | %{ $_.InvokeVerb('undelete') }")
    return rb_list()

# ---- app installer + maintenance (whitelisted commands only, run as a background job) ----
APPS = {"PowerToys": "Microsoft.PowerToys", "7-Zip": "7zip.7zip", "VLC": "VideoLAN.VLC", "VS Code": "Microsoft.VisualStudioCode",
        "Everything": "voidtools.Everything", "Notepad++": "Notepad++.Notepad++", "Wireshark": "WiresharkFoundation.Wireshark"}
MAINT = {"dns": "ipconfig /flushdns", "winsock": "netsh winsock reset", "sfc": "sfc /scannow", "dism": "DISM /Online /Cleanup-Image /RestoreHealth",
         "restore": 'powershell -NoProfile -Command "Checkpoint-Computer -Description Toolbox -RestorePointType MODIFY_SETTINGS"',
         "wipefree": 'cipher /w:%SystemDrive%\\',
         "spooler": 'net stop spooler & del /Q /F /S "%systemroot%\\System32\\spool\\PRINTERS\\*.*" & net start spooler',
         "ctxclassic": 'reg add "HKCU\\Software\\Classes\\CLSID\\{86ca1aa0-34aa-4e8b-a509-50c905bae2a2}\\InprocServer32" /ve /d "" /f & taskkill /f /im explorer.exe & start explorer.exe',
         "ctxmodern": 'reg delete "HKCU\\Software\\Classes\\CLSID\\{86ca1aa0-34aa-4e8b-a509-50c905bae2a2}" /f & taskkill /f /im explorer.exe & start explorer.exe',
         "explorer": "taskkill /f /im explorer.exe & start explorer.exe", "upcheck": "winget upgrade", "upall": "winget upgrade --all --silent --accept-package-agreements --accept-source-agreements"}
JOB = {"log": "", "run": False}

def job(cmds):
    if JOB["run"]: raise Exception("A task is already running")
    JOB.update(log="", run=True)
    def w():
        for c in cmds:
            JOB["log"] += f"\n> {c}\n"
            try:
                p = subprocess.Popen(c, shell=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, creationflags=NW)
                for ch in iter(lambda: p.stdout.read1(256), b""):
                    JOB["log"] += ch.decode("oem", "replace").replace("\x00", "").replace("\r\n", "\n").replace("\r", "")
                p.wait()
            except Exception as e: JOB["log"] += str(e)
        JOB["log"] += "\nDone.\n"; JOB["run"] = False
    threading.Thread(target=w, daemon=True).start()
    return {}

# ---- packet capture (raw socket, IPv4, needs admin; no Npcap required) ----
def parse(d):
    ihl, pr = (d[0] & 15) * 4, d[9]
    s, t = socket.inet_ntoa(d[12:16]), socket.inet_ntoa(d[16:20])
    name, info = {1: "ICMP", 6: "TCP", 17: "UDP"}.get(pr, str(pr)), ""
    if pr in (6, 17) and len(d) >= ihl + 4:
        sp, dp = struct.unpack("!HH", d[ihl:ihl + 4])
        info = f"{sp} -> {dp}"
        if pr == 6 and len(d) > ihl + 13:
            info += " [" + ",".join(n for b, n in ((2, "SYN"), (16, "ACK"), (1, "FIN"), (4, "RST"), (8, "PSH")) if d[ihl + 13] & b) + "]"
        if 53 in (sp, dp): name = "DNS"
        elif 80 in (sp, dp): name = "HTTP"
        elif 443 in (sp, dp): name = "TLS"
    CAP["n"] += 1
    now = time.time()
    return [CAP["n"], time.strftime("%H:%M:%S", time.localtime(now)) + f".{int(now % 1 * 1000):03d}", s, t, name, len(d), info]

def sniff(s):
    while CAP["on"]:
        try: d = s.recvfrom(65535)[0]
        except socket.timeout: continue
        except OSError: break
        CAP["pk"] = (CAP["pk"] + [parse(d)])[-5000:]
        CAP["raw"] = (CAP["raw"] + [(CAP["n"], time.time(), d)])[-5000:]
    try: s.ioctl(socket.SIO_RCVALL, socket.RCVALL_OFF)
    except Exception: pass
    s.close()

def cap_start():
    if CAP["on"]: return {"ip": "already running"}
    ip = local_net()[0]
    s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
    try:
        s.bind((ip, 0)); s.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
        s.ioctl(socket.SIO_RCVALL, socket.RCVALL_ON); s.settimeout(1)
    except Exception as e:
        s.close(); raise Exception(f"Capture failed: {e}. Run toolbox.py as Administrator.")
    CAP["on"] = True
    threading.Thread(target=sniff, args=(s,), daemon=True).start()
    return {"ip": ip}

class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def send(self, o, code=200, ct="application/json"):
        b = o if isinstance(o, bytes) else json.dumps(o).encode()
        self.send_response(code); self.send_header("Content-Type", ct); self.end_headers(); self.wfile.write(b)
    def host_ok(self): return self.headers.get("Host", "").split(":")[0] in ("127.0.0.1", "localhost")
    def do_GET(self):
        u = urlparse(self.path)
        if u.path == "/":
            if not self.host_ok(): return self.send({"error": "forbidden"}, 403)
            return self.send(PAGE.replace("__T__", TOKEN).encode(), ct="text/html; charset=utf-8")
        self.api(u.path[5:], parse_qs(u.query), {})
    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0))
        self.api(urlparse(self.path).path[5:], {}, json.loads(self.rfile.read(n) or b"{}"))
    def api(self, r, a, b):
        if r == "hand":  # separate key so your hand tracking app can call it; only the safe actions in HAND_ACTIONS can run
            try: return self.send(hand_trigger(self.headers.get("Host", ""), self.headers.get("X-Hand-Key", ""), b))
            except Exception as e: return self.send({"error": str(e)}, 403)
        # token + Host check blocks other websites / DNS-rebinding from driving your shell
        if not (self.host_ok() and self.headers.get("X-Token") == TOKEN): return self.send({"error": "forbidden"}, 403)
        q = lambda k, d="": (a.get(k) or [d])[0]
        if settings().get("pwhash") and not LK["ok"] and r not in ("unlock", "lockinfo"): return self.send({"error": "Toolbox is locked"}, 403)
        _o, _m = off_mods(), RMAP.get(r)
        if _m and all(m in _o for m in _m): return self.send({"error": "This tool is turned off in Settings (or in the Lite edition)."}, 403)
        try:
            pre = hist_pre(r, b)
            if r == "stats": o = stats()
            elif r == "procs": o = procs()
            elif r == "kill":
                p = psutil.Process(int(b["pid"]))
                if p.pid == os.getpid() or p.name().lower() in PROT: raise Exception("Protected process")
                p.kill(); o = {}
            elif r == "tweak": o = tweak(b["keys"], b["undo"])
            elif r == "du": o = du(q("path"))
            elif r == "hash": o = hashes(q("path"))
            elif r == "hex": o = {"hex": hexfile(q("path"), int(q("off", "0")))}
            elif r == "port": o = port(int(q("p", "0")))
            elif r == "gpu": o = gpu()
            elif r == "launch": o = launch(b)
            elif r == "setup": o = sinfo()
            elif r == "setupi": o = job([SETUP[k][2] for k in b["keys"] if k in SETUP and SETUP[k][2] and not SETUP[k][1]()])
            elif r == "conns": o = conns()
            elif r == "ndget": o = {"on": ND["on"], "new": ND["new"]}
            elif r == "ndset": o = ndset(b)
            elif r == "wol": o = wol(b["mac"])
            elif r == "dnsinfo": o = {"cur": ps("Get-DnsClientServerAddress -AddressFamily IPv4 | ?{$_.ServerAddresses} | %{$_.InterfaceAlias+': '+($_.ServerAddresses -join ', ')}").strip(), "ads": adapters()}
            elif r == "dnsset": o = setdns(b["name"], b["preset"])
            elif r == "adtog": o = adtog(b["name"], b["on"])
            elif r == "fw": o = fwlist(q("q", "Toolbox"))
            elif r == "fwadd": o = fwadd(b)
            elif r == "fwdel": o = fwdel(b["name"])
            elif r == "wsig": o = wsig()
            elif r == "wprof": o = wprof()
            elif r == "wkey": o = wkey(q("n"))
            elif r == "ni": o = ninfo(q("k"), q("v"))
            elif r == "uptime": o = upmon(b)
            elif r == "tools": o = tool(q("k")) if q("k") else {c: [[t[0], t[1]] for t in l] for c, l in TOOLS.items()}
            elif r == "startup": o = startup()
            elif r == "startset": o = startset(b["h"], b["n"], b["on"])
            elif r == "svcs": o = svcs()
            elif r == "svcset": o = svcset(b["n"], b["act"])
            elif r == "plans": o = plans()
            elif r == "setplan": o = setplan(b["g"])
            elif r == "gamemode": o = gamemode(b["apps"])
            elif r == "dio": o = dio()
            elif r == "cb": o = cbset(b) if b else {"on": CB["on"], "h": CB["h"]}
            elif r == "plug": o = plug(b["name"], b.get("arg", "")) if b else plugins()
            elif r == "settings": o = {**{k: v for k, v in settings(b or None).items() if k not in ("pwhash", "pwsalt")}, "lite": LITE, "offeff": sorted(off_mods()), "nativeNow": _WIN["native"]}
            elif r == "tell": tell(b["msg"]); o = {}
            elif r == "ntest": o = notify("Test message from your toolbox")
            elif r == "hist": o = histq(float(q("h", "1")))
            elif r == "regress": o = regress()
            elif r == "netq": o = netq()
            elif r == "crash": o = CR
            elif r == "crashack": CR["new"] = 0; o = {}
            elif r == "fim": o = fim(b)
            elif r == "ow": o = owset(b)
            elif r == "arpchk": o = arpcheck()
            elif r == "fwatch": o = fwatch(b)
            elif r == "ssdp": o = ssdp()
            elif r == "mdns": o = mdns()
            elif r == "dhcp": o = dhcp()
            elif r == "smb": o = smb(q("k"), q("v"))
            elif r == "vpn": o = vpns()
            elif r == "vpnset": o = vpnset(b["n"], b["on"])
            elif r == "tracegeo": o = tracegeo(q("h"))
            elif r == "drives": o = drives()
            elif r == "usbtest": o = usbtest(b["drive"], b["mb"])
            elif r == "prev": o = prev(q("path"))
            elif r == "sensors": o = sensors()
            elif r == "audio": o = audio()
            elif r == "audset": o = audset(b["id"])
            elif r == "log":
                with open(LOGF, encoding="utf-8", errors="replace") as h: o = h.read()[-6000:] or "(log is empty)"
            elif r == "lockinfo": o = {"locked": bool(settings().get("pwhash")) and not LK["ok"]}
            elif r == "unlock":
                s_ = settings()
                if lock_hash(b["pw"], s_["pwsalt"]) != s_["pwhash"]: raise Exception("Wrong password")
                LK["ok"] = True; o = {}
            elif r == "setpw":
                if b["pw"]: sl = secrets.token_hex(16); sset({"pwsalt": sl, "pwhash": lock_hash(b["pw"], sl)})
                else: sset({"pwsalt": "", "pwhash": ""})
                LK["ok"] = True; o = {}
            elif r == "fakeprocs": o = fakeprocs()
            elif r == "hunt": o = hunt()
            elif r == "pwset": o = pwset(b)
            elif r == "checkfile": o = checkfile(b["path"], settings().get("vtkey"))
            elif r == "quar": o = quar(b)
            elif r == "shred": o = shred(b["path"])
            elif r == "sandbox": o = sandbox(b["path"])
            elif r == "dlscan": o = dlscan()
            elif r == "extaudit": o = extaudit()
            elif r == "outdated": o = outdated()
            elif r == "recentfiles": o = recent_files()
            elif r == "fwaudit": o = fwaudit()
            elif r == "fwlog": o = fwlog(q("op"))
            elif r == "eviltwin": o = eviltwin()
            elif r == "upnp": o = upnp(b)
            elif r == "dnsleak": o = dnsleak()
            elif r == "blocklist": o = blocklist(b)
            elif r == "lanrisk": o = lanrisk()
            elif r == "plaintext": o = plaintext()
            elif r == "canary": o = canary(b)
            elif r == "privstate": o = privacy_state()
            elif r == "tracescan": o = trace_scan()
            elif r == "traceclean": o = trace_clean(b["ids"])
            elif r == "cmset": o = cmset(b)
            elif r == "scrub": o = scrub(b["path"])
            elif r == "dest": o = destinations()
            elif r == "vault": o = vault(b)
            elif r == "xe": o = xevents(int(q("m", "1440")))
            elif r == "xeset": o = xeset(b)
            elif r == "xeaudit": o = auditpol()
            elif r == "vsec": o = vsec(bool(b.get("send")), b.get("model"))
            elif r == "vplan": o = vplan(b)
            elif r == "vrun": o = vrun(b["a"], str(b.get("arg", "")))
            elif r == "vdoc": o = vdoc(b)
            elif r == "vshot": o = vshot(b)
            elif r == "vreport": o = vreport(bool(b.get("send")), b.get("model"))
            elif r == "handcfg": o = handcfg(b)
            elif r == "handtest": o = hand_run((settings().get("hand") or {}).get(b["sign"]) or "none")
            elif r == "handevent": o = HEV
            elif r == "changes": o = [dict(x, i=i, can=bool(x.get("u") and not x.get("done"))) for i, x in enumerate(hist_all())][::-1][:300]
            elif r == "undo": o = undo(int(b["i"]))
            elif r == "sched": o = sched(b)
            elif r == "selfcheck": o = selfcheck()
            elif r == "support": o = support()
            elif r == "seccheck": o = seccheck()
            elif r == "secfix": o = secfix(b["id"])
            elif r == "persist": o = persist(q("op"))
            elif r == "wifiaudit": o = wifiaudit()
            elif r == "finder": o = finder(b)
            elif r == "finderdel": o = finderdel(b["paths"])
            elif r == "caches": o = caches()
            elif r == "cachedel": o = cachedel(b["ids"])
            elif r == "envget": o = envget()
            elif r == "envset": o = envset(b["scope"], b["name"], b.get("value"))
            elif r == "apireq": o = apireq(b)
            elif r == "git": o = gitq(q("path"), q("k"))
            elif r == "tail": o = tail(q("path"))
            elif r == "games": o = games()
            elif r == "gamego": o = gamego(b["src"], b["id"])
            elif r == "stress": o = stress(b) if b else {"on": ST_["on"], "left": max(0, int(ST_["end"] - time.time()))}
            elif r == "ollama": o = ollama(b)
            elif r == "apps": o = apps()
            elif r == "appun": o = appuninst(b["id"])
            elif r == "appsz": o = {"s": appsize(q("id"))}
            elif r == "bloat": o = bloat_state()
            elif r == "bloatrm": o = bloat_remove(b["names"], b.get("all", False))
            elif r == "bloatre": o = bloat_restore(b["n"])
            elif r == "storeopen": o = storeopen(q("n"))
            elif r == "drivers": o = drivers()
            elif r == "wuscan": o = wuscan()
            elif r == "wuinst": o = wuinstall(b["ids"])
            elif r == "wupause": o = wupause(b.get("weeks", 0)) if b else wustatus()
            elif r == "wuhist": o = wuhist()
            elif r == "wuun": o = wuun(b["kb"])
            elif r == "weblink": o = weblink(q("k"))
            elif r == "proxy": o = proxy_set(b) if b else proxy_get()
            elif r == "hosts": o = hosts(b)
            elif r == "mixer": o = mixer(b)
            elif r == "trim": o = trim()
            elif r == "native": o = native(q("k"))
            elif r == "rbin": o = rbin(b)
            elif r == "ram": o = ram()
            elif r == "nt": o = nettool(q("k"), q("h"))
            elif r == "rep": o = rep(q("k"))
            elif r == "chat": o = chat(b)
            elif r == "pkt": o = {"hex": hexdump(int(q("n")))}
            elif r == "pcap": return self.send(pcap(), ct="application/octet-stream")
            elif r == "diag": o = diag()
            elif r == "cmd": o = cmd(b)
            elif r == "scan": o = scan()
            elif r == "wifi": o = wifi()
            elif r == "bt": o = bt()
            elif r == "btset": sh("start ms-settings:bluetooth"); o = {}
            elif r == "ls": o = ls(q("path"))
            elif r == "find": o = find(q("root"), q("q"), q("c") == "1")
            elif r == "read":
                if os.path.getsize(q("path")) > 2e6: raise Exception("File too big (>2 MB)")
                with open(q("path"), encoding="utf-8", errors="replace") as h: o = {"text": h.read()}
            elif r == "write":
                with open(b["path"], "w", encoding="utf-8", newline="") as h: h.write(b["text"])
                o = {}
            elif r == "install": o = job([f"winget install -e --id {APPS[k]} --silent --accept-package-agreements --accept-source-agreements" for k in b["ids"] if k in APPS])
            elif r == "maint": o = job([MAINT[k] for k in b["keys"] if k in MAINT])
            elif r == "job": o = JOB
            elif r == "capstart": o = cap_start()
            elif r == "capstop": CAP["on"] = False; o = {}
            elif r == "cap": o = {"p": [x for x in CAP["pk"] if x[0] > int(q("since", "0"))]}
            else: o = {"error": "unknown route"}
        except Exception as e:
            o = {"error": str(e)}; logerr(r, e)
        else:
            hist_auto(r, b, pre)
        self.send(o)

PAGE = r"""<!doctype html><html><head><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1"><title>Windows 11 Toolbox</title><link rel=preconnect href="https://fonts.googleapis.com"><link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500&display=swap" rel=stylesheet><style>
:root{--accent-rgb:56,189,248;--accent-hex:#38bdf8;--a:var(--accent-hex);
--bg-wallpaper:radial-gradient(circle at 12% 10%,rgba(56,189,248,.14),transparent 36%),radial-gradient(circle at 88% 85%,rgba(99,102,241,.12),transparent 40%),#060911;
--bg-sidebar:rgba(11,16,28,.78);--bg-header:rgba(10,15,26,.84);--bg-card:rgba(17,25,42,.72);--bg-elevated:rgba(22,32,54,.94);--border-subtle:rgba(255,255,255,.08);--text-primary:#f8fafc;--text-secondary:#94a3b8;--ctl:rgba(15,23,42,.62);--ctl-h:rgba(30,41,59,.9);--bg:rgba(2,6,15,.5);
--p:var(--bg-card);--b:var(--border-subtle);--t:var(--text-primary);--m:var(--text-secondary)}
html.midnight-theme{--bg-wallpaper:#020306;--bg-sidebar:rgba(6,8,14,.92);--bg-header:rgba(4,6,11,.95);--bg-card:rgba(10,14,23,.88);--bg-elevated:rgba(15,21,34,.97);--border-subtle:rgba(255,255,255,.06);--ctl:rgba(10,14,23,.8)}
html.slate-theme{--bg-wallpaper:radial-gradient(circle at 20% 15%,rgba(148,163,184,.14),transparent 45%),#0f172a;--bg-sidebar:rgba(15,23,42,.82);--bg-header:rgba(15,23,42,.88);--bg-card:rgba(30,41,59,.68);--bg-elevated:rgba(30,41,59,.96);--border-subtle:rgba(255,255,255,.1);--text-secondary:#cbd5e1}
html.light-theme{--bg-wallpaper:radial-gradient(circle at 12% 10%,rgba(56,189,248,.16),transparent 40%),radial-gradient(circle at 88% 85%,rgba(99,102,241,.12),transparent 40%),#e2e8f0;--bg-sidebar:rgba(241,245,249,.85);--bg-header:rgba(248,250,252,.88);--bg-card:rgba(255,255,255,.82);--bg-elevated:rgba(255,255,255,.98);--border-subtle:rgba(15,23,42,.1);--text-primary:#0f172a;--text-secondary:#475569;--ctl:rgba(255,255,255,.85);--ctl-h:#fff;--bg:rgba(255,255,255,.6)}
body.hc{--text-secondary:#e2e8f0;--border-subtle:rgba(255,255,255,.3)}
*{box-sizing:border-box}html,body{height:100%}
body{margin:0;background:var(--bg-wallpaper);color:var(--text-primary);font:14px 'Segoe UI Variable','Segoe UI',Inter,system-ui,sans-serif;display:flex;flex-direction:column;overflow:hidden;-webkit-font-smoothing:antialiased}
::-webkit-scrollbar{width:6px;height:6px}::-webkit-scrollbar-track{background:transparent}::-webkit-scrollbar-thumb{background:rgba(148,163,184,.25);border-radius:9999px}::-webkit-scrollbar-thumb:hover{background:rgba(148,163,184,.45)}
.glass{backdrop-filter:blur(24px) saturate(140%);-webkit-backdrop-filter:blur(24px) saturate(140%)}
header{height:56px;flex:none;display:flex;align-items:center;justify-content:space-between;gap:10px;padding:0 16px;background:var(--bg-header);border-bottom:1px solid var(--border-subtle);z-index:30}
.hl,.hr{display:flex;align-items:center;gap:10px;min-width:0}
.ibtn{width:36px;height:36px;padding:0;display:grid;place-items:center;border-radius:10px;flex:none}
.logo{width:36px;height:36px;border-radius:12px;background:linear-gradient(135deg,#38bdf8,#4f46e5);padding:8px;display:grid;grid-template:1fr 1fr/1fr 1fr;gap:2px;cursor:pointer;box-shadow:0 6px 16px -4px rgba(56,189,248,.5);transition:transform .15s;flex:none}.logo:hover{transform:scale(1.06)}.logo i{background:rgba(255,255,255,.92);border-radius:1.5px;display:block}
.ttl{font-weight:600;font-size:13.5px;cursor:pointer;white-space:nowrap}.sub{font-size:11px;color:var(--text-secondary)}
.crumb{padding:2px 8px;border-radius:6px;font-size:11px;font-weight:500;background:rgba(var(--accent-rgb),.14);color:var(--accent-hex);border:1px solid rgba(var(--accent-rgb),.34);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;max-width:340px}
.pill{height:34px;padding:0 12px;display:flex;align-items:center;gap:8px;border-radius:10px;background:var(--ctl);border:1px solid var(--border-subtle);font-size:11.5px;white-space:nowrap;color:var(--text-primary)}
.pill.ok{background:rgba(16,185,129,.1);border-color:rgba(16,185,129,.25);color:#34d399}.pill.warn{background:rgba(245,158,11,.1);border-color:rgba(245,158,11,.3);color:#fbbf24}
.kbd{font:10px Consolas,monospace;padding:2px 6px;border-radius:4px;background:var(--ctl-h);border:1px solid var(--border-subtle);color:var(--text-secondary);white-space:nowrap}
.dot{width:8px;height:8px;border-radius:50%;background:currentColor;animation:ping 2s infinite}@keyframes ping{0%{box-shadow:0 0 0 0 rgba(52,211,153,.6)}70%,100%{box-shadow:0 0 0 7px rgba(52,211,153,0)}}
.shell{flex:1;display:flex;min-height:0}
#xSide{width:256px;flex:none;display:flex;flex-direction:column;background:var(--bg-sidebar);border-right:1px solid var(--border-subtle);overflow:hidden;transition:width .2s ease}#xSide.off{width:0;border-right:0}
.sfw{padding:12px 12px 8px;position:relative;min-width:256px}.sfw input{width:100%;height:36px;padding:0 28px 0 12px;font-size:12px}.sfw .x{position:absolute;right:20px;top:20px;padding:0;border:0;background:none;width:20px;height:20px;color:var(--text-secondary);display:none}
#xNav{flex:1;overflow-y:auto;padding:6px 10px;min-width:256px;display:flex;flex-direction:column;gap:6px}
.home{display:flex;justify-content:space-between;align-items:center;padding:10px 12px;border-radius:12px;background:rgba(var(--accent-rgb),.14);border:1px solid rgba(var(--accent-rgb),.34);color:var(--accent-hex);font-weight:500;font-size:13px}.home:hover{background:rgba(var(--accent-rgb),.2)}.home.on{box-shadow:0 0 0 1px rgba(var(--accent-rgb),.5)}
.sh{display:flex;justify-content:space-between;align-items:center;padding:0 10px;margin-top:8px;font-size:10.5px;font-weight:600;letter-spacing:.07em;text-transform:uppercase;color:var(--text-secondary)}.sh a{cursor:pointer;text-transform:none;letter-spacing:0;font-weight:400}.sh a:hover{color:var(--accent-hex)}
.nv{width:100%;display:flex;align-items:center;gap:8px;padding:7px 10px;border:0;border-radius:8px;background:none;font-size:12.5px;text-align:left;color:var(--text-secondary)}.nv:hover{background:rgba(148,163,184,.12);color:var(--text-primary)}.nv.on{background:rgba(var(--accent-rgb),.14);color:var(--text-primary)}
.nv .ni{color:rgb(var(--cc));display:grid;place-items:center}.nv .tx{flex:1;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}.nv .fv{font-style:normal;color:#fbbf24;opacity:.75}
.ch{display:flex;justify-content:space-between;align-items:center;padding:6px 10px;border-radius:10px;cursor:pointer;font-size:11.5px;font-weight:600;text-transform:uppercase;letter-spacing:.06em;color:var(--text-secondary)}.ch:hover{background:rgba(148,163,184,.1);color:var(--text-primary)}
.cn{padding:1px 6px;border-radius:4px;font-size:10px;background:var(--ctl)}.ci{margin:2px 0 4px 16px;padding-left:6px;border-left:1px solid var(--border-subtle)}.emp{padding:4px 10px;font-size:11px;font-style:italic;color:var(--text-secondary)}
.sf{padding:12px;border-top:1px solid var(--border-subtle);background:rgba(0,0,0,.12);display:flex;justify-content:space-between;font-size:11px;color:var(--text-secondary);min-width:256px}
#xMain{flex:1;overflow-y:auto;padding:20px 28px;scroll-behavior:smooth}.wrap{max-width:1480px;margin:0 auto;padding-bottom:64px}
.hd{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:8px;margin-bottom:14px}.hd h2{margin:0;font-size:16px}.hd .sub{margin-top:2px}
.seg{display:inline-flex;padding:2px;border-radius:10px;background:var(--ctl);border:1px solid var(--border-subtle);gap:2px}.seg button{border:0;background:none;padding:4px 10px;font-size:11px;border-radius:8px;color:var(--text-secondary)}.seg button.on{background:rgba(var(--accent-rgb),.14);color:var(--accent-hex);font-weight:500}
.tg{display:grid;gap:14px;grid-template-columns:repeat(auto-fit,minmax(250px,1fr))}
.tcard{border-radius:16px;padding:16px;display:flex;flex-direction:column;gap:12px;cursor:pointer;background:radial-gradient(125% 100% at 0 0,rgba(var(--cc),.1),var(--bg-card) 68%);border:1px solid var(--border-subtle);box-shadow:inset 0 1px 0 rgba(255,255,255,.08),0 6px 22px -6px rgba(0,0,0,.28);transition:transform .18s,border-color .18s}.tcard:hover{transform:translateY(-2px);border-color:rgba(var(--cc),.5)}
.r1{display:flex;justify-content:space-between;align-items:flex-start}.lb{font-size:12px;font-weight:500;color:var(--text-secondary);display:flex;gap:8px;align-items:center}
.vv{display:flex;align-items:baseline;gap:8px;margin-top:4px}.vv b{font-size:24px;font-weight:700;font-variant-numeric:tabular-nums}.vv span{font-size:11px;color:rgb(var(--cc))}
.pb{height:6px;border-radius:9px;background:rgba(100,116,139,.25);overflow:hidden}.pb i{display:block;height:100%;border-radius:9px;background:rgb(var(--cc));transition:width .5s}
.r3{display:flex;justify-content:space-between;align-items:center;font-size:11.5px;color:var(--text-secondary);gap:8px}.spk{width:80px;height:20px;overflow:visible;flex:none}
.mini{padding:1px 8px;font-size:10px;border-radius:6px;font-weight:600;background:rgba(var(--cc),.18);color:rgb(var(--cc));border:1px solid rgba(var(--cc),.3)}
.ib{width:40px;height:40px;border-radius:12px;display:grid;place-items:center;flex:none;background:rgba(var(--cc,var(--accent-rgb)),.12);border:1px solid rgba(var(--cc,var(--accent-rgb)),.25);color:rgb(var(--cc,var(--accent-rgb)))}.ib.sm{width:32px;height:32px;border-radius:9px}
.ico{width:18px;height:18px;font-style:normal;line-height:1;display:inline-block}svg.ico{width:18px;height:18px}
.dock{margin-top:14px;border-radius:16px;border:1px solid var(--border-subtle);background:var(--bg-card);padding:12px;display:flex;flex-direction:column;gap:10px}
.dk{display:flex;flex-wrap:wrap;gap:10px;align-items:center;justify-content:space-between}.dk b{font-size:12px}.bs{display:flex;flex-wrap:wrap;gap:8px}.bs button{display:flex;align-items:center;gap:7px;font-size:12px;font-weight:500;border-radius:12px;padding:6px 12px}
.macb{height:6px;border-radius:9px;background:rgba(100,116,139,.25);overflow:hidden}.macb i{display:block;height:100%;width:100%;background:var(--accent-hex)}.macb i.ind{width:35%;animation:slide 1s infinite ease-in-out}@keyframes slide{0%{margin-left:-35%}100%{margin-left:100%}}
.pills{display:flex;gap:6px;overflow-x:auto;padding:14px 0 6px;margin-top:6px}.pills button{white-space:nowrap;border-radius:12px;padding:6px 12px;font-size:12px;font-weight:500;color:var(--text-secondary)}.pills button.on{background:rgba(var(--accent-rgb),.14);border-color:rgba(var(--accent-rgb),.34);color:var(--accent-hex)}
.sec h2{font-size:15px;margin:22px 0 10px;display:flex;gap:10px;align-items:center}.sec h2 em{font-style:normal;font-size:11px;padding:1px 8px;border-radius:99px;background:var(--ctl);border:1px solid var(--border-subtle);color:var(--text-secondary)}
.mg{display:grid;gap:14px;grid-template-columns:repeat(auto-fill,minmax(270px,1fr))}.mg.compact{gap:10px}
.fcard{position:relative;display:flex;gap:14px;align-items:flex-start;cursor:pointer;border-radius:16px;padding:16px;min-height:104px;overflow:hidden;background:var(--bg-card);border:1px solid var(--border-subtle);box-shadow:inset 0 1px 0 rgba(255,255,255,.06),0 4px 18px -4px rgba(0,0,0,.22);transition:transform .18s cubic-bezier(.22,1,.36,1),box-shadow .18s;transform-style:preserve-3d}.fcard.compact{padding:12px;min-height:74px}
.fcard:before{content:"";position:absolute;inset:0;border-radius:inherit;padding:1px;background:radial-gradient(240px circle at var(--mx,-300px) var(--my,-300px),rgba(var(--accent-rgb),.7),transparent 70%);-webkit-mask:linear-gradient(#fff 0 0) content-box,linear-gradient(#fff 0 0);-webkit-mask-composite:xor;mask-composite:exclude;pointer-events:none;opacity:0;transition:opacity .2s}
.fcard:after{content:"";position:absolute;inset:0;background:radial-gradient(280px circle at var(--mx,-300px) var(--my,-300px),rgba(var(--accent-rgb),.1),transparent 75%);pointer-events:none;opacity:0;transition:opacity .2s}
.fcard:hover:before,.fcard:hover:after{opacity:1}.fcard:hover{box-shadow:inset 0 1px 0 rgba(255,255,255,.12),0 14px 28px -8px rgba(var(--accent-rgb),.18)}
.fcard .cb{min-width:0;flex:1}.ct{display:flex;justify-content:space-between;gap:6px;align-items:center}.fcard h3{margin:0;font-size:13.5px;font-weight:600;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.fcard p{margin:4px 0 0;font-size:12px;line-height:1.5;color:var(--text-secondary);display:-webkit-box;-webkit-line-clamp:2;-webkit-box-orient:vertical;overflow:hidden}.fcard.compact p{-webkit-line-clamp:1}
.cx{display:flex;gap:4px;align-items:center;flex:none}.cx em{font-style:normal;font-size:9.5px;padding:1px 6px;border-radius:5px;background:var(--ctl);border:1px solid var(--border-subtle);color:var(--text-secondary)}
.stb{padding:2px 5px;border:0;background:none;color:var(--text-secondary);opacity:0;font-size:14px}.fcard:hover .stb,.stb.on{opacity:1}.stb.on{color:#fbbf24}.stb:hover{background:rgba(148,163,184,.15)}
.empty{padding:60px 20px;text-align:center;border:1px dashed var(--border-subtle);border-radius:16px;color:var(--text-secondary);margin-top:20px}
.wbt{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:12px;padding:14px;border-radius:16px;border:1px solid var(--border-subtle);background:var(--bg-card);margin-bottom:16px}.wbt .l{display:flex;gap:12px;align-items:center}.wbt h2{margin:0;font-size:16px;display:inline}.wbt .r{display:flex;gap:8px;flex-wrap:wrap}
.cpill{font-size:10.5px;font-weight:600;text-transform:uppercase;letter-spacing:.06em;padding:2px 8px;border-radius:6px;background:var(--ctl);border:1px solid var(--border-subtle);color:var(--text-secondary);margin-left:8px}
#xWbStar.on{color:#fbbf24;border-color:rgba(251,191,36,.4)}#xWbStar.on svg{fill:#fbbf24}.wbt button{display:flex;align-items:center;gap:6px}
#xCmd{position:fixed;inset:0;display:none;align-items:flex-start;justify-content:center;padding:11vh 16px;background:rgba(0,0,0,.7);backdrop-filter:blur(6px);z-index:70}
.cm{width:100%;max-width:580px;border-radius:16px;background:var(--bg-elevated);border:1px solid var(--border-subtle);box-shadow:0 30px 80px rgba(0,0,0,.5);overflow:hidden}.cm .ih{display:flex;align-items:center;gap:10px;padding:14px 16px;border-bottom:1px solid var(--border-subtle)}.cm input{flex:1;border:0;background:none;padding:0;font-size:14px}
#xCmdRes{max-height:320px;overflow-y:auto;padding:8px;display:flex;flex-direction:column;gap:4px}.cr{display:flex;align-items:center;gap:12px;text-align:left;border:0;background:none;padding:8px 10px;border-radius:12px}.cr.on,.cr:hover{background:rgba(var(--accent-rgb),.14)}
.cm .ft{padding:10px 16px;border-top:1px solid var(--border-subtle);display:flex;justify-content:space-between;font-size:11px;color:var(--text-secondary);background:rgba(0,0,0,.18)}.cm .ft a{color:var(--accent-hex);cursor:pointer}
#xToasts{position:fixed;right:16px;bottom:16px;z-index:80;display:flex;flex-direction:column;gap:8px;max-width:380px;pointer-events:none}
.toast{display:flex;gap:12px;align-items:flex-start;padding:12px;border-radius:14px;background:var(--bg-elevated);border:1px solid var(--border-subtle);box-shadow:0 20px 40px rgba(0,0,0,.4);opacity:0;transform:translateY(8px);transition:.22s;pointer-events:auto;font-size:12px;white-space:pre-wrap;word-break:break-word}.toast.in{opacity:1;transform:none}.toast b{font-size:12px}
/* module content (legacy classes, restyled) */
button,input,select,textarea{font:inherit;color:var(--text-primary);background:var(--ctl);border:1px solid var(--border-subtle);border-radius:10px;padding:8px 12px;outline:none}
input:focus,select:focus,textarea:focus{border-color:rgba(var(--accent-rgb),.6)}button{cursor:pointer;transition:background .15s,filter .15s,transform .1s}button:hover{background:var(--ctl-h)}button:active{transform:scale(.98)}
button.pri{background:var(--accent-hex);color:#050810;border:0;font-weight:600}button.pri:hover{background:var(--accent-hex);filter:brightness(1.1)}
input[type=color]{padding:2px;height:34px;cursor:pointer}input[type=range]{padding:0}input[type=checkbox]{accent-color:var(--accent-hex)}select option{background:#0f172a;color:#f8fafc}
.card{background:var(--bg-card);border:1px solid var(--border-subtle);border-radius:16px;padding:18px;box-shadow:inset 0 1px 0 rgba(255,255,255,.05)}
.grid{display:grid;gap:16px;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));margin-bottom:16px}
.bar{height:6px;border-radius:4px;background:rgba(100,116,139,.25);margin:10px 0}.bar i{display:block;height:100%;border-radius:4px;background:var(--accent-hex)}
table{width:100%;border-collapse:collapse}th,td{text-align:left;padding:8px 10px;border-bottom:1px solid var(--border-subtle);font-size:13px}th{color:var(--text-secondary);font-weight:500;position:sticky;top:-1px;background:var(--bg-elevated)}tr:hover td{background:rgba(148,163,184,.06)}
pre,.mono,textarea{font:12.5px 'JetBrains Mono',Consolas,monospace}pre{margin:0;white-space:pre-wrap}h2,h3{margin:4px 0}
.tb{display:flex;gap:10px;margin-bottom:14px;align-items:center;flex-wrap:wrap}.sc{max-height:calc(100vh - 300px);overflow:auto}
.row{padding:6px 8px;border-radius:8px;cursor:pointer;font-size:13px;word-break:break-all}.row:hover{background:rgba(148,163,184,.1)}
.chip{font-size:12px;padding:3px 10px;border-radius:12px;background:rgba(var(--accent-rgb),.14);color:var(--accent-hex);border:1px solid rgba(var(--accent-rgb),.34);white-space:nowrap}
.pal{position:fixed;inset:0;background:rgba(0,0,0,.7);backdrop-filter:blur(6px);display:grid;place-items:start center;padding-top:15vh;z-index:90}.pal .card{width:min(420px,90vw);background:var(--bg-elevated)}
.sw{width:26px;height:26px;border-radius:50%;padding:0;border:2px solid var(--border-subtle)}.sw:hover{transform:scale(1.12);background:inherit}
@media(max-width:1250px){#xNet,.hl .sub{display:none}}@media(max-width:980px){#xCmdBtn{width:44px!important}#xCmdBtn span:not(.kbd){display:none}#xCmdBtn .kbd{display:none}.crumb{display:none}}@media(max-width:760px){#xSide:not(.off){position:absolute;z-index:40;height:calc(100% - 56px);top:56px}#xMain{padding:14px}}

/* v11 look: shine, customisation hooks, window bar */
:root{--r:16px;--blur:24px;--glow:.5;--shine:.07;--cardop:.72;--accent2:#818cf8;--card-rgb:17,25,42;--sbw:256px;--font:'Segoe UI Variable','Segoe UI',Inter,system-ui,sans-serif}
html.midnight-theme{--card-rgb:10,14,23}html.slate-theme{--card-rgb:30,41,59}html.light-theme{--card-rgb:255,255,255}
html:root,html.midnight-theme,html.slate-theme,html.light-theme{--bg-card:rgba(var(--card-rgb),var(--cardop))}
body{font-family:var(--font)}
#xBg{position:fixed;inset:-20px;z-index:-1;background-size:cover;background-position:center;pointer-events:none}
#xBg.anim{background-size:300% 300%;animation:bgmove 32s ease infinite}@keyframes bgmove{0%,100%{background-position:0 50%}50%{background-position:100% 50%}}
header{position:relative;background-image:linear-gradient(180deg,rgba(255,255,255,.05),transparent);padding-right:0}
header:after{content:"";position:absolute;left:0;right:0;bottom:-1px;height:1px;background:linear-gradient(90deg,transparent,rgba(var(--accent-rgb),calc(var(--glow)*.9)),transparent);pointer-events:none}
.card,.tcard,.fcard,.dock,.wbt,.toast,.cm,.pal .card{border-radius:var(--r)}
.card,.dock,.wbt,.fcard{background-image:linear-gradient(180deg,rgba(255,255,255,var(--shine)),transparent 45%);-webkit-backdrop-filter:blur(var(--blur)) saturate(135%);backdrop-filter:blur(var(--blur)) saturate(135%)}
.tcard{-webkit-backdrop-filter:blur(var(--blur));backdrop-filter:blur(var(--blur))}
.fcard:hover{box-shadow:inset 0 1px 0 rgba(255,255,255,.14),0 16px 32px -10px rgba(var(--accent-rgb),calc(var(--glow)*.55))}
.tcard:hover{box-shadow:0 12px 30px -10px rgba(var(--cc),calc(var(--glow)*.6))}
body.gbtn button.pri,body.gbtn button.pri:hover{background:linear-gradient(135deg,var(--accent-hex),var(--accent2))}body.gbtn button.pri{box-shadow:0 6px 18px -6px rgba(var(--accent-rgb),calc(var(--glow)*.9))}
button{border-radius:calc(var(--r)*.65)}input,select,textarea{border-radius:calc(var(--r)*.6)}
.hdr-compact header{height:44px}
#xSide{width:var(--sbw)}#xSide.off{width:0}.sfw,#xNav,.sf{min-width:var(--sbw)}
body.cs-solid .card,body.cs-solid .dock,body.cs-solid .wbt,body.cs-solid .fcard{background-color:var(--bg-elevated);background-image:none;-webkit-backdrop-filter:none;backdrop-filter:none}
body.cs-outline .card,body.cs-outline .dock,body.cs-outline .wbt,body.cs-outline .fcard,body.cs-outline .tcard{background:transparent;box-shadow:none;border-color:rgba(var(--accent-rgb),.35);-webkit-backdrop-filter:none;backdrop-filter:none}
body.no-anim *,body.no-anim *:before,body.no-anim *:after{transition:none!important;animation:none!important}
#xHome.hide-tel .tg,#xHome.hide-dock .dock,#xHome.hide-pills .pills{display:none}
.logo:not(.wl){display:grid;place-items:center;padding:0;overflow:hidden}.logo.w10{gap:3px}.logo.w10 i{border-radius:0}
.dragfill{flex:1;align-self:stretch;min-width:24px}
.wc{display:flex;align-items:stretch;align-self:stretch;margin-left:6px}
.wcb{width:46px;height:100%;padding:0;border:0;border-radius:0!important;background:transparent;color:var(--text-secondary);display:grid;place-items:center;transition:background .15s,color .15s}
.wcb svg{width:12px;height:12px;stroke:currentColor;fill:none;stroke-width:1.2;stroke-linecap:round;stroke-linejoin:round}
.wcb:hover{background:rgba(148,163,184,.2);color:var(--text-primary)}.wcb.x:hover{background:#e81123;color:#fff}.wcb.on{color:var(--accent-hex)}.wcb.on svg{fill:rgba(var(--accent-rgb),.3)}
.lgp{display:flex;flex-wrap:wrap;gap:6px}.lgp button{width:34px;height:34px;padding:0;display:grid;place-items:center}.lgp button.on{border-color:var(--accent-hex);background:rgba(var(--accent-rgb),.18)}
.sec-mini{font-size:11px;color:var(--text-secondary);margin:10px 0 2px;text-transform:uppercase;letter-spacing:.07em}
</style></head><body><div id=xBg></div><header class="glass">
<div class=hl><button id=xSbt class=ibtn title="Toggle sidebar"><i data-lucide="panel-left" class=ico>☰</i></button><div id=xLogo class=logo onclick="go('ov')"></div>
<div class=pywebview-drag-region style="min-width:0"><div style="display:flex;align-items:center;gap:8px"><span id=xTitle class=ttl onclick="go('ov')">Windows 11 Toolbox</span><span id=xCrumb class=crumb>Overview &amp; Health</span></div><div id=xSub class=sub>Network, system &amp; file tools in one place</div></div></div>
<div id=xDrag class="pywebview-drag-region dragfill"></div>
<div class=hr>
<span class=chip id=nd style="display:none;cursor:pointer;background:rgba(245,158,11,.15);color:#fbbf24;border-color:rgba(245,158,11,.4)" onclick="go('nw')"></span>
<span class=chip id=al style="display:none;background:rgba(239,68,68,.15);color:#fca5a5;border-color:rgba(239,68,68,.4)"></span>
<div class="pill mono" id=xNet title="Live network throughput"><span style=color:#22d3ee>&darr; <b id=xDn>0 KB/s</b></span><span style=opacity:.4>|</span><span style=color:#818cf8>&uarr; <b id=xUp>0 KB/s</b></span></div>
<button id=xCmdBtn class=pill style="width:210px;justify-content:space-between;color:var(--text-secondary)"><span style="display:flex;gap:8px;align-items:center"><i data-lucide="search" class=ico>🔍</i><span>Command palette...</span></span><span class=kbd>Ctrl K</span></button>
<div class="pill ok" id=xAdm title="Whether the toolbox runs with administrator rights"><span class=dot></span><span id=xAdmT>...</span></div>
<button id=xThemeB class=pill title="Cycle theme"><span id=xThemeI></span><span id=xThemeL>Mica Dark</span></button>
<button class=ibtn onclick="go('st')" title="Settings"><i data-lucide="settings" class=ico>⚙</i></button></div>
<div class=wc id=xWc>
<button id=xWcPin class="wcb frame" title="Keep on top"><svg viewBox="0 0 12 12"><path d="M7.6 1.4l3 3-1.6 1-1 2.6-1.1-1.1-2.3 2.3-.8-.8 2.3-2.3-1.1-1.1 2.6-1z"/></svg></button>
<button id=xWcFs class=wcb title="Full screen"><svg viewBox="0 0 12 12"><path d="M1.5 4.5v-3h3M10.5 4.5v-3h-3M1.5 7.5v3h3M10.5 7.5v3h-3"/></svg></button>
<button id=xWcMin class="wcb frame" title="Minimize"><svg viewBox="0 0 12 12"><path d="M2 6h8"/></svg></button>
<button id=xWcMax class="wcb frame" title="Maximize"><svg viewBox="0 0 12 12"><rect x="2" y="2" width="8" height="8" rx="1.2"/></svg></button>
<button id=xWcX class="wcb x frame" title="Close"><svg viewBox="0 0 12 12"><path d="M2.5 2.5l7 7M9.5 2.5l-7 7"/></svg></button></div></header>
<div class=shell>
<aside id=xSide><div class=sfw><input id=xFilter placeholder="Filter modules...  ( / )"><button id=xFilterX class=x>&#10005;</button></div><nav id=xNav></nav><div class=sf><span id=xCount></span><span class=mono id=xBuild></span></div></aside>
<main id=xMain><div class=wrap>
<div id=xHome>
<div class=hd><div><h2>System Telemetry &amp; Quick Controls</h2><div class=sub>Live data from this PC &bull; click a card to open its tool</div></div><div style="display:flex;gap:8px"><div class=seg id=xDen><button data-d=comfortable>Comfortable</button><button data-d=compact>Compact</button></div><div class=seg id=xVm><button data-v=categorized>Categorized</button><button data-v=alpha>A&ndash;Z All</button></div></div></div>
<div class=tg id=xHero></div>
<div class=dock><div class=dk><b style="display:flex;gap:8px;align-items:center;color:var(--accent-hex)"><i data-lucide="zap" class=ico>⚡</i><span style=color:var(--text-primary)>Smart Quick-Action Dock</span></b><div class=bs id=xDock></div></div><div id=xMac style=display:none><div class=sub id=xMacL style="margin-bottom:4px;font-family:Consolas,monospace"></div><div class=macb><i id=xMacBar></i></div></div></div>
<div class=pills id=xPills></div><div id=xSecs></div>
<div id=xEmpty class=empty style=display:none><h3>No matching modules found</h3><div class=sub style="margin:6px 0 14px">Reset the filters or search for another tool.</div><button id=xEmptyB class=pri>Reset all filters</button></div>
</div>
<div id=xWb style=display:none><div class=wbt><div class=l><button id=xWbBack><i data-lucide="arrow-left" class=ico>←</i> Back to Overview</button><div id=xWbIc></div><div><h2 id=xWbT></h2><span id=xWbC class=cpill></span><div class=sub id=xWbD style=margin-top:2px></div></div></div><div class=r><button id=xWbCopy title="Copy the text output of this tool">Copy output</button><button id=xWbSave title="Save the text output to a file">Save output</button><button id=xWbAsk title="Ask Vision to explain the output">Ask Vision</button><button id=xWbNat style=display:none title="Open the matching built-in Windows tool"><i data-lucide="external-link" class=ico>↗</i> Open Windows tool</button><button id=xWbStar></button></div></div><div id=xWbBody></div></div>
</div></main></div>
<div id=xCmd><div class=cm><div class=ih><i data-lucide="search" class=ico style=color:var(--accent-hex)>🔍</i><input id=xCmdIn placeholder="Search all tools, or press Alt+Enter to search Google..."><span class=kbd>ESC</span></div><div id=xCmdRes></div><div class=ft><span><span class=kbd>&uarr;&darr;</span> Navigate &nbsp; <span class=kbd>Enter</span> Open</span><a id=xCmdG>Search Google &nearr;</a></div></div></div>
<div id=xToasts></div>
<script src="https://cdn.jsdelivr.net/npm/lucide@0.462.0/dist/umd/lucide.min.js"></script>
<script>
const T="__T__",$=i=>document.getElementById(i);
const E=s=>String(s).replace(/[&<>]/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;"}[c]));
const B=n=>n>1e9?(n/1e9).toFixed(1)+" GB":n>1e6?(n/1e6).toFixed(0)+" MB":(n/1e3|0)+" KB";
const api=async(p,b)=>{const r=await fetch("/api/"+p,{method:b?"POST":"GET",headers:{"X-Token":T,"Content-Type":"application/json"},body:b?JSON.stringify(b):undefined});const j=await r.json();if(j&&j.error){if(j.error!="Toolbox is locked")alert(j.error);throw j.error}return j};
const sp=a=>`<svg viewBox="0 0 120 30" style="width:100%;height:30px"><polyline fill=none stroke=#38bdf8 stroke-width=1.5 points="${a.map((v,i)=>i*3+","+(30-v*.28)).join(" ")}"/></svg>`,H={cpu:[],mem:[]};
function diag(el){el.innerHTML=`<div class=tb><button class=pri id=b>Run diagnostics</button><span style=color:var(--m)>Temperature and fan speed only appear if your hardware exposes them to Windows.</span></div><div class=grid id=g></div>`;
$("b").onclick=async()=>{$("b").textContent="Running...";const r=await api("diag");$("b").textContent="Run again";$("g").innerHTML=Object.entries(r).map(([k,v])=>`<div class=card><b>${k}</b><pre style=margin-top:8px>${E(v)}</pre></div>`).join("")}}
const kill=async p=>{if(confirm("End process "+p+"?"))await api("kill",{pid:p})};
function tm(el){el.innerHTML=`<div class="card sc"><table><thead><tr><th>PID<th>Name<th>CPU %<th>Memory<th></thead><tbody id=pl></tbody></table></div>`;
const f=async()=>{$("pl").innerHTML=(await api("procs")).map(p=>`<tr><td>${p[0]}<td>${E(p[1])}<td>${p[2].toFixed(1)}<td>${B(p[3])}<td><button onclick=kill(${p[0]})>End Task</button>`).join("")};f();const i=setInterval(f,3000);return()=>clearInterval(i)}
let TS=[{sh:"cmd",cwd:"",log:""}],ta=0;
function term(el){const add=k=>`TS.push({sh:'${k}',cwd:'',log:''});ta=TS.length-1;go('tr')`;
el.innerHTML=`<div class=tb>${TS.map((t,i)=>`<button ${i==ta?"class=pri":""} onclick="ta=${i};go('tr')">${t.sh=="ps"?"PowerShell":"cmd"} ${i+1}</button>`).join("")}<button onclick="${add("cmd")}">+ cmd</button><button onclick="${add("ps")}">+ PowerShell</button></div><div class=card><pre id=to class=sc style="height:calc(100vh - 380px)"></pre><div class=tb style="margin:12px 0 0"><span id=pr class=mono></span><input id=ti class=mono style=flex:1></div></div>`;
const t=TS[ta],o=$("to"),i=$("ti"),P=()=>{$("pr").textContent=t.cwd+(t.sh=="ps"?" PS>":">")};o.textContent=t.log;i.focus();
if(!t.cwd)api("cmd",{cmd:"cd .",cwd:""}).then(r=>{t.cwd=r.cwd;P()});else P();
i.onkeydown=async e=>{if(e.key!="Enter")return;const c=i.value;i.value="";if(c=="cls"||c=="clear"){t.log="";o.textContent="";return}
t.log+=t.cwd+"> "+c+"\n";o.textContent=t.log;const r=await api("cmd",{cmd:c,cwd:t.cwd,sh:t.sh});t.cwd=r.cwd;t.log+=r.out;o.textContent=t.log;P();o.scrollTop=1e9}}
let pk=[],last=0;const hx=async n=>{$("hx").textContent=(await api("pkt?n="+n)).hex};
function cap(el){el.innerHTML=`<div class=tb><button class=pri id=cs>Start capture</button><button id=cx>Stop</button><button id=cc>Clear</button><button id=cd>Save .pcap</button><input id=cf placeholder="Filter: ip, protocol, port..." style=flex:1><span id=cm style=color:var(--m)></span><span id=ps style=color:var(--m)></span></div><div class="card sc"><table><thead><tr><th>#<th>Time<th>Source<th>Destination<th>Proto<th>Len<th>Info</thead><tbody id=cb></tbody></table></div><pre id=hx class=card style="margin-top:14px;max-height:200px;overflow:auto">Click a packet to see its bytes. Double-click to follow that connection.</pre>`;
const draw=()=>{const f=$("cf").value.toLowerCase();$("ps").textContent=Object.entries(pk.reduce((a,p)=>(a[p[4]]=(a[p[4]]||0)+1,a),{})).map(e=>e.join(" ")).join("  |  ");$("cb").innerHTML=pk.filter(p=>f.split(" ").every(t=>p.join(" ").toLowerCase().includes(t))).slice(-300).map(p=>`<tr class=mono onclick=hx(${p[0]}) ondblclick=fol(${p[0]})><td>${p[0]}<td>${p[1]}<td>${p[2]}<td>${p[3]}<td>${p[4]}<td>${p[5]}<td>${E(p[6])}`).join("")};
$("cs").onclick=async()=>{const r=await api("capstart",{});$("cm").textContent="Capturing on "+r.ip};$("cx").onclick=()=>{api("capstop",{});$("cm").textContent="Stopped"};
$("cc").onclick=()=>{pk=[];draw()};$("cd").onclick=async()=>{const r=await fetch("/api/pcap",{headers:{"X-Token":T}}),a=document.createElement("a");a.href=URL.createObjectURL(await r.blob());a.download="capture.pcap";a.click()};$("cf").oninput=draw;window.fol=n=>{const p=pk.find(x=>x[0]==n);if(p){$("cf").value=p[2]+" "+p[3];draw()}};draw();
const i=setInterval(async()=>{const r=await api("cap?since="+last);if(r.p.length){last=r.p[r.p.length-1][0];pk=pk.concat(r.p).slice(-2000);draw()}},1000);return()=>clearInterval(i)}
function dev(el){el.innerHTML=`<div class=tb><button class=pri id=b>Scan network</button><span id=m style=color:var(--m)></span></div><div class="card sc"><table><thead><tr><th>IP<th>MAC<th>Hostname<th>Vendor<th></thead><tbody id=t></tbody></table></div>`;
$("b").onclick=async()=>{$("m").textContent="Scanning (about 15 s)...";const r=await api("scan");$("m").textContent=r.length+" devices found";$("t").innerHTML=r.map(d=>`<tr><td>${d[0]}<td class=mono>${d[1]}<td>${E(d[2])}<td>${E(d[3])}<td><button onclick="WK('${d[1]}')">Wake</button>`).join("")}}
function wifi(el){el.innerHTML=`<div class=tb><button class=pri id=b>Scan nearby networks</button><span style=color:var(--m)>Windows has no monitor mode, so this lists visible networks (signal, channel, security) instead of raw frames.</span></div><div class=card style="margin-bottom:16px"><pre id=cur>Press scan.</pre></div><div class="card sc"><table><thead><tr><th>SSID<th>Security<th>BSSID<th>Signal<th>Ch</thead><tbody id=t></tbody></table></div>`;
$("b").onclick=async()=>{const r=await api("wifi");$("cur").textContent=r.cur;$("t").innerHTML=r.nets.map(n=>`<tr><td>${E(n[0])}<td>${E(n[1])}<td class=mono>${n[2]}<td>${n[3]}%<td>${n[4]}`).join("")}}
function bt(el){el.innerHTML=`<div class=tb><button class=pri id=b>Refresh</button><button id=s>Open Bluetooth settings</button></div><div class="card sc"><table><thead><tr><th>Device<th>Status</thead><tbody id=t></tbody></table></div>`;
const f=async()=>{$("t").innerHTML=(await api("bt")).map(d=>`<tr><td>${E(d.FriendlyName)}<td>${d.Status}`).join("")};$("b").onclick=f;$("s").onclick=()=>api("btset",{});f()}
let it=[],cur="",opened="";
const show=r=>{it=r;$("ls").innerHTML=it.map((x,i)=>`<div class=row onclick=pick(${i})>${x[1]?"&#128193;":"&#128196;"} ${E(x[0])}</div>`).join("")};
const lsd=async p=>{const r=await api("ls?path="+encodeURIComponent(p));cur=r.path;$("p").value=cur;show([["..",true,r.parent],...r.items])};
const pick=async i=>{const x=it[i];if(x[1])return lsd(x[2]);if(/\.(png|jpe?g|gif|webp|bmp|pdf)$/i.test(x[2])){const p=await api("prev?path="+encodeURIComponent(x[2]));opened="";$("fn").textContent=x[2];$("ed").style.display="none";$("pv").innerHTML=p.type=="pdf"?`<iframe src="${p.url}" style="width:100%;height:calc(100vh - 380px);border:0"></iframe>`:`<img src="${p.url}" style="max-width:100%;max-height:calc(100vh - 380px)">`;return}
const r=await api("read?path="+encodeURIComponent(x[2]));opened=x[2];$("fn").textContent=x[2];$("ed").style.display="";$("pv").innerHTML="";$("ed").value=r.text};
function files(el){el.innerHTML=`<div class=tb><input id=p class=mono style=flex:1><button id=gb>Go</button><button id=hs>Hosts file</button><input id=q placeholder="Search..."><label><input type=checkbox id=ct> in contents</label><button id=sq>Search</button></div><div style="display:grid;grid-template-columns:1fr 1.4fr;gap:16px"><div class="card sc" id=ls></div><div class=card><div class=tb><b id=fn style=flex:1;word-break:break-all>No file open</b><button class=pri id=sv>Save</button></div><textarea id=ed style="width:100%;height:calc(100vh - 380px)"></textarea><div id=pv></div></div></div>`;
$("gb").onclick=()=>lsd($("p").value);$("hs").onclick=async()=>{opened="C:\\Windows\\System32\\drivers\\etc\\hosts";$("fn").textContent=opened;$("ed").value=(await api("read?path="+encodeURIComponent(opened))).text};$("p").onkeydown=e=>e.key=="Enter"&&lsd($("p").value);
$("sq").onclick=async()=>{$("sq").textContent="...";try{show(await api("find?root="+encodeURIComponent(cur)+"&q="+encodeURIComponent($("q").value)+"&c="+($("ct").checked?1:0)))}finally{$("sq").textContent="Search"}};
$("sv").onclick=async()=>{if(opened){await api("write",{path:opened,text:$("ed").value});$("sv").textContent="Saved";setTimeout(()=>$("sv").textContent="Save",1200)}};lsd(cur)}
const jl=()=>{const f=async()=>{const r=await api("job"),o=$("jl");if(o){o.textContent=r.log||"No output yet.";o.scrollTop=1e9}};f();const i=setInterval(f,1500);return()=>clearInterval(i)};
const AP=["PowerToys","7-Zip","VLC","VS Code","Everything","Notepad++","Wireshark"];
function apps(el){el.innerHTML=`<div class=tb><button class=pri id=b>Install selected</button><button id=uc>Check for updates</button><button id=ua>Update all apps</button><span style=color:var(--m)>Uses winget. Some installers may show an admin prompt.</span></div><div class=grid>${AP.map(k=>`<label class=card style=cursor:pointer><input type=checkbox class=ap value="${k}" checked> <b>${k}</b></label>`).join("")}</div><div class=card><pre id=jl class=sc style=height:260px></pre></div>`;
$("b").onclick=()=>{const ids=[...document.querySelectorAll(".ap:checked")].map(x=>x.value);if(ids.length)api("install",{ids})};$("uc").onclick=()=>api("maint",{keys:["upcheck"]});$("ua").onclick=()=>api("maint",{keys:["upall"]});return jl()}
const MT=[["dns","Flush DNS cache","Clears the DNS resolver cache."],["winsock","Reset Winsock catalog","Fixes broken network stacks. Restart afterwards."],["sfc","SFC /scannow","Scans and repairs system files. Can take 10+ minutes."],["dism","DISM RestoreHealth","Repairs the Windows component image."],["restore","Create restore point","Safety net before risky changes (Windows allows one per 24 h)."],["spooler","Reset print spooler","Clears stuck print jobs."],["ctxclassic","Classic right-click menu","Brings back the full Windows 10 style menu. Restarts Explorer."],["ctxmodern","Windows 11 right-click menu","Undoes the classic menu. Restarts Explorer."]];
function maint(el){el.innerHTML=`<div class=tb><button onclick="api('maint',{keys:['dns','winsock']})">Preset: Network fix</button><button onclick="api('maint',{keys:['restore','sfc','dism']})">Preset: Full repair</button><span style=color:var(--m)>Winsock reset, SFC, DISM and restore points need Administrator.</span></div><div class=grid>${MT.map(m=>`<div class=card><b>${m[1]}</b><div style="color:var(--m);margin:6px 0 12px">${m[2]}</div><button class=pri onclick="api('maint',{keys:['${m[0]}']})">Run</button></div>`).join("")}</div><div class=card><pre id=jl class=sc style=height:260px></pre></div>`;return jl()}
function rm(el){el.innerHTML=`<div class=tb><button class=pri id=b>End selected</button><button id=r>Refresh</button><span style=color:var(--m)>Your own apps only, biggest first. System processes are protected. Nothing is pre-selected.</span></div><div class="card sc"><table><tbody id=t></tbody></table></div>`;
const f=async()=>{$("t").innerHTML=(await api("ram")).map(p=>`<tr><td><input type=checkbox class=rk value=${p[0]}><td>${E(p[1])}<td>${p[0]}<td>${B(p[2])}`).join("")};
$("r").onclick=f;$("b").onclick=async()=>{const ids=[...document.querySelectorAll(".rk:checked")].map(x=>x.value);if(ids.length&&confirm("End "+ids.length+" processes? Unsaved work in them will be lost.")){for(const p of ids)await api("kill",{pid:p}).catch(()=>0);f()}};f()}
function nt(el){el.innerHTML=`<div class=tb><input id=h value=google.com style=flex:1><button id=n1>Ping</button><button id=n2>Traceroute</button><button id=n3>DNS</button><button id=n4>Port scan (LAN only)</button><button id=n6>Who uses port</button><button class=pri id=n5>Speed test</button></div><div class=card><pre id=o class=sc style=height:60vh></pre></div>`;
[["n1","ping"],["n2","trace"],["n3","dns"],["n4","ports"],["n5","speed"]].map(([i,k])=>$(i).onclick=async()=>{$("o").textContent="Running...";$("o").textContent=await api("nt?k="+k+"&h="+encodeURIComponent($("h").value))});$("n6").onclick=async()=>{$("o").textContent=await api("port?p="+(parseInt($("h").value)||0))}}
const RP=[["startup","Startup apps"],["startset","Startup settings"],["services","Services"],["events","Errors (48 h)"],["drivers","Drivers"],["battery","Battery report"],["tempscan","Scan temp files"],["tempclean","Clean temp files"]];
function rp(el){el.innerHTML=`<div class=tb>${RP.map(r=>`<button data-k=${r[0]}>${r[1]}</button>`).join("")}</div><div class=card><pre id=o class=sc style=height:62vh></pre></div>`;
el.querySelectorAll("button").forEach(b=>b.onclick=async()=>{if(b.dataset.k=="tempclean"&&!confirm("Delete files in your Temp folder?"))return;$("o").textContent="Running...";$("o").textContent=await api("rep?k="+b.dataset.k)})}
let msgs=[];
let aiTab="chat",vPlan=[],vSay="",vRes=[],vGoal="",vSpeak=false;
const SRX=window.SpeechRecognition||window.webkitSpeechRecognition;
const say=t=>{if(!vSpeak||!window.speechSynthesis)return;speechSynthesis.cancel();speechSynthesis.speak(new SpeechSynthesisUtterance(String(t).slice(0,700)))};
const listen=cb=>{if(!SRX){toast("Voice input isn't available in this window","Use Windows dictation (Win+H) in the text box instead");return}const r=new SRX();r.lang=navigator.language||"en-US";r.onresult=e=>cb(e.results[0][0].transcript);r.onerror=e=>toast("Voice input stopped",e.error);r.start();toast("Listening...","Browser speech recognition may use an online service")};
const AIT={
chat:p=>{p.innerHTML=`<div class=card><div class=tb><span style=color:var(--m);flex:1>Chat with a local model</span><label><input type=checkbox id=spk ${vSpeak?"checked":""}> Speak replies</label><button id=mk title="Speak your question">🎤</button><input id=md class=mono style=width:150px></div><pre id=cl2 class=sc style="height:calc(100vh - 470px)"></pre><div class=tb style="margin:12px 0 0"><input id=ci style=flex:1 placeholder="Ask Vision..."></div></div>`;$("md").value=LS("mdl","llama3.2:3b");
const L=()=>{$("cl2").textContent=msgs.map(m=>(m.role=="user"?"You: ":"Vision: ")+m.content).join("\n\n");$("cl2").scrollTop=1e9};L();
const send=async v=>{if(!v)return;msgs.push({role:"user",content:v});$("ci").value="";L();const r=await api("chat",{model:$("md").value,msgs});msgs.push({role:"assistant",content:r.text});L();say(r.text)};
$("ci").onkeydown=e=>{if(e.key=="Enter")send(e.target.value)};$("spk").onchange=e=>{vSpeak=e.target.checked};$("mk").onclick=()=>listen(send)},
do:p=>{p.innerHTML=`<div class=card><div style="color:var(--m);margin-bottom:8px">Say what you want, for example "my internet is slow", "free up memory" or "why is my PC hot?". Vision proposes steps. Nothing runs until you press Run on that step.</div><div class=tb><input id=vg style=flex:1 placeholder="What do you want to do?"><button id=vmk title="Speak">🎤</button><button class=pri id=vgo>Make a plan</button></div><div id=vsay style="margin:10px 0"></div><div id=vst></div><div class=tb style="margin-top:12px"><button id=vcont>Continue with these results</button><button id=vclr>Start over</button></div></div>`;$("vg").value=vGoal;
const draw=()=>{$("vsay").textContent=vSay;$("vst").innerHTML=vPlan.map((s,i)=>`<div class=card style="margin-bottom:10px"><div style="display:flex;gap:10px;align-items:center"><span class=chip>${s.kind=="fix"?"Changes something":s.kind=="nav"?"Opens a tool":"Read-only"}</span><b style=flex:1>${E(s.label)}${s.arg&&s.kind=="fix"&&s.a!="fix_end"?" ("+E(s.arg)+")":""}</b><button class=pri onclick="VR(${i})">${s.kind=="nav"?"Open":"Run"}</button><button onclick="VS(${i})">Skip</button></div><div class=sub style="margin:6px 0">${E(s.why)}</div><pre id=vo${i} class=sc style=max-height:160px>${E(s.out||"")}</pre></div>`).join("")};
const plan=async()=>{vGoal=$("vg").value.trim();if(!vGoal)return;$("vsay").textContent="Vision is thinking (a local model can take a moment)...";const r=await api("vplan",{goal:vGoal,model:LS("mdl","llama3.2:3b"),results:vRes,tools:Object.keys(IC).filter(active).map(k=>k+"="+V[k].t).join("; ")});vSay=r.say||"";vPlan=r.steps;draw();say(vSay)};
window.VR=async i=>{const s=vPlan[i];if(s.kind=="nav"){go(s.arg);return}if(s.kind=="fix"&&!confirm("Run: "+s.label+"?"))return;$("vo"+i).textContent="Running...";const o=await api("vrun",{a:s.a,arg:s.arg});s.out=o;$("vo"+i).textContent=o;vRes.push({label:s.label,out:o})};
window.VS=i=>{vPlan.splice(i,1);draw()};$("vgo").onclick=plan;$("vg").onkeydown=e=>{if(e.key=="Enter")plan()};$("vmk").onclick=()=>listen(t=>{$("vg").value=t;plan()});$("vcont").onclick=plan;$("vclr").onclick=()=>{vPlan=[];vSay="";vRes=[];vGoal="";AIT.do(p)};draw()},
files:p=>{p.innerHTML=`<div class=card><div style="color:var(--m);margin-bottom:8px">Ask questions about your own notes, logs or documents. Vision finds the relevant parts and answers from them. Nothing leaves this PC.</div><div class=tb><input id=fp class=mono placeholder="A file or folder, e.g. C:\\Logs or C:\\Users\\you\\Documents\\notes.txt" style=flex:1></div><div class=tb><input id=fq style=flex:1 placeholder="Your question"><button id=fmk title="Speak">🎤</button><button class=pri id=fa>Ask</button></div><pre id=fo class=sc style="height:42vh"></pre><div class=sub id=fs></div></div>`;
const go2=async()=>{$("fo").textContent="Reading and thinking...";$("fs").textContent="";const r=await api("vdoc",{path:$("fp").value,q:$("fq").value,model:LS("mdl","llama3.2:3b")});$("fo").textContent=r.answer;$("fs").textContent=r.sources.length?"Sources: "+r.sources.join(", "):"";say(r.answer)};
$("fa").onclick=go2;$("fq").onkeydown=e=>{if(e.key=="Enter")go2()};$("fmk").onclick=()=>listen(t=>{$("fq").value=t;go2()})},
shot:p=>{p.innerHTML=`<div class=card><div class=tb><input id=sq style=flex:1 placeholder="What do you want to know? (blank = describe the screen)"><input id=sm class=mono style=width:150px></div><div class=tb><input id=sp3 class=mono placeholder="Optional: an image file path instead of the screen" style=flex:1><select id=sdl><option value=0>No delay<option value=3 selected>3 s delay<option value=6>6 s delay</select><button class=pri id=sgo>Capture &amp; ask</button></div><div style="color:var(--m);margin-bottom:8px">Needs a vision-capable model, for example moondream (small), or llava / llama3.2-vision if your GPU can run them. The picture is analysed by Ollama on this PC and goes nowhere else. Use the delay to switch to the window you want checked.</div><pre id=so3 style=min-height:60px></pre><img id=sim style="max-width:100%;margin-top:10px;border-radius:10px;display:none"></div>`;$("sm").value=LS("vmodel","moondream");
$("sgo").onclick=async()=>{SVL("vmodel",$("sm").value);const d=+$("sdl").value;for(let i=d;i>0;i--){$("so3").textContent="Capturing in "+i+"...";await new Promise(r=>setTimeout(r,1000))}$("so3").textContent="Asking the model (can take a minute)...";const r=await api("vshot",{q:$("sq").value,model:$("sm").value,path:$("sp3").value});$("so3").textContent=r.answer;$("sim").src="data:image/png;base64,"+r.img;$("sim").style.display="";say(r.answer)}},
rep:p=>{p.innerHTML=`<div class=card><div class=tb><button class=pri id=rg>Write today's report</button><button id=rs>Write and send to Discord</button><button id=rsc>Schedule it daily at 20:00</button></div><div style="color:var(--m);margin-bottom:8px">Vision turns the last 24 hours (CPU, memory, network, crashes, changes) into a short plain-language report. Discord needs a webhook in Settings. Scheduled reports run while the toolbox is open (Scheduler has Start with Windows).</div><pre id=ro class=sc style="height:42vh">Press a button.</pre></div>`;
const run=async s=>{$("ro").textContent="Vision is writing (can take a minute)...";const t=await api("vreport",{send:s,model:LS("mdl","llama3.2:3b")});$("ro").textContent=t;say(t);if(s)toast("Sent to Discord (if a webhook is set)")};$("rg").onclick=()=>run(false);$("rs").onclick=()=>run(true);$("rsc").onclick=async()=>{await api("sched",{op:"add",task:"vreport",every:"daily",n:1,at:"20:00"});toast("Scheduled","See the Scheduler tool")}}};
function ai(el){const T=[["chat","Chat"],["do","Do things"],["files","My files"],["shot","Screen"],["rep","Daily report"]];el.innerHTML=`<div class=tb>${T.map(t=>`<button data-t=${t[0]} class="${t[0]==aiTab?"pri":""}">${t[1]}</button>`).join("")}<span style=color:var(--m)>Runs on this PC through Ollama.</span></div><div id=ap></div>`;el.querySelectorAll("[data-t]").forEach(b=>b.onclick=()=>{aiTab=b.dataset.t;ai(el)});return AIT[aiTab]($("ap"))}
function hd(el){el.innerHTML=`<div class=grid style="grid-template-columns:1.3fr 1fr"><div class=card><b>Shortcuts</b><div style="color:var(--m);margin:8px 0">Name a hand sign exactly as your hand tracking app reports it, then choose what it should do.</div><div class=tb><input id=hs1 placeholder="sign name, e.g. fist" class=mono style=flex:1><select id=ha1></select><button class=pri id=hadd>Add</button></div><table><thead><tr><th>Sign<th>Does<th></thead><tbody id=ht></tbody></table></div><div class=card><b>Connect your hand tracking app</b><div style="color:var(--m);margin:8px 0">Put <code>toolbox_hand_client.py</code> next to your app and call <code>trigger("fist")</code> whenever a sign is detected. It reads a private key from this file:</div><pre id=hk class=mono></pre><div class=sub style=margin-top:8px>Only programs running as you can read it, and only the safe actions in this list can be triggered (no commands, no file changes).</div></div></div>`;
let C={mapping:{},actions:{}};const f=async b=>{C=await api("handcfg",b||{});$("hk").textContent=C.file;const all={...C.actions,...Object.fromEntries(Object.keys(IC).filter(active).map(k=>["open:"+k,"Open tool: "+V[k].t]))};$("ha1").innerHTML=Object.entries(all).map(([k,v])=>`<option value="${k}">${E(v)}`).join("");
$("ht").innerHTML=Object.entries(C.mapping).map(([s,a])=>`<tr><td class=mono>${E(s)}<td>${E(all[a]||a)}<td><button onclick="HY('${E(s)}')">Test</button> <button onclick="HZ('${E(s)}')">Remove</button>`).join("")||"<tr><td colspan=3>No shortcuts yet."};
window.HY=async s=>toast(await api("handtest",{sign:s}));window.HZ=s=>{const m={...C.mapping};delete m[s];f({mapping:m})};$("hadd").onclick=()=>{const s=$("hs1").value.trim();if(s)f({mapping:{...C.mapping,[s]:$("ha1").value}})};f()}
const TW=[["telemetry","Disable telemetry (admin)"],["bing","Remove Bing from Start search"],["copilot","Turn off Copilot"],["suggest","Stop suggested apps and ads"],["adid","Disable advertising ID"],["activity","Stop activity history"],["ext","Show file extensions"],["hidden","Show hidden files"],["taskleft","Align taskbar to the left"],["glom","Never combine taskbar buttons"],["transp","Turn off transparency"],["gamebar","Turn off Game Bar capture"],["gamedvr","Turn off Game DVR recording"]];
function dbl(el){el.innerHTML=`<div class=tb><button class=pri id=a>Apply selected</button><button id=u>Undo selected</button><span style=color:var(--m)>A restore point is made first when applying. Sign out or restart to see every change.</span></div><div class=grid>${TW.map(t=>`<label class=card style=cursor:pointer><input type=checkbox class=tw value=${t[0]} checked> <b>${t[1]}</b></label>`).join("")}</div><div class=card><pre id=jl class=sc style=height:200px></pre></div>`;
const g=u=>{const keys=[...document.querySelectorAll(".tw:checked")].map(x=>x.value);if(keys.length)api("tweak",{keys,undo:u})};$("a").onclick=()=>g(0);$("u").onclick=()=>g(1);return jl()}
function da(el){el.innerHTML=`<div class=tb><input id=p class=mono style=flex:1 value="C:\\"><button class=pri id=b>Analyze</button><span id=m style=color:var(--m)></span></div><div class="card sc" id=t></div>`;
let L=[];const run=async p=>{$("m").textContent="Scanning (up to 40 s)...";const r=await api("du?path="+encodeURIComponent(p));$("m").textContent="";$("p").value=r.path;const mx=r.items[0]?r.items[0][1]||1:1;L=[["..",0,r.parent,true],...r.items];
$("t").innerHTML=L.map((x,i)=>`<div class=row onclick=dd(${i}) style="display:flex;gap:12px"><span style=flex:1>${x[3]?"&#128193;":"&#128196;"} ${E(x[0])}</span><span style=width:90px>${i?B(x[1]):""}</span><span style=width:200px class=bar><i style=width:${i?x[1]/mx*100:0}%></i></span></div>`).join("")};
window.dd=i=>L[i][3]&&run(L[i][2]);$("b").onclick=()=>run($("p").value)}
let hxo=0;
function ft(el){el.innerHTML=`<div class=card style="margin-bottom:16px"><b>Hash checker</b><div class=tb style="margin:10px 0"><input id=hp placeholder="C:\\path\\to\\file" style=flex:1 class=mono><input id=he placeholder="Expected SHA-256 (optional)" style=width:300px class=mono><button class=pri id=hb>Hash</button></div><pre id=ho>Enter a file path.</pre></div><div class=card><b>Hex viewer</b><div class=tb style="margin:10px 0"><input id=xp placeholder="C:\\path\\to\\file" style=flex:1 class=mono><button id=xl>Open</button><button id=xa>&lt; Prev</button><button id=xb>Next &gt;</button></div><pre id=xo class=sc style=max-height:42vh></pre></div>`;
$("hb").onclick=async()=>{$("ho").textContent="Hashing...";const r=await api("hash?path="+encodeURIComponent($("hp").value)),e=$("he").value.trim().toLowerCase();$("ho").textContent="SHA-256 "+r.sha256+"\nSHA-1   "+r.sha1+"\nMD5     "+r.md5+(e?"\n\n"+(e==r.sha256?"MATCH: file is intact":"MISMATCH: does not match the expected hash"):"")};
const x=async o=>{hxo=Math.max(0,o);$("xo").textContent=(await api("hex?path="+encodeURIComponent($("xp").value)+"&off="+hxo)).hex};$("xl").onclick=()=>x(0);$("xa").onclick=()=>x(hxo-2048);$("xb").onclick=()=>x(hxo+2048)}
let wasHot=false;const GH={t:[],u:[],m:[]};let GL=null;
const gchk=async()=>{GL=await api("gpu");if(GL.na)return;GH.t=[...GH.t,GL.temp].slice(-40);GH.u=[...GH.u,GL.util].slice(-40);GH.m=[...GH.m,GL.mu/GL.mt*100].slice(-40);const hot=GL.temp>=(+localStorage.th||85);$("al").style.display=hot?"":"none";$("al").textContent="GPU "+GL.temp+" C!";document.title=(hot?"HOT - ":"")+"Windows 11 Toolbox";if(hot&&!wasHot)api("tell",{msg:"GPU is at "+GL.temp+" C"}).catch(()=>0);wasHot=hot};
function gp(el){el.innerHTML=`<div class=tb><span style=color:var(--m)>Alert me when the GPU reaches</span><input id=th type=number value=${localStorage.th||85} style=width:80px><span style=color:var(--m)>C. Checked every 3 s, on any tab.</span></div><div class=grid id=g></div>`;
$("th").onchange=()=>{localStorage.th=$("th").value};
const f=()=>{if(!GL)return;$("g").innerHTML=GL.na?`<div class=card>${E(GL.na)}</div>`:[["Temperature",GL.temp+" C",GH.t],["Load",GL.util+"%",GH.u],["VRAM",GL.mu+" / "+GL.mt+" MiB",GH.m],["Fan / Power",GL.fan+"% / "+GL.pw+" W",[]]].map(c=>`<div class=card><div style=color:var(--m)>${E(GL.name)} - ${c[0]}</div><h2>${c[1]}</h2>${c[2].length?sp(c[2]):""}</div>`).join("")};f();const i=setInterval(f,1500);return()=>clearInterval(i)}
function en(el){el.innerHTML=`<div class=tb>${[["b64e","Base64 encode"],["b64d","Base64 decode"],["ue","URL encode"],["ud","URL decode"],["jp","JSON pretty"],["jm","JSON minify"]].map(b=>`<button data-k=${b[0]}>${b[1]}</button>`).join("")}</div><div class=grid style="grid-template-columns:1fr 1fr"><textarea id=ei style=height:50vh placeholder=Input></textarea><textarea id=eo style=height:50vh placeholder=Output></textarea></div>`;
const F={b64e:s=>btoa(String.fromCharCode(...new TextEncoder().encode(s))),b64d:s=>new TextDecoder().decode(Uint8Array.from(atob(s.trim()),c=>c.charCodeAt(0))),ue:encodeURIComponent,ud:decodeURIComponent,jp:s=>JSON.stringify(JSON.parse(s),null,2),jm:s=>JSON.stringify(JSON.parse(s))};
el.querySelectorAll("button").forEach(b=>b.onclick=()=>{try{$("eo").value=F[b.dataset.k]($("ei").value)}catch(e){$("eo").value="Error: "+e.message}})}
function lc(el){el.innerHTML=`<div class=tb><input id=ln placeholder=Name style=width:200px><input id=lp class=mono placeholder="C:\\path\\to\\app.py, .exe or folder" style=flex:1><button class=pri id=la>Add</button></div><div class=grid id=lg></div>`;
const f=async(op,x={})=>{const r=await api("launch",{op,...x});$("lg").innerHTML=r.map((a,i)=>`<div class=card><b>${E(a[0])}</b><div class=mono style="color:var(--m);margin:6px 0 12px;word-break:break-all">${E(a[1])}</div><button class=pri onclick="LR(${i})">Launch</button> <button onclick="LD(${i})">Remove</button></div>`).join("")||"<div style=color:var(--m)>Add your tools, games and scripts here.</div>"};
window.LR=i=>f("run",{i});window.LD=i=>f("del",{i});$("la").onclick=()=>{if($("lp").value)f("add",{name:$("ln").value||$("lp").value,path:$("lp").value})};f("list")}
function su(el){el.innerHTML=`<div class=tb><button class=pri id=b>Install everything missing</button><button id=r>Re-check</button><span style=color:var(--m)>Restart the toolbox after installing so new programs are found.</span></div><div class="card sc"><table><tbody id=t></tbody></table></div><div class=card style="margin-top:14px"><pre id=jl class=sc style=height:180px></pre></div>`;
let L=[];const f=async()=>{L=await api("setup");$("t").innerHTML=L.map(x=>`<tr><td>${x[2]?"&#9989;":"&#10060;"}<td>${E(x[1])}<td>${x[2]?"Installed":x[3]?`<button onclick="SI('${x[0]}')">Install</button>`:"Manual: "+E(x[4])}`).join("")};
window.SI=k=>api("setupi",{keys:[k]});$("b").onclick=()=>api("setupi",{keys:L.filter(x=>!x[2]&&x[3]).map(x=>x[0])});$("r").onclick=f;f();return jl()}
window.WK=m=>api("wol",{mac:m}).then(r=>alert(r));
function cn(el){el.innerHTML=`<div class=tb><span id=sp2 class=chip>measuring...</span><input id=cq placeholder="Filter by app, IP, port..." style=flex:1><button id=rm2>Open Resource Monitor</button><span style=color:var(--m)>Traffic per app is in Resource Monitor's Network tab.</span></div><div class="card sc"><table><thead><tr><th>App<th>PID<th>Proto<th>Local<th>Remote<th>State</thead><tbody id=t></tbody></table></div>`;
let last=null,R=[];const draw=()=>{const f=$("cq").value.toLowerCase();$("t").innerHTML=R.filter(x=>!f||x.join(" ").toLowerCase().includes(f)).map(x=>`<tr class=mono><td>${E(x[4]||"-")}<td>${x[5]}<td>${x[0]}<td>${x[1]}<td>${x[2]}<td>${x[3]}`).join("")};
const f=async()=>{const r=await api("conns"),n=Date.now();R=r.rows;if(last){const s=(n-last.n)/1000;$("sp2").textContent="Down "+B((r.recv-last.r)/s)+"/s   Up "+B((r.sent-last.s)/s)+"/s"}last={n,r:r.recv,s:r.sent};draw()};
$("cq").oninput=draw;$("rm2").onclick=()=>api("ni?k=resmon");f();const i=setInterval(f,3000);return()=>clearInterval(i)}
function nw(el){el.innerHTML=`<div class=grid><div class=card><b>New-device alert</b><div style="color:var(--m);margin:8px 0 12px">Scans your network every 5 minutes. The first scan becomes your trusted list.</div><button class=pri id=nb></button> <button id=na>Mark all as known</button><div id=nl style=margin-top:12px></div></div><div class=card><b>Wake-on-LAN</b><div class=tb style="margin:12px 0 0"><input id=wm class=mono placeholder="AA:BB:CC:DD:EE:FF" style=flex:1><button class=pri id=wb>Wake</button></div><pre id=wo style=margin-top:10px></pre></div><div class=card><b>Router</b><div style="color:var(--m);margin:8px 0 12px">Opens your router's admin page.</div><button class=pri id=rb>Open router login</button></div></div>`;
const f=async(op="get")=>{const r=op=="get"?await api("ndget"):await api("ndset",{op});$("nb").textContent=r.on?"Turn alerts off":"Turn alerts on";$("nb").onclick=()=>f(r.on?"off":"on");$("nl").innerHTML=r.new.map(d=>`<div>&#9888; ${d[0]} <span class=mono>${d[1]}</span> ${E(d[2])} ${E(d[3])}</div>`).join("")||"<span style=color:var(--m)>No new devices.</span>"};
$("na").onclick=()=>f("ack");$("wb").onclick=async()=>{$("wo").textContent=await api("wol",{mac:$("wm").value})};$("rb").onclick=async()=>{const g=await api("ni?k=gw");window.open("http://"+g.trim())};f()}
function dn(el){el.innerHTML=`<div class=tb><select id=ad style="padding:8px"></select>${[["auto","Automatic"],["cloudflare","Cloudflare 1.1.1.1"],["google","Google 8.8.8.8"],["quad9","Quad9 9.9.9.9"]].map(p=>`<button data-p=${p[0]}>${p[1]}</button>`).join("")}<button id=dc>DNS cache</button><span style=color:var(--m)>Needs Administrator.</span></div><div class=card style="margin-bottom:14px"><pre id=cur></pre></div><div class=card><table><thead><tr><th>Adapter<th>Status<th>Speed<th></thead><tbody id=t></tbody></table></div>`;
const f=async()=>{const r=await api("dnsinfo");$("cur").textContent=r.cur||"No DNS info";$("ad").innerHTML=r.ads.map(a=>`<option>${E(a.Name)}</option>`).join("");$("t").innerHTML=r.ads.map((a,i)=>`<tr><td>${E(a.Name)}<td>${a.Status}<td>${a.LinkSpeed}<td><button onclick="AT(${i})">${a.Status=="Up"?"Disable":"Enable"}</button>`).join("");
window.AT=async i=>{const a=r.ads[i];if(confirm((a.Status=="Up"?"Disable ":"Enable ")+a.Name+"? This can cut your connection.")){await api("adtog",{name:a.Name,on:a.Status!="Up"});setTimeout(f,1500)}}};
el.querySelectorAll("[data-p]").forEach(b=>b.onclick=async()=>{alert(await api("dnsset",{name:$("ad").value,preset:b.dataset.p}));f()});$("dc").onclick=async()=>{$("cur").textContent=await api("ni?k=dnscache")};f()}
function fw(el){el.innerHTML=`<div class=grid><div class=card><b>Block an app</b><div class=tb style="margin:10px 0 0"><input id=fa class=mono placeholder="C:\\path\\app.exe" style=flex:1><button class=pri id=fb>Block</button></div></div><div class=card><b>Open or block a port (inbound)</b><div class=tb style="margin:10px 0 0"><input id=fp type=number placeholder=Port style=width:90px><select id=fr><option>TCP<option>UDP</select><select id=fx><option>Allow<option>Block</select><button class=pri id=fc>Add rule</button></div></div></div><div class=tb><input id=fq value=Toolbox style=flex:1 placeholder="Search all rules by name"><button id=fs>Search</button><span style=color:var(--m)>Needs Administrator. Only "Toolbox" rules can be removed here.</span></div><div class="card sc"><table><thead><tr><th>Name<th>Direction<th>Action<th>On<th></thead><tbody id=t></tbody></table></div>`;
let L=[];const f=async()=>{L=await api("fw?q="+encodeURIComponent($("fq").value));$("t").innerHTML=L.map((x,i)=>`<tr><td>${E(x.n)}<td>${x.d}<td>${x.a}<td>${x.e}<td>${x.n.startsWith("Toolbox ")?`<button onclick="FD(${i})">Remove</button>`:""}`).join("")};
window.FD=async i=>{await api("fwdel",{name:L[i].n});f()};$("fs").onclick=f;const add=async b=>{alert(await api("fwadd",b));f()};
$("fb").onclick=()=>add({kind:"app",path:$("fa").value});$("fc").onclick=()=>add({kind:"port",port:$("fp").value,proto:$("fr").value,action:$("fx").value});f()}
function wx(el){el.innerHTML=`<div class=grid style="grid-template-columns:1fr 1fr"><div class=card><b>Signal over time</b><h2 id=sg>-</h2><div id=sv></div></div><div class=card><b>Channel congestion</b><div class=tb style="margin:10px 0"><button id=cb>Scan channels</button></div><div id=cc></div></div></div><div class=card style="margin-top:16px"><b>Saved networks on this PC</b><div class=tb style="margin:10px 0"><button id=pb>Load</button><span style=color:var(--m)>Showing a password needs Administrator.</span></div><div id=pl3></div></div>`;
const H=[];const f=async()=>{const r=await api("wsig");if(r.sig==null){$("sg").textContent="Not connected to Wi-Fi";return}H.push(r.sig);H.splice(0,H.length-60);$("sg").textContent=r.sig+"%  "+r.ssid+"  ch "+r.ch;$("sv").innerHTML=sp(H)};
$("cb").onclick=async()=>{const r=await api("wifi"),c={};r.nets.forEach(n=>c[n[4]]=(c[n[4]]||0)+1);$("cc").innerHTML=Object.keys(c).sort((a,b)=>a-b).map(k=>`<div style="display:flex;gap:10px;align-items:center"><span style=width:50px>Ch ${k}</span><span class=bar style=flex:1><i style=width:${Math.min(100,c[k]*12)}%></i></span><span>${c[k]}</span></div>`).join("")||"No networks found"};
$("pb").onclick=async()=>{const r=await api("wprof");$("pl3").innerHTML=r.map((n,i)=>`<div class=row style="display:flex;gap:12px"><span style=flex:1>${E(n)}</span><span id=k${i} class=mono></span><button onclick="WS(${i})">Show password</button></div>`).join("");window.WS=async i=>{$("k"+i).textContent=await api("wkey?n="+encodeURIComponent(r[i]))}};f();const i=setInterval(f,3000);return()=>clearInterval(i)}
function ni(el){el.innerHTML=`<div class=tb><input id=v style=flex:1 placeholder="Host, port, IP or 192.168.1.0/24 (for tools that need one)"></div><div class=tb>${[["ip","My public IP"],["pf","Port forwarding check"],["arp","ARP table"],["route","Routes"],["subnet","Subnet calc"],["whois","Whois"],["ssl","SSL certificate"],["gw","Router address"]].map(b=>`<button data-k=${b[0]}>${b[1]}</button>`).join("")}<button id=pw>Password</button></div><div class=card><pre id=o class=sc style=height:55vh></pre></div>`;
el.querySelectorAll("[data-k]").forEach(b=>b.onclick=async()=>{$("o").textContent="Working...";$("o").textContent=await api("ni?k="+b.dataset.k+"&v="+encodeURIComponent($("v").value))});
$("pw").onclick=()=>{const c="abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789!@#$%&*?";$("o").textContent=[...crypto.getRandomValues(new Uint32Array(20))].map(x=>c[x%c.length]).join("")}}
function upm(el){el.innerHTML=`<div class=tb><input id=h value=1.1.1.1 style=flex:1><button class=pri id=b>Add</button><span style=color:var(--m)>Pings every 15 s while the toolbox is open.</span></div><div class=card><table><tbody id=t></tbody></table></div>`;
const f=async(op="list",host="")=>{const r=await api("uptime",{op,host});$("t").innerHTML=Object.keys(r).map(h=>{const v=r[h],u=v.length?Math.round(v.reduce((a,b)=>a+b,0)/v.length*100):0;return`<tr><td>${E(h)}<td>${u}% up<td style=font-size:11px>${v.map(x=>`<span style=color:${x?"#34d399":"#f87171"}>&#9646;</span>`).join("")}<td><button onclick="UD('${E(h)}')">Remove</button>`}).join("")};
window.UD=h=>f("del",h);$("b").onclick=()=>f("add",$("h").value);f();const i=setInterval(f,5000);return()=>clearInterval(i)}
window.askV=async t=>{aiTab="chat";msgs.push({role:"user",content:"Explain this briefly and tell me what to do:\n"+t.slice(0,4000)});go("ai");const r=await api("chat",{model:LS("mdl","llama3.2:3b"),msgs});msgs.push({role:"assistant",content:r.text});go("ai")};
function tl(el){el.innerHTML=`<div id=tc></div><div class=tb style="margin:14px 0 0"><button id=av>Ask Vision to explain the output</button></div><div class=card style="margin-top:10px"><pre id=o class=sc style=height:48vh>Pick a tool above.</pre></div>`;
api("tools").then(c=>{$("tc").innerHTML=Object.entries(c).map(([g,l])=>`<div style="margin-bottom:12px"><div style="color:var(--m);margin-bottom:6px">${g}</div><div class=tb style=margin:0>${l.map(x=>`<button data-k=${x[0]}>${x[1]}</button>`).join("")}</div></div>`).join("");
el.querySelectorAll("[data-k]").forEach(b=>b.onclick=async()=>{$("o").textContent="Running (some take a while)...";$("o").textContent=await api("tools?k="+b.dataset.k)})});$("av").onclick=()=>askV($("o").textContent)}
function sm(el){el.innerHTML=`<div class=tb><button id=r>Refresh</button><span style=color:var(--m)>Works like Task Manager's Startup tab. Changes for all users need Administrator.</span></div><div class="card sc"><table><thead><tr><th>Name<th>Command<th>Scope<th>Run at startup</thead><tbody id=t></tbody></table></div>`;
let L=[];const f=async()=>{L=await api("startup");$("t").innerHTML=L.map((x,i)=>`<tr><td>${E(x.n)}<td class=mono style=word-break:break-all>${E(x.c)}<td>${x.h}<td><button class="${x.on?"pri":""}" onclick="ST(${i})">${x.on?"On":"Off"}</button>`).join("")};
window.ST=async i=>{await api("startset",{h:L[i].h,n:L[i].n,on:!L[i].on});f()};$("r").onclick=f;f()}
function sv(el){el.innerHTML=`<div class=tb><input id=q placeholder="Filter services..." style=flex:1><span style=color:var(--m)>Needs Administrator. Stopping system services can break Windows.</span></div><div class="card sc"><table><thead><tr><th>Name<th>Description<th>State<th>Startup<th></thead><tbody id=t></tbody></table></div>`;
let L=[];const draw=()=>{const f=$("q").value.toLowerCase();$("t").innerHTML=L.map((x,i)=>[x,i]).filter(([x])=>!f||(x[0]+x[1]).toLowerCase().includes(f)).slice(0,300).map(([x,i])=>`<tr><td class=mono>${E(x[0])}<td>${E(x[1])}<td>${x[2]}<td>${x[3]}<td><button onclick="SV(${i})">${x[2]=="running"?"Stop":"Start"}</button>`).join("")};
window.SV=async i=>{const x=L[i],a=x[2]=="running"?"stop":"start";if(confirm(a+" "+x[1]+"?")){alert(await api("svcset",{n:x[0],act:a}));L=await api("svcs");draw()}};$("q").oninput=draw;api("svcs").then(r=>{L=r;draw()})}
function pw(el){el.innerHTML=`<div class=grid><div class=card><b>Power plans</b><div id=pl4 style=margin-top:10px></div><div class=tb style="margin:12px 0 0"><button id=ul>Add Ultimate Performance plan</button></div></div><div class=card><b>Game mode</b><div style="color:var(--m);margin:8px 0">Switches to High performance and closes the apps you list (your own apps only).</div><input id=ga placeholder="chrome.exe, discord.exe" style=width:100%><div class=tb style="margin:12px 0 0"><button class=pri id=gm>Start game mode</button></div><pre id=go2></pre></div></div>`;
const f=async()=>{$("pl4").innerHTML=(await api("plans")).map(p=>`<div class=row style="display:flex;gap:10px"><span style=flex:1>${E(p[1])} ${p[2]?"&#9989;":""}</span><button onclick="PL('${p[0]}')">Activate</button></div>`).join("")};
window.PL=async g=>{await api("setplan",{g});f()};$("ul").onclick=async()=>{await api("setplan",{g:"ultimate"});f()};$("gm").onclick=async()=>{$("go2").textContent=await api("gamemode",{apps:$("ga").value.split(",").map(x=>x.trim()).filter(Boolean)});f()};f()}
function dk(el){el.innerHTML=`<div class="card sc"><table><thead><tr><th>App<th>Read/s<th>Write/s</thead><tbody id=t></tbody></table></div>`;
const f=async()=>{$("t").innerHTML=(await api("dio")).map(x=>`<tr><td>${E(x[0])}<td>${B(x[1])}<td>${B(x[2])}`).join("")};f();const i=setInterval(f,3000);return()=>clearInterval(i)}
function cb(el){el.innerHTML=`<div class=tb><button class=pri id=b></button><button id=c>Clear</button><span style=color:var(--m)>Off by default. History stays in memory only and is gone when you close the toolbox.</span></div><div class="card sc" id=t></div>`;
let L=[];const f=async op=>{const r=op?await api("cb",{op}):await api("cb");L=r.h;$("b").textContent=r.on?"Stop recording":"Start recording";$("b").onclick=()=>f(r.on?"off":"on");$("t").innerHTML=L.map((x,i)=>`<div class=row style="display:flex;gap:10px"><span class=mono style=flex:1>${E(x.slice(0,200))}</span><button onclick="CP(${i})">Copy</button></div>`).join("")||"<span style=color:var(--m)>Nothing yet.</span>"};
window.CP=i=>api("cb",{op:"copy",text:L[i]});$("c").onclick=()=>f("clear");f();const i=setInterval(()=>f(),3000);return()=>clearInterval(i)}
function pg(el){el.innerHTML=`<div class=tb><input id=a placeholder="Input for the plugin" style=flex:1></div><div id=l class=grid></div><div class=card><pre id=o></pre></div><div style="color:var(--m);margin-top:10px">Drop a .py file with a run(arg) function into the plugins folder next to the toolbox. A sample is created for you.</div>`;
api("plug").then(r=>{$("l").innerHTML=r.map(n=>`<div class=card><b>${E(n)}</b><div class=tb style="margin:10px 0 0"><button class=pri data-n="${E(n)}">Run</button></div></div>`).join("");el.querySelectorAll("[data-n]").forEach(b=>b.onclick=async()=>{$("o").textContent=await api("plug",{name:b.dataset.n,arg:$("a").value})})})}
function st(el){const L=look(),row=(t,x)=>`<div class=tb style="margin:6px 0"><span style="width:118px;color:var(--m);font-size:12px">${t}</span>${x}</div>`,
rg=(k,mn,mx,sp)=>`<input type=range data-lk=${k} min=${mn} max=${mx} step=${sp} value=${L[k]} style=flex:1>`,
sl=(k,o)=>`<select data-lk=${k}>${o.map(([v,t])=>`<option value="${v}" ${L[k]==v?"selected":""}>${t}`).join("")}</select>`,ck=(k,t)=>`<label style="display:inline-flex;gap:6px;margin-right:12px"><input type=checkbox data-lk=${k} ${L[k]?"checked":""}> ${t}</label>`,
lg=L.logo,mc=CATS.map(c=>`<div class=sec-mini>${c.t}</div>`+c.ks.map(k=>`<label style="display:inline-flex;gap:6px;margin:2px 12px 2px 0;font-size:12px"><input type=checkbox class=mk value=${k} ${OFFM.has(k)?"":"checked"} ${window.LITEF?"disabled":""}> ${E(V[k].t)}</label>`).join("")).join(""),
th=THEMES.map((t,i)=>`<button data-th=${i}>${t[0]}</button>`).join(""),sw=Object.entries(ACCENTS).map(([k,a])=>`<button class=sw data-ac="${a[1]}" title="${a[0]}" style="background:${a[1]}"></button>`).join(""),
bgs=[["none","Theme"],["aurora","Aurora"],["sunset","Sunset"],["ocean","Ocean"],["forest","Forest"],["violet","Violet"],["mono","Mono"]].map(([k,t])=>`<button data-bg=${k} class="${L.bg==k?"pri":""}">${t}</button>`).join(""),
lk=[["win11","Windows 11"],["win10","Windows 10"],["icon","Icon"],["emoji","Emoji / text"],["image","My image"],["none","None"]].map(([k,t])=>`<button data-lg=kind data-v=${k} class="${lg.kind==k?"pri":""}">${t}</button>`).join(""),
ic=LOGO_ICONS.map(([n,e])=>`<button data-lg=icon data-v=${n} class="${lg.icon==n&&lg.kind=="icon"?"on":""}" title=${n}>${ico(n,e)}</button>`).join(""),
dk=DOCK.map((d,i)=>`<label style="display:inline-flex;gap:6px;margin-right:12px"><input type=checkbox data-dk=${i} ${L.dock.includes(i)?"checked":""}> ${d[0]}</label>`).join("");
el.innerHTML=`<div class=grid style="grid-template-columns:repeat(auto-fit,minmax(380px,1fr))">
<div class=card><b>Theme &amp; colors</b><div class=tb style="margin:12px 0 6px">${th}</div>${row("Accent",sw+`<input id=ac type=color value="${LS("acc","#38bdf8")}" style="padding:0;width:36px;height:30px">`)}${row("Second color",`<input id=ac2 type=color value="${L.acc2||"#818cf8"}" style="padding:0;width:36px;height:30px"><button id=ac2r>Auto</button>`)}${row("Buttons",ck("grad","Gradient buttons"))}${row("Text &amp; font",sl("font",[["seg","Segoe UI"],["inter","Inter"],["sys","System"],["mono","Monospace"],["serif","Serif"]]))}${row("UI scale",`<input id=zm type=range min=85 max=130 value=${LS("zm",100)} style=flex:1><label><input type=checkbox id=hcx ${LS("hc",0)?"checked":""}> High contrast</label>`)}</div>
<div class=card><b>Background</b><div class=tb style="margin:12px 0 6px">${bgs}</div>${row("Your image",`<button id=bgu>Choose image...</button><button id=bgr>Remove</button>`)}${row("Dim image",rg("bgdim",0,.85,.05))}${row("Blur image",rg("bgblur",0,24,1))}${row("Animation",ck("anim","Animated colors and effects"))}</div>
<div class=card><b>Shape &amp; effects</b>${row("Corners",rg("radius",4,28,1))}${row("Glass blur",rg("blur",0,40,1))}${row("Glow",rg("glow",0,1,.05))}${row("Shine",rg("shine",0,.2,.01))}${row("Card opacity",rg("cardop",.3,1,.02))}${row("Card style",sl("cards",[["glass","Glass"],["solid","Solid"],["outline","Outline"]]))}</div>
<div class=card><b>Layout &amp; dashboard</b>${row("Card size",sl("den",[["comfortable","Comfortable"],["compact","Compact"]]))}${row("Header",sl("hdr",[["normal","Normal"],["compact","Compact"]]))}${row("Sidebar width",rg("sbw",200,340,4))}${row("Dashboard",ck("tel","Live cards")+ck("dockOn","Quick actions")+ck("pills","Category pills"))}<div class=sec-mini>Quick actions to show</div><div>${dk}</div></div>
<div class=card><b>Logo &amp; name</b><div class=tb style="margin:12px 0 6px">${lk}</div><div class=lgp>${ic}</div>${row("Emoji / text",`<input data-lg=emoji data-t=text value="${E(lg.emoji)}" maxlength=3 style=width:70px>`)}${row("Image",`<button id=lgu>Choose image...</button>`)}${row("Background",`<select data-lg=bg><option value=accent ${lg.bg=="accent"?"selected":""}>Accent gradient<option value=solid ${lg.bg=="solid"?"selected":""}>Solid color<option value=none ${lg.bg=="none"?"selected":""}>Transparent</select><input data-lg=color type=color value="${lg.color}" style="padding:0;width:36px;height:30px">`)}${row("Shape",`<select data-lg=shape><option value=round ${lg.shape=="round"?"selected":""}>Rounded<option value=circle ${lg.shape=="circle"?"selected":""}>Circle<option value=square ${lg.shape=="square"?"selected":""}>Square</select>`)}${row("Size",`<input type=range data-lg=size min=24 max=48 value=${lg.size} style=flex:1>`)}${row("App name",`<input data-lk=title data-t=text value="${E(L.title)}" style=flex:1>`)}${row("Tagline",`<input data-lk=sub data-t=text value="${E(L.sub)}" style=flex:1>`)}<div style="color:var(--m);font-size:11px;margin-top:6px">The logo shows inside the app. For the program's file icon, put a <b>toolbox.ico</b> next to the build script before building.</div></div>
<div class=card><b>Window</b><div style="color:var(--m);margin:8px 0">This app draws its own title bar with minimize, maximize, full screen, keep-on-top and close. If dragging or resizing misbehaves on your PC, switch to the normal Windows title bar.</div>${row("Title bar",`<label><input type=checkbox id=nat> Use the normal Windows title bar (restart to apply)</label>`)}<div class=sub>Currently: ${window.__NATIVE?"normal Windows title bar":WIN()?"custom title bar":"browser window (no window buttons)"}</div></div>
<div class=card><b>Keys &amp; alerts</b><div style="color:var(--m);margin:8px 0">Discord webhook for alerts, and a free VirusTotal API key for file lookups (only a file's hash is sent).</div><input id=wh class=mono placeholder="https://discord.com/api/webhooks/..." style=width:100%><input id=vtk class=mono placeholder="VirusTotal API key (optional)" style="width:100%;margin-top:8px"><div class=tb style="margin:10px 0 0"><button class=pri id=sv2>Save</button><button id=ts>Send Discord test</button></div></div>
<div class=card><b>Password lock</b><div style="color:var(--m);margin:8px 0">Asks for a password each time the toolbox starts. Leave empty and press Set to remove it.</div><div class=tb><input id=pwd type=password placeholder="New password" style=flex:1><button class=pri id=pws>Set</button></div></div>
<div class=card><b>Modules</b><div style="color:var(--m);margin:6px 0 8px">${window.LITEF?"Lite edition: the riskier tools are locked off.":"Untick a tool to hide it and block its actions."}</div><div class=tb style="margin:8px 0"><button id=lt>Apply Lite preset</button><button id=ll>Show all tools</button></div>${mc}</div>
<div class=card><b>Backup, reset &amp; help</b><div class=tb style="margin:10px 0"><button id=ex>Export settings</button><button id=im>Import settings</button><button id=rsa>Reset appearance</button><button id=lg2>Show error log</button></div><div style=color:var(--m)>Shortcuts: Ctrl+K command palette, / filter, Esc close. Click a star to pin a tool. Command line: toolbox.exe run dns (also temp, trim, fim, netq...).</div></div></div><div class=card style="margin-top:16px"><pre id=lo>Error log appears here.</pre></div>`;
el.querySelectorAll("[data-lk]").forEach(c=>{const f=()=>setLook({[c.dataset.lk]:c.type=="checkbox"?c.checked:(c.type=="range"||c.type=="number")?+c.value:c.value});c.oninput=f;c.onchange=f});
el.querySelectorAll("[data-lg]").forEach(c=>{const k=c.dataset.lg;if(c.tagName=="BUTTON"){c.onclick=()=>{setLook({logo:k=="icon"?{kind:"icon",icon:c.dataset.v}:{[k]:c.dataset.v}});go("st")}}else{const f=()=>setLook({logo:{[k]:c.type=="range"?+c.value:c.value}});c.oninput=f;c.onchange=f}});
el.querySelectorAll("[data-dk]").forEach(c=>c.onchange=()=>setLook({dock:[...el.querySelectorAll("[data-dk]:checked")].map(x=>+x.dataset.dk)}));
el.querySelectorAll("[data-bg]").forEach(b=>b.onclick=()=>{setLook({bg:b.dataset.bg});go("st")});
el.querySelectorAll("[data-th]").forEach(b=>b.onclick=()=>setTheme(+b.dataset.th));el.querySelectorAll("[data-ac]").forEach(b=>b.onclick=()=>{applyAccent(b.dataset.ac);$("ac").value=b.dataset.ac;api("settings",{accent:b.dataset.ac})});
$("ac").oninput=()=>applyAccent($("ac").value);$("ac2").oninput=()=>setLook({acc2:$("ac2").value});$("ac2r").onclick=()=>setLook({acc2:""});
$("zm").oninput=()=>{SVL("zm",+$("zm").value);document.body.style.zoom=$("zm").value/100};$("hcx").onchange=()=>{SVL("hc",$("hcx").checked?1:0);document.body.classList.toggle("hc",$("hcx").checked)};
const pick=(cb)=>{const i=document.createElement("input");i.type="file";i.accept="image/*";i.onchange=()=>{const f=i.files[0];if(!f)return;const r=new FileReader();r.onload=()=>cb(r.result);r.readAsDataURL(f)};i.click()};
const shrink=(src,w,h,cover,q,cb)=>{const im=new Image();im.onload=()=>{const c=document.createElement("canvas");let tw=w,th=h;if(!cover){const k=Math.min(1,w/im.width);tw=Math.round(im.width*k);th=Math.round(im.height*k)}c.width=tw;c.height=th;const x=c.getContext("2d");if(cover){const k=Math.max(tw/im.width,th/im.height);x.drawImage(im,(tw-im.width*k)/2,(th-im.height*k)/2,im.width*k,im.height*k)}else x.drawImage(im,0,0,tw,th);cb(c.toDataURL(cover?"image/png":"image/jpeg",q))};im.src=src};
$("bgu").onclick=()=>pick(d=>shrink(d,1920,1080,false,.8,u=>{setLook({bg:"image",bgimg:u});go("st")}));$("bgr").onclick=()=>{setLook({bg:"none",bgimg:""});go("st")};
$("lgu").onclick=()=>pick(d=>shrink(d,128,128,true,1,u=>{setLook({logo:{kind:"image",img:u}});go("st")}));
$("nat").checked=!!window.__NATIVE;$("nat").onchange=async()=>{await api("settings",{native:$("nat").checked});toast("Saved","Restart the toolbox to apply")};
api("settings").then(s=>{$("wh").value=s.webhook||"";$("vtk").value=s.vtkey||""});$("sv2").onclick=async()=>{await api("settings",{webhook:$("wh").value,vtkey:$("vtk").value});toast("Saved")};$("ts").onclick=async()=>toast(await api("ntest"));
$("pws").onclick=async()=>{await api("setpw",{pw:$("pwd").value});$("pwd").value="";toast("Password lock updated")};$("lg2").onclick=async()=>{$("lo").textContent=await api("log")};
$("rsa").onclick=()=>{if(confirm("Reset theme, colors, effects, layout and logo to the defaults?")){["look","acc","theme","zm","hc"].forEach(k=>localStorage.removeItem(k));location.reload()}};
$("ex").onclick=async()=>{const d={ls:{...localStorage},st:await api("settings")},a=document.createElement("a");a.href=URL.createObjectURL(new Blob([JSON.stringify(d,null,1)]));a.download="toolbox-settings.json";a.click()};
$("im").onclick=()=>{const i=document.createElement("input");i.type="file";i.onchange=async()=>{const d=JSON.parse(await i.files[0].text());Object.entries(d.ls||{}).forEach(([k,v])=>localStorage[k]=v);await api("settings",d.st||{});location.reload()};i.click()};
const setOff=async a=>{await api("settings",{off:a});OFFM=new Set(a);renderSide();toast("Modules updated")};el.querySelectorAll(".mk").forEach(c=>c.onchange=()=>setOff([...el.querySelectorAll(".mk:not(:checked)")].map(x=>x.value)));$("lt").onclick=async()=>{await setOff(LITE_OFF);go("st")};$("ll").onclick=async()=>{await setOff([]);go("st")}}
function hs(el){el.innerHTML=`<div class=tb><select id=hr><option value=1>Last hour<option value=24 selected>Last 24 hours<option value=168>Last 7 days</select><button class=pri id=nq2>Network quality score</button><button id=rg>Find performance regressions</button><button id=ax>Ask Vision</button></div><div class=grid id=ch></div><div class=card><pre id=o>History is recorded every 30 s while the toolbox is open.</pre></div>`;
const C=[["CPU %",1],["RAM %",2],["Disk %",3],["GPU temp C",4],["Latency ms",5],["Packet loss %",6]];
const f=async()=>{const r=await api("hist?h="+$("hr").value);$("ch").innerHTML=C.map(([n,i])=>{const v=r.map(x=>x[i]).filter(x=>x!=null),mx=Math.max(1,...v);return`<div class=card><div style=color:var(--m)>${n}</div><h3>${v.length?v[v.length-1].toFixed(1):"-"} <small style=color:var(--m)>max ${mx.toFixed(0)}</small></h3><svg viewBox="0 0 200 50" style="width:100%;height:60px"><polyline fill=none stroke=#38bdf8 stroke-width=1.5 points="${v.map((y,k)=>(k*200/Math.max(1,v.length-1))+","+(48-y/mx*46)).join(" ")}"/></svg></div>`}).join("")};
$("hr").onchange=f;$("nq2").onclick=async()=>{$("o").textContent="Testing (about 15 s)...";$("o").textContent=await api("netq")};$("rg").onclick=async()=>{$("o").textContent=await api("regress")};$("ax").onclick=()=>askV($("o").textContent);f();const i=setInterval(f,30000);return()=>clearInterval(i)}
function wa(el){el.innerHTML=`<div class=grid style="grid-template-columns:1fr 1fr">
<div class=card><b>Folder watcher</b><div style="color:var(--m);margin:6px 0 10px">Acts on files that appear after you add a rule.</div><div class=tb><input id=fp class=mono placeholder="Folder, e.g. C:\\Users\\you\\Downloads" style=flex:1><select id=fa><option value=sort>Sort by type<option value=move>Move to<option value=notify>Notify only</select></div><div class=tb><input id=ft2 class=mono placeholder="Move to folder (only for Move)" style=flex:1><button class=pri id=fad>Add rule</button><button id=ftg>-</button></div><div id=fl2></div></div>
<div class=card><b>File integrity monitor</b><div style="color:var(--m);margin:6px 0 10px">Saves a fingerprint of every file in a folder, then shows what changed.</div><div class=tb><input id=ip class=mono placeholder="Folder to protect" style=flex:1><button class=pri id=iad>Add baseline</button></div><div class=tb><button id=ick>Check now</button><button id=iac>Accept changes</button></div><div id=idr></div><pre id=ir class=sc style=max-height:150px></pre></div>
<div class=card><b>New outbound connections</b><div style="color:var(--m);margin:6px 0 10px">Alerts when an app contacts a server it hasn't used before. The first 2 minutes are learning time.</div><div class=tb><button class=pri id=ob>-</button><button id=oa>Clear</button></div><div id=ol></div></div>
<div class=card><b>Rogue device check</b><div style="color:var(--m);margin:6px 0 10px">Looks for signs of ARP spoofing and a changed router address.</div><button class=pri id=ac2>Run check</button><pre id=ao style=margin-top:10px></pre><hr style="border-color:var(--b);margin:14px 0"><b>Crash notifier</b><div id=cl3 style=margin-top:8px></div><div class=tb style="margin-top:8px"><button id=cv>Ask Vision about the latest crash</button></div></div></div>`;
const fr=async(op,x={})=>{const r=await api("fwatch",{op,...x});$("ftg").textContent=r.on?"Stop watching":"Start watching";$("ftg").onclick=()=>fr(r.on?"off":"on");$("fl2").innerHTML=r.rules.map((x,i)=>`<div class=row style="display:flex;gap:8px"><span style=flex:1>${E(x.path)} &rarr; ${x.action}${x.to?" "+E(x.to):""}</span><button onclick="FR(${i})">Remove</button></div>`).join("")+r.log.map(l=>`<div class=mono style=color:var(--m)>${E(l)}</div>`).join("")};
window.FR=i=>fr("del",{i});$("fad").onclick=()=>fr("add",{path:$("fp").value,action:$("fa").value,to:$("ft2").value});fr("list");
const im=async(op,x={})=>{const r=await api("fim",{op,...x});$("idr").innerHTML=r.dirs.map((d,i)=>`<div class=row style="display:flex;gap:8px"><span style=flex:1>${E(d)}</span><button onclick="IM(${i})">Remove</button></div>`).join("");window.IM=i=>im("del",{path:r.dirs[i]});if(r.report)$("ir").textContent=r.report.join("\n")};
$("iad").onclick=async()=>{$("ir").textContent="Scanning...";await im("add",{path:$("ip").value});$("ir").textContent="Baseline saved."};$("ick").onclick=async()=>{$("ir").textContent="Checking...";im("check")};$("iac").onclick=()=>im("accept");im("list");
const ob=async(op="get")=>{const r=await api("ow",{op});$("ob").textContent=r.on?"Stop watching":"Start watching";$("ob").onclick=()=>ob(r.on?"off":"on");$("ol").innerHTML=r.new.map(x=>`<div>&#9888; ${E(x[0])} &rarr; ${x[1]}:${x[2]} <span style=color:var(--m)>${x[3]}</span></div>`).join("")||"<span style=color:var(--m)>Nothing new.</span>"};
$("oa").onclick=()=>ob("ack");ob();$("ac2").onclick=async()=>{$("ao").textContent="Checking...";$("ao").textContent=await api("arpchk")};
let last="";const cr=async()=>{const r=await api("crash");last=r.list[0]?r.list[0].m:"";$("cl3").innerHTML=r.list.map(x=>`<div class=mono>${x.t} ${E(x.m)}</div>`).join("")||"<span style=color:var(--m)>No app crashes seen since the toolbox started.</span>";if(r.new)api("crashack",{})};
$("cv").onclick=()=>last&&askV(last);cr();const i=setInterval(()=>{cr();ob()},10000);return()=>clearInterval(i)}
function mp(el){el.innerHTML=`<div class=tb><button class=pri id=b>Scan and draw map</button><span id=m style=color:var(--m)>Yellow = random MAC (likely a phone)</span></div><div class=card><svg id=sv3 viewBox="0 0 800 520" style="width:100%"></svg></div><div class=card style="margin-top:16px"><b>Traceroute on a map</b><div style="color:var(--m);margin:6px 0">Hops are placed by IP geolocation, so cities can be approximate. There are no country outlines, only a lat/long grid.</div><div class=tb><input id=th2 value=google.com style=flex:1><button class=pri id=tb2>Trace</button></div><svg id=wm2 viewBox="0 0 720 360" style="width:100%;background:var(--bg);border-radius:8px"></svg><pre id=to2 style=margin-top:10px></pre></div>`;
$("b").onclick=async()=>{$("m").textContent="Scanning (about 15 s)...";const r=await api("scan"),n=r.length;$("m").textContent=n+" devices";$("sv3").innerHTML=`<circle cx=400 cy=260 r=26 fill=#2563eb /><text x=400 y=304 text-anchor=middle fill=currentColor font-size=12>This PC / router</text>`+r.map((d,i)=>{const a=i/n*6.283,x=400+Math.cos(a)*190,y=260+Math.sin(a)*150;return`<line x1=400 y1=260 x2=${x} y2=${y} stroke=#38bdf8 opacity=.5 /><circle cx=${x} cy=${y} r=12 fill=${d[3]&&d[3].startsWith("Random")?"#fbbf24":"#38bdf8"} /><text x=${x} y=${y+26} text-anchor=middle fill=currentColor font-size=11>${E(d[2]||d[0])}</text><text x=${x} y=${y+38} text-anchor=middle fill=currentColor font-size=9 opacity=.7>${d[0]}</text>`}).join("")};
$("tb2").onclick=async()=>{$("to2").textContent="Tracing (up to a minute)...";const r=await api("tracegeo?h="+encodeURIComponent($("th2").value)),P=r.filter(h=>h[5]!=="").map(h=>[(+h[6]+180)*2,(90-+h[5])*2,h]);let g="";for(let x=0;x<=720;x+=60)g+=`<line x1=${x} y1=0 x2=${x} y2=360 stroke=#888 opacity=.2 />`;for(let y=0;y<=360;y+=60)g+=`<line x1=0 y1=${y} x2=720 y2=${y} stroke=#888 opacity=.2 />`;
$("wm2").innerHTML=g+`<polyline fill=none stroke=#38bdf8 points="${P.map(p=>p[0]+","+p[1]).join(" ")}" />`+P.map(p=>`<circle cx=${p[0]} cy=${p[1]} r=4 fill=#fbbf24 /><text x=${p[0]+6} y=${p[1]-6} font-size=10 fill=currentColor>${p[2][0]}</text>`).join("");$("to2").textContent=r.map(h=>`${h[0]}  ${h[1]}  ${h[2]} ms  ${h[3]} ${h[4]}  ${h[7]}`).join("\n")}}
function ds(el){el.innerHTML=`<div class=tb><input id=v style=flex:1 placeholder="SMB host (blank = this PC), or host/share to open"><button data-k=ssdp>UPnP / SSDP</button><button data-k=mdns>mDNS</button><button data-k=dhcp>DHCP lease</button><button data-k=smbv>SMB shares</button><button data-k=smbo>Open share</button></div><div class=card><pre id=o class=sc style=height:36vh></pre></div><div class=card style="margin-top:16px"><b>VPN connections</b><div id=vl style=margin-top:10px></div></div>`;
el.querySelectorAll("[data-k]").forEach(b=>b.onclick=async()=>{const k=b.dataset.k,v=encodeURIComponent($("v").value);$("o").textContent="Working (a few seconds)...";$("o").textContent=k=="smbv"?await api("smb?k=view&v="+v):k=="smbo"?await api("smb?k=open&v="+v):await api(k)});
const vf=async()=>{const r=await api("vpn");$("vl").innerHTML=r.map((x,i)=>`<div class=row style="display:flex;gap:10px"><span style=flex:1>${E(x.n)} (${E(x.a)}) - ${x.s}</span><button onclick="VP(${i})">${x.s=="Connected"?"Disconnect":"Connect"}</button></div>`).join("")||"<span style=color:var(--m)>No Windows VPN connections yet. Add one in Settings &gt; Network &amp; internet &gt; VPN.</span>";window.VP=async i=>{alert(await api("vpnset",{n:r[i].n,on:r[i].s!="Connected"}));vf()}};vf()}
function us(el){el.innerHTML=`<div class=tb><select id=dr></select><input id=mb type=number value=512 style=width:110px><span style=color:var(--m)>MB to test</span><button class=pri id=go3>Run test</button></div><div style="color:var(--m);margin-bottom:10px">Writes a temporary file, reads it back and checks every block. Wrong blocks mean fake or failing capacity. To test a whole stick, enter its free space in MB (slow). Read speed can look high because Windows caches the file.</div><div class=card><pre id=o></pre></div>`;
api("drives").then(r=>{$("dr").innerHTML=r.map(d=>`<option value="${d[0]}">${d[0]} (${B(d[3])} total, ${B(d[4])} free)${d[2]?" removable":""}</option>`).join("")});
$("go3").onclick=async()=>{$("o").textContent="Testing... do not unplug the drive.";$("o").textContent=await api("usbtest",{drive:$("dr").value,mb:$("mb").value})}}
function se(el){el.innerHTML=`<div class=grid style="grid-template-columns:2fr 1fr"><div class="card sc"><div id=sn style=color:var(--m)></div><table><thead><tr><th>Hardware<th>Sensor<th>Type<th>Value</thead><tbody id=t></tbody></table></div><div class=card><b>Audio devices</b><div id=au style=margin-top:10px></div></div></div>`;
const f=async()=>{const r=await api("sensors");$("sn").textContent=r.na||"";$("t").innerHTML=r.na?"":r.filter(x=>["Temperature","Fan","Load","Power","Clock","Voltage"].includes(x.t)).map(x=>`<tr><td class=mono>${E(x.p)}<td>${E(x.n)}<td>${x.t}<td>${x.v}`).join("")};
const af=async()=>{const r=await api("audio");$("au").innerHTML=r.na?`<span style=color:var(--m)>${r.na}</span>`:r.map(x=>`<div class=row style="display:flex;gap:10px"><span style=flex:1>${E(x.n)} <small style=color:var(--m)>${x.t}</small> ${x.d?"&#9989;":""}</span><button onclick="AU('${x.id}')">Use</button></div>`).join("")};
window.AU=async id=>{await api("audset",{id});af()};f();af();const i=setInterval(f,3000);return()=>clearInterval(i)}
function rbv(el){el.innerHTML=`<div class=tb><button id=r>Refresh</button><button class=pri id=em>Empty Recycle Bin</button><span id=sm2 style=color:var(--m)></span></div><div class="card sc"><table><thead><tr><th>Name<th>Original location<th>Size<th>Deleted<th></thead><tbody id=t></tbody></table></div>`;
let L=[];const f=async(op="list",p="")=>{L=await api("rbin",{op,p});$("sm2").textContent=L.length+" items, "+B(L.reduce((a,x)=>a+x.s,0))+(L.length>=500?" (showing the first 500)":"");$("t").innerHTML=L.map((x,i)=>`<tr><td>${E(x.n)}<td class=mono style=word-break:break-all>${E(x.f)}<td>${B(x.s)}<td>${E(x.d)}<td><button onclick="RB(${i})">Restore</button>`).join("")};
window.RB=async i=>{await f("restore",L[i].p)};$("r").onclick=()=>f();$("em").onclick=()=>{if(confirm("Permanently delete everything in the Recycle Bin?"))f("empty")};f()}
function ia(el){el.innerHTML=`<div class=tb><input id=q placeholder="Filter apps..." style=flex:1><select id=so><option value=n>Sort: name<option value=s>Sort: size<option value=d>Sort: install date</select><button id=r>Refresh</button><span id=m style=color:var(--m)></span></div><div class="card sc"><table><thead><tr><th>App<th>Publisher<th>Version<th>Size<th>Installed<th></thead><tbody id=t></tbody></table></div>`;
let L=[];const draw=()=>{const f=$("q").value.toLowerCase(),s=$("so").value,r=L.filter(x=>!f||(x.n+" "+x.p).toLowerCase().includes(f)).sort((a,b)=>s=="s"?b.s-a.s:s=="d"?(b.d>a.d?1:-1):a.n.localeCompare(b.n));$("m").textContent=r.length+" apps";
$("t").innerHTML=r.slice(0,400).map(x=>{const i=L.indexOf(x);return`<tr><td>${E(x.n)}<td>${E(x.p)}<td class=mono>${E(x.v)}<td>${x.s?B(x.s):(x.l?`<a style="cursor:pointer;color:var(--accent-hex)" onclick="IZ(${i})">measure</a>`:"-")}<td>${E(x.d.replace(/^(\d{4})(\d{2})(\d{2})$/,"$1-$2-$3"))}<td>${x.u?`<button onclick="IU(${i})">Uninstall</button>`:""}`}).join("")};
window.IU=async i=>{if(confirm("Uninstall "+L[i].n+"?"))toast(await api("appun",{id:L[i].id}))};window.IZ=async i=>{L[i].s=(await api("appsz?id="+encodeURIComponent(L[i].id))).s;draw()};
$("q").oninput=draw;$("so").onchange=draw;$("r").onclick=async()=>{L=await api("apps");draw()};api("apps").then(r=>{L=r;draw()})}
function bl(el){el.innerHTML=`<div class=tb><button id=ss>Select all safe</button><button class=pri id=rm>Remove selected</button><label><input type=checkbox id=al2> Also remove for new users (admin; can't be undone here)</label></div><div style="color:var(--m);margin-bottom:10px">A restore point is created first. Safe = promos and extras. Careful = useful to some people (Photos, Game Bar...). Only apps on this list can be removed here.</div>
<div class=grid style="grid-template-columns:2fr 1fr"><div class="card sc"><table><tbody id=t></tbody></table></div><div class=card><b>Removed by the toolbox</b><div id=rv style=margin-top:10px></div><hr style="border-color:var(--b);margin:14px 0"><b>Xbox Game Bar</b><div style="color:var(--m);margin:6px 0 10px">Turn off capture without removing any app.</div><button id=gb2>Turn off Game Bar capture</button></div></div><div class=card style="margin-top:14px"><pre id=jl class=sc style=height:140px></pre></div>`;
let S={apps:[],removed:[]},was=false;const f=async()=>{S=await api("bloat");$("t").innerHTML=S.apps.map(x=>`<tr><td><input type=checkbox class=bk value="${E(x.n)}"><td>${E(x.f)}<td class=mono style=color:var(--m)>${E(x.n)}<td><span class=chip style="${x.r=="safe"?"":"background:rgba(245,158,11,.15);color:#fbbf24;border-color:rgba(245,158,11,.4)"}">${x.r}</span>`).join("")||"<tr><td>No removable preinstalled apps found.";
$("rv").innerHTML=S.removed.map((x,i)=>`<div class=row style="display:flex;gap:8px"><span style=flex:1>${E(x.f)}</span><button onclick="BR(${i})">Restore</button></div>`).join("")||"<span style=color:var(--m)>Nothing removed yet.</span>"};
$("ss").onclick=()=>document.querySelectorAll(".bk").forEach((c,i)=>c.checked=S.apps[i].r=="safe");
$("rm").onclick=async()=>{const names=[...document.querySelectorAll(".bk:checked")].map(x=>x.value);if(names.length&&confirm("Remove "+names.length+" app(s)? A restore point is created first."))await api("bloatrm",{names,all:$("al2").checked})};
window.BR=async i=>{const x=S.removed[i],r=await api("bloatre",{n:x.n});toast(r);if(r.includes("Open the Store"))api("storeopen?n="+encodeURIComponent(x.n));f()};
$("gb2").onclick=()=>api("tweak",{keys:["gamebar","gamedvr"],undo:0});f();const t=setInterval(async()=>{const j=await api("job");if(was&&!j.run)f();was=j.run},2500),c=jl();return()=>{clearInterval(t);c()}}
function wu(el){el.innerHTML=`<div class=grid style="grid-template-columns:1fr 1fr"><div class=card><b>Windows Update</b><div class=tb style="margin:10px 0"><button class=pri id=sc2>Scan for updates</button><button id=ins>Install selected</button></div><div class=tb><select id=wk><option value=1>1 week<option value=2>2 weeks<option value=3>3 weeks<option value=4>4 weeks<option value=5>5 weeks</select><button id=pa>Pause updates</button><button id=re>Resume</button><span id=ps2 style=color:var(--m)></span></div><div class=tb><button id=hi>Update history</button><input id=kb placeholder="KB number" style=width:120px><button id=un>Uninstall update</button></div><div style=color:var(--m)>Scanning, pausing and installing need Administrator. Installing can need a restart.</div></div>
<div class=card><b>Drivers</b><div class=tb style="margin:10px 0"><button class=pri id=dl>List drivers</button><input id=df placeholder="Filter..." style=flex:1></div><div class=tb><button data-w=nvidia>NVIDIA drivers</button><button data-w=amd>AMD drivers</button><button data-w=intel>Intel drivers</button></div><div style=color:var(--m)>An old date doesn't always mean outdated. The update scan also lists drivers that Windows Update offers.</div></div></div>
<div class="card sc" style="margin-bottom:14px"><table><thead><tr><th><th>Update<th>KB<th>Type<th>Size</thead><tbody id=ut></tbody></table></div><div class="card sc"><table><thead><tr><th>Device<th>Maker<th>Version<th>Date<th>Age</thead><tbody id=dt></tbody></table></div><div class=card style="margin-top:14px"><pre id=jl class=sc style=height:140px></pre></div>`;
let D=[];const ps_=async()=>{const r=await api("wupause");$("ps2").textContent=r.until?"Paused until "+r.until.slice(0,10):"Not paused"};
$("sc2").onclick=async()=>{$("ut").innerHTML="<tr><td colspan=5>Searching Windows Update (can take a minute)...";const U=await api("wuscan");$("ut").innerHTML=U.map(x=>`<tr><td><input type=checkbox class=uk value="${x.id}"><td>${E(x.t)}<td>${E(x.k?"KB"+x.k:"")}<td>${x.drv?"Driver":"Software"}<td>${B(x.sz)}`).join("")||"<tr><td colspan=5>You're up to date."};
$("ins").onclick=()=>{const ids=[...document.querySelectorAll(".uk:checked")].map(x=>x.value);if(ids.length&&confirm("Download and install "+ids.length+" update(s)?"))api("wuinst",{ids})};
$("pa").onclick=async()=>{await api("wupause",{weeks:+$("wk").value});ps_()};$("re").onclick=async()=>{await api("wupause",{weeks:0});ps_()};
$("hi").onclick=async()=>{const h=await api("wuhist");$("ut").innerHTML=h.map(x=>`<tr><td><td>${E(x.t)}<td><td>${x.d}<td>${["","In progress","Succeeded","Succeeded with errors","Failed","Aborted"][x.r]||x.r}`).join("")};
$("un").onclick=async()=>{if(confirm("Uninstall KB"+$("kb").value+"?"))toast(await api("wuun",{kb:$("kb").value.replace(/\D/g,"")}))};
const dd=()=>{const f=$("df").value.toLowerCase(),y=Date.now();$("dt").innerHTML=D.filter(x=>!f||(x.n+x.m+x.c).toLowerCase().includes(f)).sort((a,b)=>a.d>b.d?1:-1).slice(0,400).map(x=>{const a=(y-Date.parse(x.d))/31557600000;return`<tr><td>${E(x.n)}<td>${E(x.m)}<td class=mono>${E(x.v)}<td>${x.d}<td style="color:${a>3?"#f87171":a>1.5?"#fbbf24":"inherit"}">${a.toFixed(1)} y`}).join("")};
$("dl").onclick=async()=>{D=await api("drivers");dd()};$("df").oninput=dd;el.querySelectorAll("[data-w]").forEach(b=>b.onclick=()=>api("weblink?k="+b.dataset.w));ps_();return jl()}
function px(el){el.innerHTML=`<div class=grid style="grid-template-columns:1fr 1.4fr"><div class=card><b>Proxy</b><div id=pst style="color:var(--m);margin:8px 0"></div><input id=pv placeholder="Proxy, e.g. 127.0.0.1:8080" class=mono style=width:100%><input id=pb placeholder="Bypass list (optional)" class=mono style="width:100%;margin-top:8px"><div class=tb style="margin:10px 0"><button class=pri id=pon>Turn on</button><button id=pof>Turn off all proxies</button></div><input id=pa2 placeholder="PAC script address (optional)" class=mono style=width:100%><div class=tb style="margin:10px 0 0"><button id=pset>Set PAC</button><button id=pwr>Reset WinHTTP</button></div><pre id=pw2 style="margin-top:10px;color:var(--m)"></pre></div>
<div class=card><b>Hosts file</b><div class=tb style="margin:10px 0"><input id=hi2 placeholder="IP, e.g. 0.0.0.0" class=mono style=width:130px><input id=hh placeholder=hostname class=mono style=flex:1><button class=pri id=ha>Add</button><button id=hb>Block site</button><button id=hr2>Restore backup</button></div><div class=sc><table><thead><tr><th>On<th>IP<th>Hostname<th></thead><tbody id=ht></tbody></table></div><div style="color:var(--m);margin-top:8px">Needs Administrator. The first change saves a backup of your original hosts file. Windows Defender may block edits to this file.</div></div></div>`;
const pf=async r=>{const p=r||await api("proxy");$("pst").textContent=p.on?"Manual proxy is ON: "+p.server:p.pac?"Using PAC script: "+p.pac:"No proxy is set";$("pv").value=p.server;$("pb").value=p.bypass;$("pa2").value=p.pac;$("pw2").textContent=p.winhttp};
const pp=async b=>{await pf(await api("proxy",b));toast("Proxy settings updated")};
$("pon").onclick=()=>pp({op:"on",server:$("pv").value,bypass:$("pb").value});$("pof").onclick=()=>pp({op:"off"});$("pset").onclick=()=>pp({op:"pac",pac:$("pa2").value});$("pwr").onclick=()=>pp({op:"winhttpreset"});pf();
let H2=[];const hf=async b=>{const r=await api("hosts",b||{});H2=r.entries;$("ht").innerHTML=H2.map(e=>`<tr><td><input type=checkbox ${e.on?"checked":""} onchange="HT(${e.i})"><td class=mono>${E(e.ip)}<td>${E(e.h)}<td><button onclick="HD(${e.i})">Remove</button>`).join("")||"<tr><td colspan=4>No entries.";$("hr2").disabled=!r.bak};
window.HT=i=>hf({op:"toggle",i});window.HD=i=>hf({op:"del",i});$("ha").onclick=()=>hf({op:"add",ip:$("hi2").value,host:$("hh").value});$("hb").onclick=()=>hf({op:"block",host:$("hh").value});$("hr2").onclick=()=>{if(confirm("Restore the original hosts file?"))hf({op:"restore"})};hf()}
function ct(el){el.innerHTML=`<div class=grid style="grid-template-columns:1.2fr 1fr"><div class=card><b>Controller tester</b><div style="color:var(--m);margin:8px 0">Connect a controller and press any button so the app can see it.</div><div id=gpl></div><div class=tb style="margin-top:10px"><button id=rum>Rumble test</button></div></div>
<div class=card><b>Refresh rate test</b><div class=tb style="margin:10px 0"><button class=pri id=rr>Measure (3 s)</button></div><pre id=ro>Press Measure.</pre><div style="height:14px;margin-top:10px;background:var(--bg);border-radius:7px;position:relative;overflow:hidden"><i id=rdot style="position:absolute;top:0;left:0;width:36px;height:14px;border-radius:7px;background:var(--accent-hex)"></i></div></div></div>
<div class=card style="margin-top:16px"><b>Dead pixel / color test</b><div style="color:var(--m);margin:8px 0">Fills the screen with solid colors. Click or press Space or &rarr; for the next color, &larr; to go back, Esc to exit. Look for dots that stay a different color.</div><button class=pri id=dp>Start full-screen test</button></div>`;
let raf=0,n=0;const gl=()=>{if(n++%3==0){const g=[...(navigator.getGamepads?navigator.getGamepads():[])].filter(Boolean);$("gpl").innerHTML=g.length?g.map(p=>`<div style="margin-bottom:12px"><div class=mono>${E(p.id)} <span style=color:var(--m)>(${p.mapping||"unmapped"})</span></div><div style="display:flex;flex-wrap:wrap;gap:6px;margin:8px 0">${p.buttons.map((b,i)=>`<span style="width:28px;height:28px;border-radius:50%;display:grid;place-items:center;font-size:10px;border:1px solid var(--border-subtle);background:${b.pressed?"var(--accent-hex)":"var(--ctl)"};color:${b.pressed?"#050810":"inherit"}">${i}</span>`).join("")}</div>${p.axes.map((a,i)=>`<div style="display:flex;gap:8px;align-items:center;font-size:11px"><span style=width:46px>Axis ${i}</span><span class=bar style="flex:1;margin:4px 0"><i style="width:${(a+1)*50}%"></i></span><span class=mono style=width:44px>${a.toFixed(2)}</span></div>`).join("")}</div>`).join(""):"<span style=color:var(--m)>No controller detected yet.</span>"}raf=requestAnimationFrame(gl)};gl();
$("rum").onclick=()=>{const p=[...(navigator.getGamepads?navigator.getGamepads():[])].find(Boolean);if(p&&p.vibrationActuator)p.vibrationActuator.playEffect("dual-rumble",{duration:600,strongMagnitude:1,weakMagnitude:1});else toast("No controller with rumble found")};
$("rr").onclick=()=>{$("ro").textContent="Measuring...";const t=[];let last=performance.now(),st=last;const step=x=>{t.push(x-last);last=x;$("rdot").style.left=((x/6)%100)*.9+"%";if(x-st<3000)requestAnimationFrame(step);else{const a=t.slice(1),m=a.reduce((p,q)=>p+q,0)/a.length,sd=Math.sqrt(a.reduce((p,q)=>p+(q-m)**2,0)/a.length),md=[...a].sort((p,q)=>p-q)[a.length>>1],drop=a.filter(q=>q>md*1.5).length;$("ro").textContent=`Average: ${(1000/m).toFixed(1)} Hz (${m.toFixed(2)} ms per frame)\nFastest frame: ${(1000/Math.min(...a)).toFixed(0)} Hz, slowest: ${(1000/Math.max(...a)).toFixed(0)} Hz\nJitter: ${sd.toFixed(2)} ms\nLate frames: ${drop} of ${a.length}\n(This is the rate the app can see. It can't show more than your display's current setting.)`}};requestAnimationFrame(step)};
$("dp").onclick=()=>{const C=["#000","#fff","#f00","#0f0","#00f","#0ff","#f0f","#ff0","#808080"];let i=0;const d=document.createElement("div");d.style.cssText="position:fixed;inset:0;z-index:200;cursor:none;background:#000";document.body.appendChild(d);if(d.requestFullscreen)d.requestFullscreen().catch(()=>0);
const nx=s=>{i=(i+s+C.length)%C.length;d.style.background=C[i]},kd=e=>{if(e.key=="Escape")end();else if(e.key=="ArrowRight"||e.key==" "){e.preventDefault();nx(1)}else if(e.key=="ArrowLeft")nx(-1)},fs=()=>{if(!document.fullscreenElement)end()},end=()=>{document.removeEventListener("keydown",kd,true);document.removeEventListener("fullscreenchange",fs);d.remove();if(document.fullscreenElement)document.exitFullscreen().catch(()=>0)};
d.onclick=()=>nx(1);document.addEventListener("keydown",kd,true);document.addEventListener("fullscreenchange",fs)};return()=>cancelAnimationFrame(raf)}
function mixv(el){el.innerHTML=`<div class=tb><button id=r>Refresh</button><span style=color:var(--m)>Per-app volume. An app shows up once it has played sound.</span></div><div class=card id=mx></div>`;
let i=0;const f=async()=>{try{const r=await api("mixer");$("mx").innerHTML=r.map(x=>`<div style="display:flex;gap:12px;align-items:center;padding:8px 0;border-bottom:1px solid var(--border-subtle)"><span style="width:170px;overflow:hidden;text-overflow:ellipsis">${E(x.n)} ${x.act?"<span class=chip>playing</span>":""}</span><input type=range min=0 max=100 value=${x.vol} data-p=${x.pid} style=flex:1><span class=mono style=width:44px>${x.vol}%</span><button data-m=${x.pid} class="${x.mute?"pri":""}">${x.mute?"Muted":"Mute"}</button></div>`).join("")||"<span style=color:var(--m)>No apps have played audio yet.</span>";
el.querySelectorAll("[data-p]").forEach(s=>s.oninput=()=>{s.nextElementSibling.textContent=s.value+"%";clearTimeout(s.t);s.t=setTimeout(()=>api("mixer",{op:"set",pid:s.dataset.p,vol:s.value/100}).catch(()=>0),80)});
el.querySelectorAll("[data-m]").forEach((b,k)=>b.onclick=async()=>{await api("mixer",{op:"set",pid:b.dataset.m,mute:!r[k].mute});f()})}catch(e){clearInterval(i);$("mx").innerHTML="<span style=color:var(--m)>The mixer isn't available. It needs pycaw (see Setup).</span>"}};
$("r").onclick=f;f();i=setInterval(()=>{if(!document.activeElement||document.activeElement.type!="range")f()},4000);return()=>clearInterval(i)}
async function pwned(pw){const b=await crypto.subtle.digest("SHA-1",new TextEncoder().encode(pw)),h=[...new Uint8Array(b)].map(x=>x.toString(16).padStart(2,"0")).join("").toUpperCase(),t=await(await fetch("https://api.pwnedpasswords.com/range/"+h.slice(0,5))).text(),m=t.split("\n").find(l=>l.startsWith(h.slice(5)));return m?parseInt(m.split(":")[1]):0}
function sc(el){el.innerHTML=`<div class=tb><button class=pri id=rn>Run checks</button><button id=cp>Copy support report</button><span style=color:var(--m)>Shows what will and won't work on this PC. Send the report to whoever built the toolbox if something breaks.</span></div><div class=grid style="grid-template-columns:1fr 1fr"><div class="card sc"><table><tbody id=t></tbody></table></div><div class="card sc"><b>Tools that will be limited here</b><div id=lm style=margin-top:10px></div></div></div>`;
const REQ={gp:["NVIDIA GPU"],se:["LibreHardwareMonitor"],wf:["Wi-Fi adapter"],wx:["Wi-Fi adapter"],pc:["Administrator rights"],fw:["Administrator rights"],dn:["Administrator rights"],wu:["Administrator rights"],sv:["Administrator rights"],bl:["Administrator rights"],sm:["Administrator rights"],db:["Administrator rights"],wa:["Administrator rights"],ap:["winget"],su:["winget"],ai:["Ollama (Vision AI)"],om:["Ollama (Vision AI)"],vx:["pycaw (volume mixer)"],dg:["PowerShell"]};
const run=async()=>{const r=await api("selfcheck"),m=Object.fromEntries(r.map(x=>[x.c,x]));$("t").innerHTML=r.map(x=>`<tr><td>${x.s=="ok"?"&#9989;":x.s=="warn"?"&#9888;&#65039;":"&#10060;"}<td>${E(x.c)}<td style=color:var(--m)>${E(x.d)}`).join("");
$("lm").innerHTML=Object.entries(REQ).filter(([k,v])=>V[k]&&v.some(c=>m[c]&&m[c].s!="ok")).map(([k,v])=>`<div class=row onclick="go('${k}')"><b>${E(V[k].t)}</b> <span style=color:var(--m)>needs: ${v.filter(c=>m[c]&&m[c].s!="ok").join(", ")}</span></div>`).join("")||"<span style=color:var(--m)>Everything checked is available.</span>"};
$("rn").onclick=run;$("cp").onclick=async()=>{try{await navigator.clipboard.writeText(await api("support"));toast("Support report copied")}catch{toast("Copy failed")}};run()}
function ch(el){el.innerHTML=`<div class=tb><button id=r>Refresh</button><span style=color:var(--m)>Every change the toolbox makes is listed here. Undo appears where it is safe to reverse.</span></div><div class="card sc"><table><thead><tr><th>When<th>What<th>Details<th></thead><tbody id=t></tbody></table></div>`;
const f=async()=>{const r=await api("changes");$("t").innerHTML=r.map(x=>`<tr><td class=mono>${E(x.t)}<td>${E(x.a)}${x.done?" <span class=chip>undone</span>":""}<td style=color:var(--m)>${E(x.d)}<td>${x.can?`<button onclick="CU(${x.i})">Undo</button>`:""}`).join("")||"<tr><td colspan=4>No changes recorded yet."};
window.CU=async i=>{if(confirm("Undo this change?")){toast(await api("undo",{i}));setTimeout(f,1500)}};$("r").onclick=f;f()}
function sk(el){el.innerHTML=`<div class=grid style="grid-template-columns:1fr 1fr"><div class=card><b>New scheduled task</b><div class=tb style="margin:10px 0"><select id=tk></select></div><div class=tb><select id=ev2><option value=daily>Daily at<option value=hours>Every N hours<option value=minutes>Every N minutes</select><input id=at type=time value=03:00><input id=nn type=number min=1 value=1 style=width:70px><button class=pri id=ad>Add</button></div><div style=color:var(--m)>Tasks run while the toolbox is open. Results are written to Change History.</div></div><div class=card><b>Start with Windows</b><div style="color:var(--m);margin:8px 0">Opens the toolbox when you sign in, as administrator and without a prompt, so scheduled tasks keep running.</div><button id=au2>...</button></div></div><div class="card sc"><table><thead><tr><th>Task<th>Schedule<th></thead><tbody id=t></tbody></table></div>`;
const f=async b=>{const r=await api("sched",b||{op:"list"}),cur=$("tk").value;$("tk").innerHTML=Object.entries(r.catalog).map(([k,n])=>`<option value=${k}>${E(n)}`).join("");if(cur)$("tk").value=cur;$("t").innerHTML=r.tasks.map(x=>`<tr><td>${E(x.label)}<td>${x.every=="daily"?"Daily at "+x.at:"Every "+x.n+" "+x.every}<td><button onclick="SR('${x.id}')">Run now</button> <button onclick="SD('${x.id}')">Remove</button>`).join("")||"<tr><td colspan=3>Nothing scheduled.";$("au2").textContent=r.auto?"Turn off Start with Windows":"Turn on Start with Windows";$("au2").onclick=()=>f({op:"autoset",on:!r.auto})};
window.SR=id=>f({op:"run",id});window.SD=id=>f({op:"del",id});$("ad").onclick=()=>f({op:"add",task:$("tk").value,every:$("ev2").value,n:+$("nn").value,at:$("at").value});f()}
function sx(el){const FIX=["fw","rt","sig","rdp","smb1","guest","uac"];el.innerHTML=`<div class=grid style="grid-template-columns:200px 1fr"><div class=card style=text-align:center><div id=sco style="font-size:44px;font-weight:700">-</div><div class=sub id=scl>Run the check</div><button class=pri id=rn style=margin-top:12px>Check now</button></div><div class="card sc"><table><tbody id=t></tbody></table></div></div>
<div class=card style="margin-top:16px"><b>More checks</b><div class=tb style="margin:10px 0"><button id=b1>Save baseline</button><button id=b2>Compare to baseline</button><button id=b3>Saved Wi-Fi audit</button><input id=pw3 type=password placeholder="Password to check" style=width:200px><button id=b4>Breach check</button></div><pre id=o style=min-height:60px>The baseline records services, scheduled tasks, startup items, the hosts file and DNS servers, then shows what changed. The breach check never sends your password: only a 5-character hash prefix goes to haveibeenpwned.com.</pre></div><div class=card style="margin-top:14px"><pre id=jl class=sc style=height:120px></pre></div>`;
let C=[];const run=async()=>{$("t").innerHTML="<tr><td>Checking...";C=await api("seccheck");const k=C.filter(x=>x.ok!==null),p=k.filter(x=>x.ok).length,s=k.length?Math.round(p/k.length*100):0;$("sco").textContent=s+"%";$("sco").style.color=s>=85?"#34d399":s>=60?"#fbbf24":"#f87171";$("scl").textContent=p+" of "+k.length+" checks passed";
$("t").innerHTML=C.map(x=>`<tr><td>${x.ok===null?"&#9898;":x.ok?"&#9989;":"&#10060;"}<td>${E(x.n)}<td style=color:var(--m)>${E(x.d)}<td>${x.ok===false&&FIX.includes(x.id)?`<button onclick="XF('${x.id}')">Fix</button>`:""}`).join("")};
window.XF=id=>{if(confirm("Apply this fix? A restore point is created first."))api("secfix",{id})};$("rn").onclick=run;$("b1").onclick=async()=>{$("o").textContent=await api("persist?op=save")};$("b2").onclick=async()=>{$("o").textContent="Comparing...";$("o").textContent=await api("persist?op=compare")};$("b3").onclick=async()=>{$("o").textContent=await api("wifiaudit")};
$("b4").onclick=async()=>{try{const n=await pwned($("pw3").value);$("o").textContent=n?"Found in "+n.toLocaleString()+" known breaches. Do not use this password.":"Not found in known breaches."}catch{$("o").textContent="Couldn't reach the breach database."}};run();return jl()}
function cf(el){el.innerHTML=`<div class=grid style="grid-template-columns:1.4fr 1fr"><div class=card><b>Find files</b><div class=tb style="margin:10px 0"><input id=fp class=mono placeholder="Folder (blank = your user folder)" style=flex:1><select id=fk><option value=dup>Duplicate files<option value=large>Large files<option value=empty>Empty folders<option value=broken>Broken shortcuts</select></div><div class=tb><span>Min MB</span><input id=fm type=number value=50 style=width:80px><span>Older than (days)</span><input id=fd type=number value=0 style=width:80px><button class=pri id=fs>Scan</button></div><div class=tb><button id=fe>Select extras (keep 1st of each group)</button><button id=fx>Move selected to Recycle Bin</button><span id=fi style=color:var(--m)></span></div></div><div class=card><b>Caches</b><div class=tb style="margin:10px 0"><button id=cs>Measure</button><button class=pri id=cd>Clean selected</button></div><div id=cl></div></div></div><div class="card sc" style="margin-top:14px"><table><thead><tr><th><th>Path<th>Size<th>Modified<th>Group</thead><tbody id=t></tbody></table></div>`;
let R=[];const draw=()=>{$("t").innerHTML=R.map((x,i)=>`<tr><td><input type=checkbox class=rk data-i=${i}><td class=mono style=word-break:break-all>${E(x.p)}<td>${x.s?B(x.s):"-"}<td>${new Date(x.m*1000).toISOString().slice(0,10)}<td>${x.g||""}`).join("")||"<tr><td colspan=5>Nothing found."};
$("fs").onclick=async()=>{$("fi").textContent="Scanning (up to a couple of minutes)...";R=await api("finder",{kind:$("fk").value,path:$("fp").value,mb:+$("fm").value,days:+$("fd").value});$("fi").textContent=R.length+" found";draw()};
$("fe").onclick=()=>{const seen=new Set();document.querySelectorAll(".rk").forEach(c=>{const g=R[c.dataset.i].g;if(!g)return;c.checked=seen.has(g);seen.add(g)})};
$("fx").onclick=async()=>{const p=[...document.querySelectorAll(".rk:checked")].map(c=>R[c.dataset.i].p);if(p.length&&confirm("Move "+p.length+" item(s) to the Recycle Bin?")){toast(await api("finderdel",{paths:p}));R=R.filter(x=>!p.includes(x.p));draw()}};
$("cs").onclick=async()=>{$("cl").innerHTML="Measuring...";$("cl").innerHTML=(await api("caches")).map(x=>`<label style="display:flex;gap:8px;margin:4px 0"><input type=checkbox class=ck value=${x.id}><span style=flex:1>${E(x.n)}</span><span class=mono>${B(x.s)}</span></label>`).join("")};
$("cd").onclick=async()=>{const ids=[...document.querySelectorAll(".ck:checked")].map(c=>c.value);if(ids.length&&confirm("Clean "+ids.length+" cache(s)? Close the browsers first."))toast(await api("cachedel",{ids}))};draw()}
function ev(el){el.innerHTML=`<div class=tb><select id=sc3><option value=user>User variables<option value=system>System variables (admin)</select><input id=nm placeholder=NAME class=mono style=width:160px><input id=vl placeholder=value class=mono style=flex:1><button class=pri id=sv3>Set</button><button id=cp3>Clean PATH (remove missing + duplicates)</button></div><div class="card sc"><table><thead><tr><th>Name<th>Value<th></thead><tbody id=t></tbody></table></div>`;
let D={user:[],system:[]};const f=d=>{D=d;$("t").innerHTML=D[$("sc3").value].map((x,i)=>x.e?`<tr><td class=mono>${E(x.n)}<td>${x.e.map(p=>`<div class=mono style="color:${p.dead?"#f87171":p.dup?"#fbbf24":"inherit"}">${E(p.p)} ${p.dead?"(missing)":p.dup?"(duplicate)":""}</div>`).join("")}<td>`:`<tr><td class=mono>${E(x.n)}<td class=mono style=word-break:break-all>${E(x.v)}<td><button onclick="EV(${i})">Remove</button>`).join("")};
window.EV=async i=>{const x=D[$("sc3").value][i];if(confirm("Remove "+x.n+"? The old value is kept in Change History so you can undo."))f(await api("envset",{scope:$("sc3").value,name:x.n,value:null}))};
$("sc3").onchange=()=>f(D);$("sv3").onclick=async()=>f(await api("envset",{scope:$("sc3").value,name:$("nm").value,value:$("vl").value}));
$("cp3").onclick=async()=>{const s=$("sc3").value,p=D[s].find(x=>x.e);if(!p)return;const bad=p.e.filter(x=>x.dead||x.dup).length;if(bad&&confirm("Rewrite PATH without "+bad+" entries?"))f(await api("envset",{scope:s,name:p.n,value:p.e.filter(x=>!x.dead&&!x.dup).map(x=>x.p).join(";")}))};api("envget").then(f)}
function dt(el){const TL={
regex:["Regex tester",`<div class=tb><input id=a1 class=mono placeholder="pattern" style=flex:1><input id=a2 class=mono value=g style=width:70px></div><textarea id=a3 style="width:100%;height:26vh" placeholder="text to test"></textarea><pre id=o></pre>`,()=>{const f=()=>{try{const fl=$("a2").value.includes("g")?$("a2").value:$("a2").value+"g",m=[...$("a3").value.matchAll(new RegExp($("a1").value,fl))];$("o").textContent=m.length+" match(es)\n"+m.slice(0,100).map(x=>x.index+": "+x[0]+(x.length>1?"   groups: "+x.slice(1).join(" | "):"")).join("\n")}catch(e){$("o").textContent=e.message}};["a1","a2","a3"].forEach(i=>$(i).oninput=f)}],
jwt:["JWT decoder",`<textarea id=a1 style="width:100%;height:18vh" placeholder="paste a JWT (it is decoded here, never sent anywhere)"></textarea><pre id=o></pre>`,()=>{$("a1").oninput=()=>{try{const p=$("a1").value.trim().split(".").slice(0,2).map(s=>JSON.parse(decodeURIComponent(escape(atob(s.replace(/-/g,"+").replace(/_/g,"/")))))),d=k=>p[1][k]?k+": "+new Date(p[1][k]*1000).toLocaleString()+"\n":"";$("o").textContent=JSON.stringify(p[0],null,2)+"\n"+JSON.stringify(p[1],null,2)+"\n\n"+d("iat")+d("exp")+d("nbf")}catch(e){$("o").textContent="Not a valid JWT"}}}],
time:["Timestamps",`<div class=tb><input id=a1 class=mono placeholder="epoch seconds / ms, or a date" style=flex:1><button id=a2>Now</button></div><pre id=o></pre>`,()=>{const f=()=>{let v=$("a1").value.trim(),d=/^\d+$/.test(v)?new Date(v.length>11?+v:v*1000):new Date(v);$("o").textContent=isNaN(d)?"Not a date":"Local: "+d.toString()+"\nUTC:   "+d.toUTCString()+"\nISO:   "+d.toISOString()+"\nEpoch: "+Math.floor(d/1000)+" s / "+(+d)+" ms"};$("a1").oninput=f;$("a2").onclick=()=>{$("a1").value=Math.floor(Date.now()/1000);f()}}],
base:["Number bases",`<div class=grid style="grid-template-columns:repeat(2,1fr)"><input id=b10 class=mono placeholder=decimal><input id=b16 class=mono placeholder=hex><input id=b2 class=mono placeholder=binary><input id=b8 class=mono placeholder=octal></div>`,()=>{[["b10",10],["b16",16],["b2",2],["b8",8]].forEach(([i,r])=>$(i).oninput=()=>{const n=parseInt($(i).value,r);[["b10",10],["b16",16],["b2",2],["b8",8]].forEach(([j,q])=>{if(j!=i)$(j).value=isNaN(n)?"":n.toString(q)})})}],
diff:["Text diff",`<div class=grid style="grid-template-columns:1fr 1fr"><textarea id=a1 style=height:24vh placeholder=Original></textarea><textarea id=a2 style=height:24vh placeholder=Changed></textarea></div><button class=pri id=a3>Compare</button><pre id=o style=margin-top:10px></pre>`,()=>{$("a3").onclick=()=>{const a=$("a1").value.split("\n"),b=$("a2").value.split("\n"),m=a.length,n=b.length,L=Array.from({length:m+1},()=>new Array(n+1).fill(0));for(let i=m-1;i>=0;i--)for(let j=n-1;j>=0;j--)L[i][j]=a[i]==b[j]?L[i+1][j+1]+1:Math.max(L[i+1][j],L[i][j+1]);let i=0,j=0,o=[];while(i<m&&j<n){if(a[i]==b[j]){o.push("  "+a[i]);i++;j++}else if(L[i+1][j]>=L[i][j+1])o.push("- "+a[i++]);else o.push("+ "+b[j++])}while(i<m)o.push("- "+a[i++]);while(j<n)o.push("+ "+b[j++]);$("o").textContent=o.join("\n")}}],
view:["JSON / CSV viewer",`<textarea id=a1 style="width:100%;height:24vh" placeholder="paste JSON or CSV"></textarea><div class=tb style="margin:10px 0"><button id=a2>Pretty JSON</button><button id=a3>CSV as table</button></div><pre id=o></pre><div id=ot class=sc></div>`,()=>{$("a2").onclick=()=>{try{$("o").textContent=JSON.stringify(JSON.parse($("a1").value),null,2);$("ot").innerHTML=""}catch(e){$("o").textContent=e.message}};$("a3").onclick=()=>{$("o").textContent="";$("ot").innerHTML="<table>"+$("a1").value.trim().split("\n").map((l,i)=>"<tr>"+l.split(",").map(c=>(i?"<td>":"<th>")+E(c.trim())).join("")+"</tr>").join("")+"</table>"}}],
hash:["Hash & UUID",`<textarea id=a1 style="width:100%;height:16vh" placeholder="text to hash"></textarea><div class=tb style="margin:10px 0"><button class=pri id=a2>Hash</button><button id=a3>New UUID</button></div><pre id=o></pre>`,()=>{$("a2").onclick=async()=>{const d=new TextEncoder().encode($("a1").value);$("o").textContent=(await Promise.all(["SHA-1","SHA-256","SHA-384","SHA-512"].map(async a=>a+"  "+[...new Uint8Array(await crypto.subtle.digest(a,d))].map(x=>x.toString(16).padStart(2,"0")).join("")))).join("\n")};$("a3").onclick=()=>{$("o").textContent=crypto.randomUUID()}}],
api:["API tester",`<div class=tb><select id=a1><option>GET<option>POST<option>PUT<option>PATCH<option>DELETE</select><input id=a2 class=mono placeholder="https://..." style=flex:1><button class=pri id=a3>Send</button></div><div class=grid style="grid-template-columns:1fr 1fr"><textarea id=a4 class=mono style=height:14vh placeholder="Headers, one per line"></textarea><textarea id=a5 class=mono style=height:14vh placeholder=Body></textarea></div><pre id=o class=sc style=height:34vh></pre>`,()=>{$("a3").onclick=async()=>{$("o").textContent="Sending...";$("o").textContent=await api("apireq",{method:$("a1").value,url:$("a2").value,headers:$("a4").value,body:$("a5").value})}}],
git:["Git",`<div class=tb><input id=a1 class=mono placeholder="Project folder" style=flex:1><button data-g=status>Status</button><button data-g=log>Log</button><button data-g=branch>Branches</button></div><pre id=o></pre>`,()=>{el.querySelectorAll("[data-g]").forEach(b=>b.onclick=async()=>{$("o").textContent=await api("git?path="+encodeURIComponent($("a1").value)+"&k="+b.dataset.g)})}],
tail:["Log tailer",`<div class=tb><input id=a1 class=mono placeholder="Path of a log file" style=flex:1><input id=a2 placeholder="Highlight / filter" style=width:180px><button class=pri id=a3>Start</button></div><pre id=o class=sc style=height:50vh></pre>`,()=>{$("a3").onclick=()=>{if(tmr){clearInterval(tmr);tmr=0;$("a3").textContent="Start";return}$("a3").textContent="Stop";const f=async()=>{try{const f2=$("a2").value.toLowerCase(),l=(await api("tail?path="+encodeURIComponent($("a1").value))).filter(x=>!f2||x.toLowerCase().includes(f2));$("o").textContent=l.join("\n");$("o").scrollTop=1e9}catch{clearInterval(tmr);tmr=0}};f();tmr=setInterval(f,2000)}}]};
let tmr=0;el.innerHTML=`<div class=tb>${Object.entries(TL).map(([k,v])=>`<button data-t=${k}>${v[0]}</button>`).join("")}</div><div class=card id=dp></div>`;
const show=k=>{if(tmr){clearInterval(tmr);tmr=0}el.querySelectorAll("[data-t]").forEach(b=>b.classList.toggle("pri",b.dataset.t==k));$("dp").innerHTML=TL[k][1];TL[k][2]()};el.querySelectorAll("[data-t]").forEach(b=>b.onclick=()=>show(b.dataset.t));show("regex");return()=>clearInterval(tmr)}
function gl(el){el.innerHTML=`<div class=tb><input id=q placeholder="Filter games..." style=flex:1><button id=r>Rescan</button><span id=m style=color:var(--m)></span></div><div class="card sc"><table><thead><tr><th>Game<th>Store<th>Size<th></thead><tbody id=t></tbody></table></div>`;
let L=[];const draw=()=>{const f=$("q").value.toLowerCase(),r=L.filter(x=>!f||x.n.toLowerCase().includes(f));$("m").textContent=r.length+" games, "+B(r.reduce((a,x)=>a+x.s,0));$("t").innerHTML=r.map(x=>`<tr><td>${E(x.n)}<td>${x.src}<td>${B(x.s)}<td><button onclick="GL('${x.src}','${E(x.id)}')">Launch</button>`).join("")||"<tr><td colspan=4>No Steam or Epic games found."};
window.GL=(s,i)=>api("gamego",{src:s,id:i}).catch(()=>0);$("q").oninput=draw;$("r").onclick=async()=>{L=await api("games");draw()};api("games").then(r=>{L=r;draw()})}
function io(el){el.innerHTML=`<div class=grid style="grid-template-columns:1fr 1fr"><div class=card><b>Camera</b><div class=tb style="margin:10px 0"><button class=pri id=cs>Start</button><button id=cx>Stop</button></div><video id=vd autoplay playsinline muted style="width:100%;border-radius:12px;background:#000;max-height:260px"></video></div><div class=card><b>Microphone</b><div class=tb style="margin:10px 0"><button class=pri id=ms>Start</button><button id=mx>Stop</button></div><div class=bar style=height:16px><i id=lv style=width:0></i></div><div class=sub id=ml>Speak to see the level.</div></div>
<div class=card><b>Keyboard</b><div style="color:var(--m);margin:6px 0">Click the box, then press keys. Hold several together to test ghosting.</div><div id=kb tabindex=0 class=mono style="min-height:90px;border:1px dashed var(--border-subtle);border-radius:10px;padding:10px;outline:none;white-space:pre-wrap">Click here</div></div><div class=card><b>Mouse</b><div id=mp2 class=mono style="height:120px;border:1px dashed var(--border-subtle);border-radius:10px;display:grid;place-items:center;text-align:center">Move and click here</div><div class=sub id=mi style=margin-top:8px></div></div></div>`;
let cam=null,mic=null,ac=null,raf=0,n=0;const stopC=()=>{if(cam){cam.getTracks().forEach(t=>t.stop());cam=null}$("vd").srcObject=null},stopM=()=>{cancelAnimationFrame(raf);if(mic){mic.getTracks().forEach(t=>t.stop());mic=null}if(ac){ac.close();ac=null}};
$("cs").onclick=async()=>{try{stopC();cam=await navigator.mediaDevices.getUserMedia({video:true});$("vd").srcObject=cam}catch(e){toast("Camera unavailable",e.message)}};$("cx").onclick=stopC;
$("ms").onclick=async()=>{try{stopM();mic=await navigator.mediaDevices.getUserMedia({audio:true});ac=new AudioContext();const an=ac.createAnalyser();an.fftSize=512;ac.createMediaStreamSource(mic).connect(an);const d=new Uint8Array(an.fftSize),lp=()=>{an.getByteTimeDomainData(d);let v=0;d.forEach(x=>v=Math.max(v,Math.abs(x-128)));v/=128;$("lv").style.width=Math.min(100,v*140)+"%";$("ml").textContent="Level "+Math.round(v*100)+"%";raf=requestAnimationFrame(lp)};lp()}catch(e){toast("Microphone unavailable",e.message)}};$("mx").onclick=stopM;
const down=new Set(),kb=$("kb");kb.onkeydown=e=>{e.preventDefault();down.add(e.code);kb.textContent=[...down].join("  +  ")+"\n"+down.size+" key(s) held"};kb.onkeyup=e=>down.delete(e.code);
const mp=$("mp2");mp.addEventListener("pointerrawupdate",()=>n++);mp.onmousedown=e=>{mp.textContent="Button "+e.button+" pressed"};mp.onmouseup=()=>{mp.textContent="Move and click here"};mp.onwheel=e=>{e.preventDefault();mp.textContent="Wheel "+(e.deltaY>0?"down":"up")};
const iv=setInterval(()=>{if(n){$("mi").textContent="About "+n+" position updates per second (move the mouse quickly). Many mice report 125 to 1000 per second.";n=0}},1000);return()=>{stopC();stopM();clearInterval(iv)}}
function sr(el){el.innerHTML=`<div class=tb><select id=sd><option value=30>30 s<option value=60>60 s<option value=120>2 min<option value=300>5 min</select><button class=pri id=s1>CPU stress</button><input id=smb type=number value=1024 style=width:90px><button id=s2>RAM stress (MB)</button><button id=sp2>Stop</button></div><div style="color:var(--m);margin-bottom:10px">Pushes the CPU or RAM hard to check stability and cooling. It stops by itself, and also if the GPU reaches 90 C. Save your work first.</div><div class=grid style="grid-template-columns:repeat(3,1fr)"><div class=card><div class=sub>CPU</div><h2 id=a1>-</h2><svg id=g1 class=spk viewBox="0 0 80 20" style="width:100%;height:40px"></svg></div><div class=card><div class=sub>Memory</div><h2 id=a2>-</h2><svg id=g2 class=spk viewBox="0 0 80 20" style="width:100%;height:40px"></svg></div><div class=card><div class=sub>GPU temperature</div><h2 id=a3>-</h2><svg id=g3 class=spk viewBox="0 0 80 20" style="width:100%;height:40px"></svg></div></div><pre id=so2></pre>`;
const H1=[],H2=[],H3=[];const f=async()=>{const s=await api("stats"),g=await api("gpu"),t=await api("stress");H1.push(s.cpu);H2.push(s.mem);H3.push(g.na?0:g.temp);[H1,H2,H3].forEach(a=>{if(a.length>60)a.shift()});$("a1").textContent=s.cpu+"%";$("a2").textContent=s.mem+"%";$("a3").textContent=g.na?"n/a":g.temp+" C";$("g1").innerHTML=spk(H1,"#38bdf8");$("g2").innerHTML=spk(H2,"#818cf8");$("g3").innerHTML=spk(H3,"#f87171");$("so2").textContent=t.on?"Running... "+t.left+" s left":"Idle"};
$("s1").onclick=()=>api("stress",{op:"cpu",secs:+$("sd").value});$("s2").onclick=()=>api("stress",{op:"ram",secs:+$("sd").value,mb:+$("smb").value});$("sp2").onclick=()=>api("stress",{op:"stop"});f();const i=setInterval(()=>f().catch(()=>0),1500);return()=>clearInterval(i)}
function om(el){el.innerHTML=`<div class=tb><input id=mn placeholder="Model name, e.g. llama3.2:3b" class=mono style=flex:1><button class=pri id=pl>Download</button><button id=rmv>Delete</button><button id=us>Use for Vision chat</button><button id=r>Refresh</button></div><div class=card><pre id=o>Loading...</pre></div><div class=card style="margin-top:14px"><pre id=jl class=sc style=height:120px></pre></div>`;
const f=async()=>{$("o").textContent=await api("ollama",{op:"list"})};$("r").onclick=f;$("pl").onclick=()=>api("ollama",{op:"pull",name:$("mn").value});$("rmv").onclick=async()=>{if(confirm("Delete "+$("mn").value+"?")){toast(await api("ollama",{op:"rm",name:$("mn").value}));f()}};$("us").onclick=()=>{SVL("mdl",$("mn").value);toast("Vision chat will use "+$("mn").value)};f();const t=setInterval(()=>api("job").then(j=>{if(!j.run)f()}).catch(()=>0),8000),c=jl();return()=>{clearInterval(t);c()}}
function th(el){const T={
proc:["Fake processes",`<div class=tb><button class=pri id=a1>Scan</button><span style=color:var(--m)>Looks for impostors of system processes: wrong folder, wrong parent, lookalike names, duplicates.</span></div><pre id=o>Press Scan.</pre>`,()=>{$("a1").onclick=async()=>{$("o").textContent="Scanning...";$("o").textContent=(await api("fakeprocs")).join("\n")}}],
hunt:["Hiding places",`<div class=tb><button class=pri id=a1>Hunt</button><span style=color:var(--m)>Checks WMI subscriptions, debugger hijacks, AppInit DLLs, Winlogon, services, tasks and startup items in user-writable folders. Known vendors are skipped.</span></div><pre id=o class=sc style="height:44vh">Press Hunt (takes about a minute).</pre>`,()=>{$("a1").onclick=async()=>{$("o").textContent="Hunting...";$("o").textContent=(await api("hunt")).join("\n")}}],
live:["Live alerts",`<div class=tb><button class=pri id=a1>-</button><button id=a2>Clear</button><span style=color:var(--m)>Checks every 2 minutes for new services, scheduled tasks and startup items, and alerts you (and Discord).</span></div><div id=o></div>`,poll=>{const f=async(op="get")=>{const r=await api("pwset",{op});$("a1").textContent=r.on?"Stop watching":"Start watching";$("a1").onclick=()=>f(r.on?"off":"on");$("o").innerHTML=r.new.map(x=>`<div>&#9888; ${E(x.t)} ${E(x.m)}</div>`).join("")||"<span style=color:var(--m)>Nothing new.</span>"};$("a2").onclick=()=>f("clear");f();poll(()=>f(),10000)}],
file:["Check a file",`<div class=tb><input id=a1 class=mono placeholder="Path of a file" style=flex:1><button class=pri id=a2>Check</button></div><div class=tb><button id=a3>Ask Vision: is this safe?</button><button id=a4>Move to quarantine</button><button id=a5>Open in Windows Sandbox (no network)</button><button id=a6>Shred (can't be undone)</button></div><pre id=o class=sc style="height:40vh">Shows the signature, hashes, entropy, download mark and a VirusTotal lookup (add a free key in Settings).</pre>`,()=>{const p=()=>$("a1").value.trim().replace(/^"|"$/g,"");$("a2").onclick=async()=>{$("o").textContent="Checking...";$("o").textContent=await api("checkfile",{path:p()})};$("a3").onclick=async()=>{const t=await api("checkfile",{path:p()});$("o").textContent=t;askV("Is this file safe to run? Explain using only these facts and say how confident you are:\n"+t)};$("a4").onclick=async()=>{if(confirm("Move this file into quarantine?")){await api("quar",{op:"add",path:p()});toast("Quarantined")}};$("a5").onclick=async()=>toast(await api("sandbox",{path:p()}));$("a6").onclick=async()=>{if(confirm("Overwrite and permanently delete this file?"))toast(await api("shred",{path:p()}))}}],
dl:["Downloads",`<div class=tb><button class=pri id=a1>Scan Downloads</button><span style=color:var(--m)>Programs and scripts in Downloads, with signature and download-mark status.</span></div><div class=sc style=max-height:30vh><table><thead><tr><th>File<th>Signature<th>From web<th></thead><tbody id=t></tbody></table></div><pre id=o style=margin-top:10px></pre>`,()=>{$("a1").onclick=async()=>{$("t").innerHTML="<tr><td colspan=4>Checking (can take a minute)...";const r=await api("dlscan");$("t").innerHTML=r.map((x,i)=>`<tr><td class=mono style=word-break:break-all>${E(x.p)}<td style="color:${x.s=="Valid"?"#34d399":x.s=="NotSigned"?"#fbbf24":"#f87171"}">${x.s}<td>${x.web?"yes":"-"}<td><button onclick="DC(${i})">Check</button>`).join("")||"<tr><td colspan=4>No programs or scripts found.";window.DC=async i=>{$("o").textContent="Checking...";$("o").textContent=await api("checkfile",{path:r[i].p})}}}],
qu:["Quarantine",`<div class=tb><input id=a1 class=mono placeholder="File to quarantine" style=flex:1><button class=pri id=a2>Quarantine</button></div><table><thead><tr><th>Original place<th>When<th></thead><tbody id=t></tbody></table>`,()=>{const f=async b=>{const r=await api("quar",b||{});$("t").innerHTML=r.map((x,i)=>`<tr><td class=mono style=word-break:break-all>${E(x.orig)}<td>${x.t}<td><button onclick="QR(${i})">Restore</button> <button onclick="QD(${i})">Delete</button>`).join("")||"<tr><td colspan=3>Nothing in quarantine.";window.QR=i=>f({op:"restore",id:r[i].id});window.QD=i=>confirm("Delete permanently?")&&f({op:"delete",id:r[i].id})};$("a2").onclick=()=>f({op:"add",path:$("a1").value});f()}],
ext:["Browser extensions",`<div class=tb><button class=pri id=a1>Audit Chrome and Edge extensions</button><span style=color:var(--m)>Sorted by how many broad permissions each one asks for.</span></div><table><thead><tr><th>Browser<th>Extension<th>Version<th>Broad permissions</thead><tbody id=t></tbody></table>`,()=>{$("a1").onclick=async()=>{const r=await api("extaudit");$("t").innerHTML=r.map(x=>`<tr><td>${x.b}<td>${E(x.n)}<td>${E(x.v)}<td style="color:${x.risk>3?"#f87171":x.risk?"#fbbf24":"inherit"}">${x.p.map(E).join(", ")||"-"}`).join("")||"<tr><td colspan=4>No extensions found."}}],
out:["Outdated apps",`<div class=tb><button class=pri id=a1>Check for updates</button><button id=a2>Update all</button><span style=color:var(--m)>Browsers, readers, archivers and similar are listed first.</span></div><table><thead><tr><th>App<th>Installed<th>Available<th></thead><tbody id=t></tbody></table><pre id=o></pre>`,()=>{$("a1").onclick=async()=>{$("t").innerHTML="<tr><td colspan=4>Checking (can take a minute)...";const r=await api("outdated");$("t").innerHTML=r.rows.map(x=>`<tr><td>${E(x.n)}<td>${E(x.v)}<td>${E(x.a)}<td>${x.crit?"<span class=chip style=background:rgba(245,158,11,.15);color:#fbbf24>security-critical</span>":""}`).join("")||"<tr><td colspan=4>Everything is up to date.";$("o").textContent=r.raw}; $("a2").onclick=()=>{if(confirm("Update all apps with winget?"))api("maint",{keys:["upall"]})}}],
rec:["Recent files",`<div class=tb><button class=pri id=a1>Show recently changed files</button><span style=color:var(--m)>Downloads, Desktop and Documents, newest first. Handy for spotting something that appeared on its own.</span></div><div class=sc><table><thead><tr><th>Changed<th>File<th>Size</thead><tbody id=t></tbody></table></div>`,()=>{$("a1").onclick=async()=>{const r=await api("recentfiles");$("t").innerHTML=r.map(x=>`<tr><td class=mono>${new Date(x.m*1000).toLocaleString()}<td class=mono style=word-break:break-all>${E(x.p)}<td>${B(x.s)}`).join("")}}],
crit:["Critical files",`<div class=tb><button id=a1>Baseline the drivers folder</button><button id=a2>Baseline the hosts folder</button><button class=pri id=a3>Check for changes</button><span style=color:var(--m)>Saves a fingerprint of each file, then shows what changed. Needs the Watchers tool to be on.</span></div><pre id=o></pre>`,()=>{const add=p=>async()=>{$("o").textContent="Scanning...";await api("fim",{op:"add",path:p});$("o").textContent="Baseline saved for "+p};$("a1").onclick=add("C:\\Windows\\System32\\drivers");$("a2").onclick=add("C:\\Windows\\System32\\drivers\\etc");$("a3").onclick=async()=>{$("o").textContent="Checking...";$("o").textContent=(await api("fim",{op:"check"})).report.join("\n")}}],
scr:["Script check",`<textarea id=a1 style="width:100%;height:24vh" class=mono placeholder="Paste a PowerShell script to look for dangerous behaviour before you run it"></textarea><div class=tb style="margin:10px 0"><button class=pri id=a2>Check script</button><button id=a3>Ask Vision to explain it</button></div><pre id=o></pre>`,()=>{$("a2").onclick=()=>{const t=$("a1").value,f=PSR.filter(r=>r[0].test(t));$("o").textContent=f.length?f.map(r=>(r[2]=="high"?"HIGH  ":"MEDIUM ")+r[1]).join("\n"):"No dangerous patterns found. That doesn't make it safe: read it before running."};$("a3").onclick=()=>{if($("a1").value.trim())askV("Explain what this PowerShell script does, step by step, and say whether it looks malicious:\n"+$("a1").value.slice(0,3500))}}],
phi:["Phishing helper",`<textarea id=a1 style="width:100%;height:24vh" placeholder="Paste a suspicious email, text message or link"></textarea><div class=tb style="margin:10px 0"><button class=pri id=a2>Ask Vision for red flags</button></div><div style=color:var(--m)>Analysed locally by Vision. Never click the link while checking.</div>`,()=>{$("a2").onclick=()=>{if($("a1").value.trim())askV("Is this message likely phishing or a scam? List the red flags and what I should do. Do not follow any links.\n\n"+$("a1").value.slice(0,3500))}}]};return tabs(el,T,"proc")}
function hz(el){el.innerHTML=`<div class=tb><button class=pri id=rn>Check now</button><button id=fx>Apply all recommended fixes</button><label><input type=checkbox id=rk> include risky ones</label><span id=sc style=color:var(--m)></span></div><div class="card sc"><table><tbody id=t></tbody></table></div><div class=tb style="margin:14px 0 8px"><button data-k=accounts>Account audit</button><button data-k=exposure>Remote access exposure</button><button data-k=defthreats>Defender threat history</button><button data-k=defupdate>Update Defender definitions</button><button data-k=bitlocker>BitLocker status</button><button data-k=blkey>BitLocker recovery key</button><button data-k=backups>Backup health</button><button data-k=creds>Saved credentials</button></div><div class=card><pre id=o class=sc style="min-height:70px"></pre></div><div class=card style="margin-top:14px"><pre id=jl class=sc style=height:110px></pre></div>`;
let C=[];const run=async()=>{$("t").innerHTML="<tr><td>Checking (about 30 s)...";C=await api("seccheck");const k=C.filter(x=>x.ok!==null),p=k.filter(x=>x.ok).length;$("sc").textContent=p+" of "+k.length+" passed ("+Math.round(p/Math.max(1,k.length)*100)+"%)";$("t").innerHTML=C.map((x,i)=>`<tr><td>${x.ok===null?"&#9898;":x.ok?"&#9989;":"&#10060;"}<td>${E(x.n)}<td style=color:var(--m)>${E(x.d||(x.warn&&x.ok===false?x.warn:""))}<td>${x.ok===false&&x.fix?`<button onclick="HF(${i})">Fix</button>`:""}`).join("")};
window.HF=async i=>{const x=C[i];if(!confirm("Apply this fix?"+(x.warn?"\n\nNote: "+x.warn:"")+"\n\nA restore point is created first, and you can undo it in Change History."))return;toast(await api("secfix",{id:x.id}));await waitJob();run()};
$("fx").onclick=async()=>{const todo=C.filter(x=>x.ok===false&&x.fix&&($("rk").checked||!x.warn));if(!todo.length)return toast("Nothing to fix");if(!confirm("Apply "+todo.length+" fix(es)?\n"+todo.map(x=>"- "+x.n).join("\n")+"\n\nA restore point is created first."))return;for(const x of todo){try{await api("secfix",{id:x.id});await waitJob()}catch{}}toast("Done");run()};
$("rn").onclick=run;el.querySelectorAll("[data-k]").forEach(b=>b.onclick=async()=>{$("o").textContent="Running...";$("o").textContent=await api("tools?k="+b.dataset.k)});run();return jl()}
function nz(el){const T={
fw:["Firewall rules",`<div class=tb><button class=pri id=a1>Audit inbound allow rules</button><span style=color:var(--m)>"WIDE OPEN" rules allow any program or port from anywhere. Needs Administrator and can take a minute or two.</span></div><pre id=o class=sc style="height:46vh"></pre>`,()=>{$("a1").onclick=async()=>{$("o").textContent="Auditing...";$("o").textContent=(await api("fwaudit")).join("\n")}}],
log:["Firewall log",`<div class=tb><button id=a1>Turn on logging</button><button class=pri id=a2>Show blocked connections</button></div><pre id=o class=sc style="height:46vh"></pre>`,()=>{$("a1").onclick=async()=>{$("o").textContent=await api("fwlog?op=enable")};$("a2").onclick=async()=>{$("o").textContent=await api("fwlog?op=show")}}],
twin:["Evil twin check",`<div class=tb><button class=pri id=a1>Check nearby Wi-Fi</button><span style=color:var(--m)>Looks for a network name offered with different security settings than the one you saved.</span></div><pre id=o></pre>`,()=>{$("a1").onclick=async()=>{$("o").textContent="Scanning...";$("o").textContent=(await api("eviltwin")).join("\n")}}],
upnp:["UPnP ports",`<div class=tb><button class=pri id=a1>Show ports my router opened</button><span style=color:var(--m)>Apps can ask your router to open ports. Close any you don't recognise.</span></div><table><thead><tr><th>Port<th>Type<th>Opened for<th>Name<th></thead><tbody id=t></tbody></table><pre id=o></pre>`,()=>{const f=async b=>{try{const r=await api("upnp",b||{});$("o").textContent="";$("t").innerHTML=r.map((x,i)=>`<tr><td>${x.port}<td>${x.proto}<td class=mono>${x.ip}:${x.iport}<td>${E(x.desc)}<td><button onclick="UC(${i})">Close</button>`).join("")||"<tr><td colspan=5>No ports are open through UPnP.";window.UC=i=>{if(confirm("Close port "+r[i].port+"?"))f({op:"del",port:r[i].port,proto:r[i].proto})}}catch{$("o").textContent="The router didn't answer. UPnP may be off, which is the safest setting."}};$("a1").onclick=()=>f()}],
dns:["DNS leak",`<div class=tb><button class=pri id=a1>Which DNS resolver am I really using?</button></div><pre id=o></pre>`,()=>{$("a1").onclick=async()=>{$("o").textContent="Testing...";$("o").textContent=await api("dnsleak")}}],
bl:["Blocklist",`<div class=tb><input id=a1 class=mono style=flex:1 value="https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"><input id=a2 type=number value=30000 style=width:100px title="Maximum entries"><button class=pri id=a3>Import</button><button id=a4>Remove blocklist</button></div><div style=color:var(--m)>Blocks known ad, tracker and malware domains through the hosts file (needs Administrator, undo = Remove). A long list can slow DNS slightly. Your own hosts entries are untouched.</div><pre id=o style=margin-top:10px></pre>`,()=>{const st=async()=>{const r=await api("blocklist",{op:"status"});$("o").textContent=r.on?"Blocklist is on ("+r.n+" domains).":"Blocklist is off."};$("a3").onclick=async()=>{$("o").textContent="Downloading and writing...";const r=await api("blocklist",{op:"add",url:$("a1").value,max:+$("a2").value});$("o").textContent="Blocklist is on ("+r.n+" domains)."};$("a4").onclick=async()=>{await api("blocklist",{op:"remove"});st()};st()}],
lan:["Risky devices",`<div class=tb><button class=pri id=a1>Scan my network</button><span style=color:var(--m)>Finds devices on your network with risky services exposed (Telnet, FTP, SMB, Remote Desktop, camera streams).</span></div><pre id=o class=sc style="height:40vh"></pre>`,()=>{$("a1").onclick=async()=>{$("o").textContent="Scanning (about half a minute)...";const r=await api("lanrisk");$("o").textContent=r.map(x=>x.ip+"  "+x.name+"\n   "+x.open.join("\n   ")).join("\n\n")||"No risky services found on your devices."}}],
plain:["Unencrypted traffic",`<div class=tb><button class=pri id=a1>Check captured traffic</button><span style=color:var(--m)>Uses what Packet Capture has recorded. Start a capture first.</span></div><table><thead><tr><th>Protocol<th>Host<th>Packets</thead><tbody id=t></tbody></table>`,()=>{$("a1").onclick=async()=>{const r=await api("plaintext");$("t").innerHTML=r.map(x=>`<tr><td>${x.proto}<td class=mono>${x.host}<td>${x.n}`).join("")||"<tr><td colspan=3>No plain-text protocols seen in the capture."}}],
can:["Canary ports",`<div class=tb><input id=a1 class=mono value="2222, 8081, 33890" style=flex:1><button class=pri id=a2>Start</button><button id=a3>Stop</button></div><div style=color:var(--m)>Opens fake services that alert you if anything touches them, a sign something is scanning your network. Windows may ask about the firewall.</div><pre id=o style=margin-top:10px></pre>`,poll=>{const f=async b=>{const r=await api("canary",b||{});$("o").textContent="Listening on: "+(r.ports.join(", ")||"nothing")+"\n\n"+r.log.join("\n")};$("a2").onclick=()=>f({op:"start",ports:$("a1").value.split(/[ ,]+/).filter(Boolean)});$("a3").onclick=()=>f({op:"stop"});f();poll(()=>f(),5000)}],
roots:["Root certificates",`<div class=tb><button class=pri id=a1>List trusted root certificates</button><span style=color:var(--m)>CurrentUser entries are ones someone added for you. Check anything you don't recognise.</span></div><pre id=o class=sc style="height:46vh"></pre>`,()=>{$("a1").onclick=async()=>{$("o").textContent="Reading...";$("o").textContent=await api("tools?k=roots")}}]};return tabs(el,T,"fw")}
function pv(el){const T={
dash:["Privacy settings",`<div class=tb><button class=pri id=a1>Check</button><span style=color:var(--m)>Turning one off uses the Tweaks tool (with undo in Change History).</span></div><table><tbody id=t></tbody></table>`,()=>{const f=async()=>{const r=await api("privstate");$("t").innerHTML=r.map(x=>`<tr><td>${x.ok?"&#9989;":"&#10060;"}<td>${E(x.n)}<td style=color:var(--m)>${E(x.d)}<td>${!x.ok&&x.id?`<button onclick="PT('${x.id}')">Turn off</button>`:""}`).join("");window.PT=async id=>{await api("tweak",{keys:[id],undo:0});await waitJob();f()}};$("a1").onclick=f;f()}],
trace:["Trace cleaner",`<div class=tb><button id=a1>Measure</button><button class=pri id=a2>Clean selected</button></div><div id=l></div><pre id=o></pre>`,()=>{$("a1").onclick=async()=>{const r=await api("tracescan");$("l").innerHTML=r.map(x=>`<label style="display:flex;gap:8px;margin:5px 0"><input type=checkbox class=tk value=${x.id}><span style=flex:1>${E(x.n)}</span><span class=mono>${x.s>=0?B(x.s):""}</span></label>`).join("")};$("a2").onclick=async()=>{const ids=[...document.querySelectorAll(".tk:checked")].map(c=>c.value);if(ids.length&&confirm("Clean "+ids.length+" item(s)? Close the browsers first for cookie files."))$("o").textContent=await api("traceclean",{ids})};$("a1").onclick()}],
watch:["Camera, mic & USB",`<div class=tb><button class=pri id=a1>-</button><button id=a2>Clear</button><span style=color:var(--m)>Alerts when an app starts using the camera or microphone, or a USB drive is plugged in.</span></div><div id=now style=margin:8px 0></div><pre id=o></pre>`,poll=>{const f=async(op="get")=>{const r=await api("cmset",{op});$("a1").textContent=r.on?"Stop watching":"Start watching";$("a1").onclick=()=>f(r.on?"off":"on");$("now").innerHTML=r.now.length?"<b>In use right now:</b> "+r.now.map(E).join(", "):"<span style=color:var(--m)>Camera and microphone are not in use.</span>";$("o").textContent=r.log.join("\n")};$("a2").onclick=()=>f("clear");f();poll(()=>f(),4000)}],
scrub:["Metadata scrubber",`<div class=tb><input id=a1 class=mono placeholder="A JPG photo or a Word/Excel/PowerPoint file" style=flex:1><button class=pri id=a2>Remove metadata</button></div><div style=color:var(--m)>Saves a cleaned copy next to the original and leaves the original untouched. Removes location, camera and author details.</div><pre id=o style=margin-top:10px></pre>`,()=>{$("a2").onclick=async()=>{$("o").textContent=await api("scrub",{path:$("a1").value.trim().replace(/^"|"$/g,"")})}}],
dest:["Where apps connect",`<div class=tb><button class=pri id=a1>Show</button><span style=color:var(--m)>Servers each app has talked to. Turn on "New outbound connections" in Watchers to build this list.</span></div><table><thead><tr><th>App<th>Servers<th>Addresses</thead><tbody id=t></tbody></table>`,()=>{$("a1").onclick=async()=>{const r=await api("dest");$("t").innerHTML=r.map(x=>`<tr><td>${E(x.app)}<td>${x.ips.length}<td class=mono style=word-break:break-all>${x.ips.slice(0,8).join(", ")}${x.ips.length>8?" ...":""}`).join("")||"<tr><td colspan=3>Nothing recorded yet."}}],
list:["Checklists",`<div class=grid style="grid-template-columns:1fr 1fr"><div><b>Before selling or resetting this PC</b>${["Back up your files","Sign out of Microsoft, Google, Steam and other accounts","Deactivate paid software licences","Remove saved Wi-Fi networks and credentials","Turn on BitLocker or wipe free space","Reset Windows (Settings, Recovery) and choose to remove everything","Check the Recycle Bin and Downloads are empty"].map(x=>`<label style="display:flex;gap:8px;margin:6px 0"><input type=checkbox> ${x}</label>`).join("")}</div><div><b>Browser hardening</b>${["Keep the browser on automatic updates","Use a password manager instead of the browser's saved passwords","Review installed extensions and remove unused ones","Turn on Safe Browsing or SmartScreen","Block third-party cookies","Turn off site notifications you don't need","Use HTTPS-only mode"].map(x=>`<label style="display:flex;gap:8px;margin:6px 0"><input type=checkbox> ${x}</label>`).join("")}</div></div>`,()=>{}]};return tabs(el,T,"dash")}
const b64=a=>{let s="";const u=new Uint8Array(a);for(let i=0;i<u.length;i+=8192)s+=String.fromCharCode.apply(null,u.subarray(i,i+8192));return btoa(s)},ub64=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
async function vkey(pw,salt){const k=await crypto.subtle.importKey("raw",new TextEncoder().encode(pw),"PBKDF2",false,["deriveKey"]);return crypto.subtle.deriveKey({name:"PBKDF2",salt,iterations:250000,hash:"SHA-256"},k,{name:"AES-GCM",length:256},false,["encrypt","decrypt"])}
async function vseal(key,salt,obj){const iv=crypto.getRandomValues(new Uint8Array(12)),ct=await crypto.subtle.encrypt({name:"AES-GCM",iv},key,new TextEncoder().encode(JSON.stringify(obj)));return{v:1,salt:b64(salt),iv:b64(iv),ct:b64(ct)}}
async function vopen(key,blob){return JSON.parse(new TextDecoder().decode(await crypto.subtle.decrypt({name:"AES-GCM",iv:ub64(blob.iv)},key,ub64(blob.ct))))}
async function totp(secret,step=30,dig=6){const A="ABCDEFGHIJKLMNOPQRSTUVWXYZ234567",s=secret.replace(/[\s=-]/g,"").toUpperCase();let bits="";for(const c of s){const v=A.indexOf(c);if(v<0)throw 0;bits+=v.toString(2).padStart(5,"0")}const by=new Uint8Array(Math.floor(bits.length/8));for(let i=0;i<by.length;i++)by[i]=parseInt(bits.substr(i*8,8),2);const k=await crypto.subtle.importKey("raw",by,{name:"HMAC",hash:"SHA-1"},false,["sign"]);let c=Math.floor(Date.now()/1000/step);const m=new Uint8Array(8);for(let i=7;i>=0;i--){m[i]=c&255;c=Math.floor(c/256)}const h=new Uint8Array(await crypto.subtle.sign("HMAC",k,m)),o=h[19]&15,n=((h[o]&127)<<24|h[o+1]<<16|h[o+2]<<8|h[o+3])%10**dig;return String(n).padStart(dig,"0")}
const pwStrength=p=>{let pool=0;if(/[a-z]/.test(p))pool+=26;if(/[A-Z]/.test(p))pool+=26;if(/\d/.test(p))pool+=10;if(/[^\w]/.test(p))pool+=32;const bits=p.length*Math.log2(Math.max(pool,2));return bits<40?["Weak","#f87171"]:bits<60?["OK","#fbbf24"]:["Strong","#34d399"]};
function vt(el){let S={blob:null,key:null,salt:null,items:[]},idle=Date.now(),tt=0;const gen=()=>{const c="abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789!@#$%&*?";return[...crypto.getRandomValues(new Uint32Array(20))].map(x=>c[x%c.length]).join("")};
const seal=async()=>{S.blob=await vseal(S.key,S.salt,{items:S.items});await api("vault",{op:"set",blob:S.blob})},lockNow=()=>{S.key=null;S.items=[];clearInterval(tt);draw()};
const copy=(t,m)=>{navigator.clipboard.writeText(t).then(()=>{toast(m,"Cleared from the clipboard in 20 seconds");setTimeout(()=>navigator.clipboard.writeText(" ").catch(()=>0),20000)}).catch(()=>toast("Copy failed"))};
const form=i=>{const x=i>=0?S.items[i]:{n:"",u:"",pw:"",s:"",notes:""};$("fm").style.display="";$("fm").innerHTML=`<div class=grid style="grid-template-columns:1fr 1fr"><input id=f1 placeholder="Name (site or app)"><input id=f2 placeholder="User name"><input id=f3 type=password placeholder=Password><input id=f4 placeholder="2FA secret (optional)" class=mono></div><input id=f5 placeholder=Notes style=width:100%><div class=tb style="margin-top:10px"><button class=pri id=fs>Save</button><button id=fg>Generate password</button><button id=fc>Cancel</button></div>`;$("f1").value=x.n;$("f2").value=x.u;$("f3").value=x.pw;$("f4").value=x.s;$("f5").value=x.notes;
$("fg").onclick=()=>{$("f3").type="text";$("f3").value=gen()};$("fc").onclick=()=>{$("fm").style.display="none"};$("fs").onclick=async()=>{const it={n:$("f1").value.trim(),u:$("f2").value,pw:$("f3").value,s:$("f4").value.trim(),notes:$("f5").value};if(!it.n)return toast("Give it a name");if(it.s){try{await totp(it.s)}catch{return toast("That 2FA secret isn't valid (it should be letters and numbers from the setup page)")}}if(i>=0)S.items[i]=it;else S.items.push(it);await seal();draw()}};
function draw(){clearInterval(tt);
if(!S.blob&&!S.key){el.innerHTML=`<div class=card style=max-width:460px><b>Create your vault</b><div style="color:var(--m);margin:8px 0">Passwords are encrypted with AES-256 on this PC using your master password. There is no recovery: if you forget it, the vault can't be opened.</div><input id=m1 type=password placeholder="Master password (12+ characters)" style=width:100%><input id=m2 type=password placeholder="Repeat it" style="width:100%;margin-top:8px"><div class=tb style="margin-top:12px"><button class=pri id=mk>Create vault</button></div></div>`;$("mk").onclick=async()=>{const a=$("m1").value;if(a.length<12||a!=$("m2").value)return toast("Use 12+ characters and repeat it exactly");S.salt=crypto.getRandomValues(new Uint8Array(16));S.key=await vkey(a,S.salt);S.items=[];await seal();idle=Date.now();draw()};return}
if(!S.key){el.innerHTML=`<div class=card style=max-width:420px><b>Vault locked</b><input id=m1 type=password placeholder="Master password" style="width:100%;margin:12px 0"><button class=pri id=uk>Unlock</button></div>`;const u=async()=>{try{const salt=ub64(S.blob.salt),k=await vkey($("m1").value,salt),d=await vopen(k,S.blob);S.key=k;S.salt=salt;S.items=d.items;idle=Date.now();draw()}catch{toast("Wrong password")}};$("uk").onclick=u;$("m1").onkeydown=e=>{if(e.key=="Enter")u()};$("m1").focus();return}
const re={};S.items.forEach(x=>{if(x.pw)re[x.pw]=(re[x.pw]||0)+1});
el.innerHTML=`<div class=tb><button class=pri id=ad>Add entry</button><button id=ge>Generate password</button><button id=lk>Lock now</button><span style=color:var(--m)>Locks itself after 5 minutes. Copied passwords are cleared after 20 seconds.</span></div><div class=card id=fm style=display:none></div><div class="card sc"><table><thead><tr><th>Name<th>User<th>Strength<th>2FA code<th></thead><tbody id=t></tbody></table></div><pre id=go3></pre>`;
$("t").innerHTML=S.items.map((x,i)=>{const q=pwStrength(x.pw||"");return`<tr><td>${E(x.n)}<td>${E(x.u||"")}<td><span style="color:${q[1]}">${q[0]}</span>${re[x.pw]>1?` <span class=chip style="background:rgba(245,158,11,.15);color:#fbbf24">reused</span>`:""}<td class=mono id=c${i}>${x.s?"...":""}<td><button onclick="VC(${i},'u')">User</button> <button onclick="VC(${i},'p')">Password</button> <button onclick="VB(${i})">Breach?</button> <button onclick="VE(${i})">Edit</button> <button onclick="VD(${i})">Delete</button>`}).join("")||"<tr><td colspan=5>No entries yet.";
window.VC=(i,k)=>copy(k=="u"?S.items[i].u:S.items[i].pw,k=="u"?"User name copied":"Password copied");window.VE=i=>form(i);window.VD=async i=>{if(confirm("Delete "+S.items[i].n+"?")){S.items.splice(i,1);await seal();draw()}};
window.VB=async i=>{try{const n=await pwned(S.items[i].pw||"");$("go3").textContent=S.items[i].n+": "+(n?"this password appears in "+n.toLocaleString()+" known breaches. Change it.":"not found in known breaches.")}catch{$("go3").textContent="Couldn't reach the breach database."}};
$("ad").onclick=()=>form(-1);$("ge").onclick=()=>{$("go3").textContent=gen()};$("lk").onclick=lockNow;el.onclick=()=>{idle=Date.now()};
tt=setInterval(async()=>{if(Date.now()-idle>300000)return lockNow();for(let i=0;i<S.items.length;i++){const e=$("c"+i);if(e&&S.items[i].s){try{const c=await totp(S.items[i].s);e.textContent=c.slice(0,3)+" "+c.slice(3)+" ("+(30-Math.floor(Date.now()/1000)%30)+"s)"}catch{e.textContent="bad secret"}}}},1000)}
api("vault").then(r=>{S.blob=r.blob;draw()});return()=>{clearInterval(tt);S={blob:null,key:null,salt:null,items:[]}}}
function xe(el){el.innerHTML=`<div class=tb><select id=rg><option value=60>Last hour<option value=1440 selected>Last 24 hours<option value=10080>Last 7 days</select><button class=pri id=r>Refresh</button><button id=mon>-</button><button id=au>Turn on recommended auditing</button><button id=vs>Weekly summary (Vision)</button></div><div style="color:var(--m);margin-bottom:8px">Failed sign-ins, new accounts, group changes, new services and tasks, cleared logs and Defender detections. Needs Administrator to read the Security log.</div><div class="card sc"><table><thead><tr><th>Time<th>What<th>Details</thead><tbody id=t></tbody></table></div><div id=nw style=margin-top:12px></div><pre id=o style=margin-top:10px></pre>`;
const f=async()=>{$("t").innerHTML="<tr><td colspan=3>Reading the logs...";const r=await api("xe?m="+$("rg").value);$("t").innerHTML=r.map(x=>`<tr><td class=mono>${x.t}<td style="color:${[4625,1102,1116,1117].includes(x.id)?"#f87171":"inherit"}">${E(x.w)}<td style=color:var(--m)>${E(x.m)}`).join("")||"<tr><td colspan=3>No events in that time."},m=async(op="get")=>{const r=await api("xeset",{op});$("mon").textContent=r.on?"Stop live monitor":"Start live monitor";$("mon").onclick=()=>m(r.on?"off":"on");$("nw").innerHTML=r.new.map(x=>`<div>&#9888; ${x.t} ${E(x.w)}: ${E(x.m)}</div>`).join("")};
$("r").onclick=f;$("rg").onchange=f;$("au").onclick=async()=>{if(confirm("Turn on auditing for sign-ins, accounts, groups, scheduled tasks and policy changes?"))$("o").textContent=await api("xeaudit")};$("vs").onclick=async()=>{$("o").textContent="Vision is writing (can take a minute)...";$("o").textContent=await api("vsec",{send:false,model:LS("mdl","llama3.2:3b")})};f();m();const t=setInterval(()=>m().catch(()=>0),15000);return()=>clearInterval(t)}
const V={ov:{t:"Overview & Health",ic:"▦",d:"Live CPU, RAM, storage, battery"},
dg:{t:"Device Diagnostics",ic:"🩺",d:"Heat, fans, GPU, disks, battery",r:diag},
tm:{t:"Task Manager",ic:"📋",d:"See and end running processes",r:tm},
tr:{t:"Terminal",ic:"⌨",d:"Built-in command prompt",r:term},
pc:{t:"Packet Capture",ic:"🦈",d:"Wireshark-style live traffic view",r:cap},
dv:{t:"Network Devices",ic:"🖧",d:"Find everything on your LAN",r:dev},
wf:{t:"Wi-Fi",ic:"📶",d:"Nearby networks and your connection",r:wifi},
bt:{t:"Bluetooth",ic:"🎧",d:"Paired devices and status",r:bt},
fl:{t:"Files",ic:"📁",d:"Browse, search and edit files",r:files},
ap:{t:"App Installer",ic:"📦",d:"Batch install essentials via winget",r:apps},
mt:{t:"Network & Maintenance",ic:"🔧",d:"Flush DNS, reset Winsock, SFC, DISM",r:maint},
rm:{t:"RAM Cleaner",ic:"🧹",d:"End heavy apps to free memory",r:rm},
nt:{t:"Network Tools",ic:"🌐",d:"Ping, traceroute, DNS, ports, speed",r:nt},
rp:{t:"System Reports",ic:"📊",d:"Startup, services, errors, drivers, cleanup",r:rp},
ai:{t:"Vision AI",ic:"🤖",d:"Chat with a local model",r:ai},
db:{t:"Tweaks & Privacy",ic:"🛡",d:"Telemetry, ads, taskbar and Explorer tweaks",r:dbl},
da:{t:"Disk Analyzer",ic:"💽",d:"See what is eating your drive",r:da},
ft:{t:"File Tools",ic:"🔍",d:"Hash checker and hex viewer",r:ft},
gp:{t:"GPU Monitor",ic:"🎮",d:"Temperature, load, VRAM and heat alert",r:gp},
en:{t:"Encoder Tools",ic:"🔤",d:"Base64, URL, JSON",r:en},
lc:{t:"Launcher",ic:"🚀",d:"Open your own apps and projects",r:lc},
su:{t:"Setup & Dependencies",ic:"⚙",d:"Install everything the toolbox needs",r:su},
cn:{t:"Connections",ic:"🔌",d:"Live connections, apps and speed",r:cn},
nw:{t:"Network Watch",ic:"👁",d:"New-device alert, Wake-on-LAN, router",r:nw},
dn:{t:"DNS & Adapters",ic:"🧭",d:"Switch DNS, enable or disable adapters",r:dn},
fw:{t:"Firewall",ic:"🧱",d:"Block apps, open or close ports",r:fw},
wx:{t:"Wi-Fi Tools",ic:"📡",d:"Signal graph, channels, saved networks",r:wx},
ni:{t:"Net Utilities",ic:"🌍",d:"Public IP, port check, whois, SSL, subnet",r:ni},
up:{t:"Uptime Monitor",ic:"⏱",d:"Watch hosts and see when they drop",r:upm},
tl:{t:"Security & System Tools",ic:"🔐",d:"Defender, security status, hardware, disk health",r:tl},
sm:{t:"Startup Manager",ic:"🚦",d:"Turn startup apps on or off",r:sm},
sv:{t:"Services",ic:"🛠",d:"Start and stop Windows services",r:sv},
pw:{t:"Power & Game Mode",ic:"⚡",d:"Power plans and one-click game mode",r:pw},
dk:{t:"Disk Activity",ic:"💾",d:"Which apps are using your drive",r:dk},
cb:{t:"Clipboard History",ic:"📎",d:"Searchable copy history (opt-in)",r:cb},
pg:{t:"Plugins",ic:"🧩",d:"Add your own tools with a .py file",r:pg},
st:{t:"Settings",ic:"🎛",d:"Theme, accent color, alerts, password lock",r:st},
hs:{t:"History & Quality",ic:"📈",d:"Long-term charts, network score, regressions",r:hs},
wa:{t:"Watchers",ic:"🛰",d:"Folder watcher, file integrity, new servers, crashes",r:wa},
mp:{t:"Network Map",ic:"🗺",d:"Device map and traceroute on a map",r:mp},
ds:{t:"Discovery & Shares",ic:"🔎",d:"UPnP, mDNS, DHCP, SMB shares, VPN",r:ds},
us:{t:"USB Test",ic:"🔌",d:"Drive speed and fake-capacity check",r:us},
se:{t:"Sensors & Audio",ic:"🌡",d:"Real sensor data and audio device switcher",r:se},
rb:{t:"Recycle Bin",ic:"🗑",d:"See, restore and empty deleted files",r:rbv},
ia:{t:"Installed Apps",ic:"📦",d:"Sizes, versions and one-click uninstall",r:ia},
bl:{t:"Bloatware Remover",ic:"🧽",d:"Remove preinstalled apps with a safe restore",r:bl},
wu:{t:"Drivers & Updates",ic:"⬇",d:"Scan, pause and install updates; check drivers",r:wu},
px:{t:"Proxy & Hosts",ic:"🧭",d:"Proxy settings and a safe hosts file editor",r:px},
ct:{t:"Display & Controller Tests",ic:"🎮",d:"Controller, refresh rate and dead pixel tests",r:ct},
vx:{t:"Volume Mixer",ic:"🔊",d:"Per-app volume and mute",r:mixv},
sc:{t:"Self-Check",ic:"🩺",d:"What works on this PC, plus a support report",r:sc},
ch:{t:"Change History",ic:"🕘",d:"Every change the toolbox made, with undo",r:ch},
sk:{t:"Scheduler",ic:"⏰",d:"Run cleanups on a timer; start with Windows",r:sk},
sx:{t:"Security Checklist",ic:"🛡",d:"Security score, one-click fixes, tamper checks",r:sx},
cf:{t:"Cleanup Finders",ic:"🧹",d:"Duplicates, big files, empty folders, caches",r:cf},
ev:{t:"Environment & PATH",ic:"🧮",d:"Edit variables, clean dead PATH entries",r:ev},
dt:{t:"Dev Utilities",ic:"🧰",d:"Regex, JWT, API tester, git, log tailer and more",r:dt},
gl:{t:"Game Library",ic:"🎮",d:"Steam and Epic games with sizes and launch",r:gl},
io:{t:"Input Device Tests",ic:"⌨",d:"Camera, microphone, keyboard and mouse tests",r:io},
sr:{t:"Stress Test",ic:"🔥",d:"CPU and RAM stress with live temperature",r:sr},
om:{t:"Vision Models",ic:"🧠",d:"Download and manage local AI models",r:om},
hd:{t:"Hand Shortcuts",ic:"✋",d:"Trigger actions from your hand tracking app",r:hd},
th:{t:"Threat Hunter",ic:"🕵",d:"Fake processes, persistence, file checks, quarantine, sandbox",r:th},
hz:{t:"Hardening",ic:"🔒",d:"Security score, one-click fixes with undo, account audit",r:hz},
nz:{t:"Network Security",ic:"🕸",d:"Firewall audit, evil twin, UPnP, DNS leak, blocklist, canary ports",r:nz},
pv:{t:"Privacy",ic:"🙈",d:"Privacy settings, trace cleaner, camera and mic alerts, scrubber",r:pv},
vt:{t:"Vault & 2FA",ic:"🔑",d:"Encrypted password vault with 2FA codes and breach check",r:vt},
xe:{t:"Security Events",ic:"🚨",d:"Failed logins, new accounts and services, Defender detections",r:xe}};

/* ================= v7 shell: Fluent dashboard ================= */
const LS=(k,d)=>{try{const v=localStorage.getItem(k);return v==null?d:JSON.parse(v)}catch{return d}},SVL=(k,v)=>{try{localStorage.setItem(k,JSON.stringify(v))}catch{}};
const icons=()=>{try{window.lucide&&lucide.createIcons()}catch{}},ico=(n,e,c="")=>`<i data-lucide="${n}" class="ico ${c}">${e}</i>`;
const ACC={sky:"56,189,248",cyan:"34,211,238",amber:"251,191,36",emerald:"52,211,153",indigo:"129,140,248",violet:"167,139,250",fuchsia:"232,121,249",slate:"148,163,184"};
const ACCENTS={sky:["Sky Blue","#38bdf8"],indigo:["Fluent Indigo","#818cf8"],emerald:["Emerald","#34d399"],rose:["Cyber Rose","#f472b6"],amber:["Solar Amber","#fb923c"],violet:["Electric Violet","#a78bfa"]};
const THEMES=[["Mica Dark","moon","","☾"],["Midnight OLED","sparkles","midnight-theme","✦"],["Acrylic Slate","layers","slate-theme","▤"],["Fluent Light","sun","light-theme","☀"]];
const CATS=[["system","System","sky","dg hs tm rm sm sv pw dk rp mt db ia bl wu sc ch sk ev"],["network","Network","cyan","pc dv mp nw cn wf wx bt ds dn fw nt ni up px"],["files","Files & Disk","amber","fl da rb ft us cf"],["security","Tools & Security","emerald","tl sx th hz nz pv vt xe wa cb"],["dev","Developer","indigo","tr en lc pg dt"],["hw","Hardware & Games","violet","gp se ct vx gl io sr"],["ai","AI","fuchsia","ai om hd"],["setup","Setup","slate","ap su st"]].map(([id,t,a,k])=>({id,t,a,ks:k.split(" ")}));
const IC={dg:["stethoscope","Live"],hs:["chart-line"],tm:["activity","Interactive"],rm:["sparkles"],sm:["toggle-right"],sv:["cog"],pw:["zap"],dk:["disc"],rp:["file-bar-chart-2"],mt:["wrench"],db:["sliders-horizontal"],pc:["radar","Live"],dv:["network"],mp:["map-pin"],nw:["eye"],cn:["arrow-up-down"],wf:["wifi"],wx:["radio"],bt:["bluetooth"],ds:["share-2"],dn:["server","Admin"],fw:["flame","Admin"],nt:["globe"],ni:["compass"],up:["timer"],fl:["folder-open"],da:["pie-chart"],rb:["trash-2"],ft:["file-search"],us:["usb"],tl:["shield-check"],wa:["scan-eye"],cb:["clipboard-list"],tr:["terminal"],en:["binary"],lc:["rocket"],pg:["puzzle",".py"],gp:["gamepad-2","Live"],se:["thermometer"],ai:["bot"],ap:["package-plus"],su:["settings-2"],st:["sliders"],ia:["app-window"],bl:["eraser"],wu:["cloud-download"],px:["route"],ct:["monitor-play"],vx:["volume-2"],sc:["clipboard-check"],ch:["history"],sk:["calendar-clock"],sx:["shield-alert"],cf:["copy-check"],ev:["variable"],dt:["braces"],gl:["library"],io:["keyboard"],sr:["thermometer-sun"],om:["brain"],hd:["hand"],th:["scan-search"],hz:["lock-keyhole"],nz:["shield-ellipsis"],pv:["eye-off"],vt:["key-round"],xe:["siren"]};
const catOf=k=>CATS.find(c=>c.ks.includes(k)),NMOD=Object.keys(IC).length;
const ibox=(k,s="")=>`<div class="ib ${s}" style="--cc:${ACC[catOf(k).a]}">${ico(IC[k][0],V[k].ic)}</div>`;
let FAVS=(LS("fav",null)||["tm","tr","dn","gp","ai"]).filter(k=>IC[k]),REC=LS("rec",["tm","tr","st"]).filter(k=>IC[k]),catF="all",den=LS("den","comfortable"),vm=LS("vm","categorized"),Q="",curK="ov",cl=null,NAT=[],gameOn=false,planName="Balanced",c4m=null,lastN=null,LST=null;
const OPEN=new Set();let OFFM=new Set();const active=k=>!OFFM.has(k),LITE_OFF="pc wx cb db sm sv fw bl wu px rm tr ap dn wa pg lc ds nw ia cf ev".split(" ");
function toast(t,s=""){const d=document.createElement("div");d.className="toast";d.innerHTML=`<div class="ib sm">${ico("bell-ring","🔔")}</div><div style=min-width:0><b>${E(t)}</b>${s?`<div class=sub>${E(s)}</div>`:""}</div>`;$("xToasts").appendChild(d);icons();requestAnimationFrame(()=>d.classList.add("in"));setTimeout(()=>{d.classList.remove("in");setTimeout(()=>d.remove(),250)},Math.max(3200,(t+s).length*45))}
window.alert=m=>toast(String(m).slice(0,400));
function setTheme(i){i=(i+THEMES.length)%THEMES.length;SVL("theme",i);const t=THEMES[i];document.documentElement.className=t[2];$("xThemeL").textContent=t[0];$("xThemeI").innerHTML=ico(t[1],t[3]);icons()}
function applyAccent(h){const n=parseInt(h.slice(1),16),r=document.documentElement.style,R_=n>>16&255,G_=n>>8&255,B_=n&255;r.setProperty("--accent-hex",h);r.setProperty("--accent-rgb",[R_,G_,B_].join(","));
const rr=R_/255,gg=G_/255,bb=B_/255,mx=Math.max(rr,gg,bb),mn=Math.min(rr,gg,bb),d=mx-mn,l=(mx+mn)/2;let hh=0;if(d){hh=mx==rr?((gg-bb)/d)%6:mx==gg?(bb-rr)/d+2:(rr-gg)/d+4;hh=(hh*60+360)%360}
const sat=d?d/(1-Math.abs(2*l-1)):0;r.setProperty("--accent2",look().acc2||`hsl(${Math.round((hh+40)%360)},${Math.round(Math.max(sat,.55)*100)}%,${Math.round(Math.min(Math.max(l,.5),.66)*100)}%)`);SVL("acc",h)}
const LOOK0={radius:16,blur:24,glow:.5,shine:.07,cardop:.72,font:"seg",grad:true,anim:true,bg:"none",bgimg:"",bgdim:.35,bgblur:0,hdr:"normal",title:"Windows 11 Toolbox",sub:"Network, system & file tools in one place",sbw:256,cards:"glass",tel:true,dockOn:true,pills:true,dock:[0,1,2,3,4],den:"comfortable",acc2:"",logo:{kind:"win11",icon:"shield-check",emoji:"🛡",img:"",bg:"accent",color:"#2563eb",shape:"round",size:36}};
const FONTS={seg:"'Segoe UI Variable','Segoe UI',Inter,system-ui,sans-serif",inter:"Inter,'Segoe UI',system-ui,sans-serif",sys:"system-ui,-apple-system,'Segoe UI',sans-serif",mono:"'JetBrains Mono',Consolas,monospace",serif:"Georgia,'Times New Roman',serif"};
const BGS={aurora:"linear-gradient(120deg,#0f2027,#203a43,#2c5364,#1d976c,#0f2027)",sunset:"linear-gradient(120deg,#2b1055,#7597de,#d53369,#cbad6d,#2b1055)",ocean:"linear-gradient(120deg,#000428,#004e92,#0a7ea4,#000428)",forest:"linear-gradient(120deg,#0b1f14,#134e2a,#2d6a4f,#0b1f14)",violet:"linear-gradient(120deg,#1a0b2e,#4b1d7a,#8e44ad,#1a0b2e)",mono:"linear-gradient(120deg,#0a0a0a,#262626,#0a0a0a)"};
const LOGO_ICONS=[["shield-check","🛡"],["rocket","🚀"],["zap","⚡"],["terminal","⌨"],["cpu","▣"],["flame","🔥"],["bot","🤖"],["wrench","🔧"],["layout-dashboard","▦"],["atom","⚛"],["gem","💎"],["ghost","👻"],["skull","💀"],["heart","❤"],["star","★"],["crown","👑"]];
const look=()=>{const p=LS("look",{});return{...LOOK0,...p,logo:{...LOOK0.logo,...(p.logo||{})}}};
function setLook(p){const o=look(),l={...o,...p};if(p.logo)l.logo={...o.logo,...p.logo};if(p.den)den=p.den;SVL("look",l);if("acc2" in p)applyAccent(LS("acc","#38bdf8"));applyLook()}
function applyLook(){const l=look(),r=document.documentElement.style,c=document.body.classList;den=l.den;r.setProperty("--r",l.radius+"px");r.setProperty("--blur",l.blur+"px");r.setProperty("--glow",l.glow);r.setProperty("--shine",l.shine);r.setProperty("--cardop",l.cardop);r.setProperty("--sbw",l.sbw+"px");r.setProperty("--font",FONTS[l.font]||FONTS.seg);
c.toggle("gbtn",!!l.grad);c.toggle("no-anim",!l.anim);c.toggle("hdr-compact",l.hdr=="compact");c.toggle("cs-solid",l.cards=="solid");c.toggle("cs-outline",l.cards=="outline");
const bg=$("xBg");bg.className=l.anim&&BGS[l.bg]?"anim":"";bg.style.cssText=l.bg=="image"&&l.bgimg?`background-image:linear-gradient(rgba(0,0,0,${l.bgdim}),rgba(0,0,0,${l.bgdim})),url(${l.bgimg});filter:blur(${l.bgblur}px)`:BGS[l.bg]?`background-image:${BGS[l.bg]};opacity:.92`:"";
const h=$("xHome");h.classList.toggle("hide-tel",!l.tel);h.classList.toggle("hide-dock",!l.dockOn);h.classList.toggle("hide-pills",!l.pills);document.title=l.title;$("xTitle").textContent=l.title;$("xSub").textContent=l.sub;$("xSub").style.display=l.sub?"":"none";renderLogo();renderDock();if(curK=="ov")renderGrid()}
function renderLogo(){const g=look().logo,e=$("xLogo"),z=g.size||36;e.style.cssText=`width:${z}px;height:${z}px;border-radius:${g.shape=="circle"?"50%":g.shape=="square"?"4px":"12px"};background:${g.bg=="accent"?"linear-gradient(135deg,var(--accent-hex),var(--accent2))":g.bg=="solid"?g.color:"transparent"};display:${g.kind=="none"?"none":""}`;
const w=g.kind=="win11"||g.kind=="win10";e.className="logo"+(w?" wl":"")+(g.kind=="win10"?" w10":"");
e.innerHTML=w?"<i></i><i></i><i></i><i></i>":g.kind=="icon"?ico(g.icon,(LOGO_ICONS.find(x=>x[0]==g.icon)||[0,"★"])[1]):g.kind=="emoji"?`<span style="font-size:${Math.round(z*.52)}px;line-height:1;color:#fff">${E(g.emoji)}</span>`:g.kind=="image"&&g.img?`<img src="${g.img}" style="width:100%;height:100%;object-fit:cover">`:"";icons()}
function renderDock(){const sel=look().dock;$("xDock").innerHTML=DOCK.map((d,i)=>sel.includes(i)?`<button style="--cc:${d[2]}" data-i="${i}"><span style="color:${d[2]};display:grid">${ico(d[1],d[3])}</span><span ${d[5]?`id=${d[5]}`:""}>${d[0]}</span></button>`:"").join("");$("xDock").querySelectorAll("button").forEach(b=>b.onclick=()=>{const d=DOCK[+b.dataset.i];macro(d[0],d[4])});icons();if(window.__booted)planSync()}
const WIN=()=>window.pywebview&&window.pywebview.api;let winMax=false,winPin=false;
const WICO={max:'<svg viewBox="0 0 12 12"><rect x="2" y="2" width="8" height="8" rx="1.2"/></svg>',res:'<svg viewBox="0 0 12 12"><rect x="2" y="3.6" width="6.4" height="6.4" rx="1"/><path d="M4 3.6V2.4A.9.9 0 0 1 4.9 1.5h4.7a.9.9 0 0 1 .9.9v4.7a.9.9 0 0 1-.9.9H8.4"/></svg>'};
function wcInit(){const f=!!WIN()&&!window.__NATIVE;document.querySelectorAll("#xWc .frame").forEach(b=>b.style.display=f?"":"none")}
function wcBind(){$("xWcMin").onclick=()=>WIN()&&WIN().minimize();$("xWcMax").onclick=async()=>{if(!WIN())return;try{winMax=await WIN().maximize();$("xWcMax").innerHTML=winMax?WICO.res:WICO.max;$("xWcMax").title=winMax?"Restore":"Maximize"}catch{}};
$("xWcFs").onclick=async()=>{if(WIN()){try{await WIN().fullscreen();return}catch{}}document.fullscreenElement?document.exitFullscreen():document.documentElement.requestFullscreen().catch(()=>0)};
$("xWcPin").onclick=async()=>{if(!WIN())return;winPin=!winPin;try{await WIN().pin(winPin)}catch{}$("xWcPin").classList.toggle("on",winPin)};$("xWcX").onclick=()=>WIN()?WIN().close():window.close();$("xDrag").ondblclick=()=>{if(!window.__NATIVE)$("xWcMax").onclick()};wcInit()}
function tabs(el,TL,first){let tm=0;el.innerHTML=`<div class=tb>${Object.entries(TL).map(([k,v])=>`<button data-t=${k}>${v[0]}</button>`).join("")}</div><div class=card id=tp></div>`;const clr=()=>{if(tm){clearInterval(tm);tm=0}},show=k=>{clr();el.querySelectorAll("[data-t]").forEach(b=>b.classList.toggle("pri",b.dataset.t==k));$("tp").innerHTML=TL[k][1];TL[k][2]((f,ms)=>{clr();tm=setInterval(()=>f().catch?.(()=>0),ms)})};el.querySelectorAll("[data-t]").forEach(b=>b.onclick=()=>show(b.dataset.t));show(first);return clr}
const PSR=[[/invoke-expression|\biex\b/i,"Runs text as code (Invoke-Expression)","high"],[/downloadstring|downloadfile|invoke-webrequest|\biwr\b|start-bitstransfer|\bcurl\s|\bwget\s/i,"Downloads something from the internet","high"],[/-enc(odedcommand)?\s|frombase64string/i,"Hidden or encoded commands (Base64)","high"],[/-windowstyle\s+hidden|-w\s+hidden/i,"Runs hidden","med"],[/-executionpolicy\s+bypass|-ep\s+bypass/i,"Bypasses the execution policy","med"],[/add-mppreference.*exclusion|set-mppreference.*-disable/i,"Weakens Windows Defender","high"],[/schtasks\s+\/create|register-scheduledtask|new-scheduledtask/i,"Creates a scheduled task (persistence)","med"],[/currentversion\\run|reg(\.exe)?\s+add.*\\run/i,"Adds itself to startup","high"],[/new-object\s+(system\.)?net\.webclient/i,"Uses a web client","med"],[/net\s+user.*\/add|new-localuser|add-localgroupmember/i,"Creates users or changes the admin group","high"],[/remove-item.*-recurse.*-force|\brm\s+-r|del\s+\/s/i,"Deletes files recursively","med"],[/vssadmin.*delete|wbadmin.*delete|bcdedit.*recoveryenabled/i,"Deletes backups (ransomware behaviour)","high"],[/mimikatz|sekurlsa|lsass/i,"Credential theft tooling","high"],[/\[reflection\.assembly\]::load|add-type\s+-typedefinition|virtualalloc/i,"Loads code in memory","high"],[/https?:\/\/\d+\.\d+\.\d+\.\d+/i,"Connects to a raw IP address","med"]];
const spk=(a,c)=>{const p=a.map((v,i)=>`${(i*80/Math.max(1,a.length-1)).toFixed(1)},${(18-Math.min(100,v)*.17).toFixed(1)}`).join(" ");return `<polygon fill="${c}" opacity=.18 points="0,20 ${p} 80,20"/><polyline fill=none stroke="${c}" stroke-width=1.75 stroke-linecap=round stroke-linejoin=round points="${p}"/>`};
const tcard=(id,lab,ic,em,col,g,extra="")=>`<div class=tcard onclick="go('${g}')" style="--cc:${col}"><div class=r1><div><div class=lb><span id=x${id}L>${lab}</span>${extra}</div><div class=vv><b id=x${id}V>-</b><span id=x${id}B class=mono></span></div></div><div class=ib>${ico(ic,em)}</div></div><div class=pb><i id=x${id}Bar></i></div><div class=r3><span id=x${id}S></span><svg id=x${id}Sp class=spk viewBox="0 0 80 20"></svg></div></div>`;
const DOCK=[["Flush DNS Cache","refresh-cw","#22d3ee","⟳",()=>jobMacro("dns")],["Toggle Game Mode","gamepad-2","#a78bfa","🎮",()=>gameToggle(),"xGameT"],["Restart Explorer","rotate-ccw","#38bdf8","↻",()=>jobMacro("explorer")],["Create Restore Point","shield-plus","#34d399","🛡",()=>jobMacro("restore")],["Clean Temp Files","sparkles","#fbbf24","✨",()=>cleanTemp()]];
const waitJob=async()=>{for(;;){const j=await api("job");if(!j.run)return j.log;await new Promise(r=>setTimeout(r,700))}};
const jobMacro=async k=>{await api("maint",{keys:[k]});return(await waitJob()).trim().split("\n").slice(-2).join(" ")};
async function macro(label,fn){const w=$("xMac"),b=$("xMacBar");w.style.display="";$("xMacL").textContent=label+"...";b.classList.add("ind");try{const r=await fn();if(r!==false)toast(label+" finished",typeof r=="string"?r.slice(0,160):"")}catch(e){}finally{b.classList.remove("ind");setTimeout(()=>w.style.display="none",400)}}
async function gameToggle(){const p=await api("plans"),hi=p.find(x=>/high|ultimate/i.test(x[1])),bal=p.find(x=>/balanced/i.test(x[1]));if(!gameOn&&!hi){toast("No High performance plan yet","Open Power & Game Mode and add the Ultimate plan");return false}await api("setplan",{g:(gameOn?bal:hi)[0]});await planSync();return gameOn?"High performance is on":"Back to Balanced"}
async function planSync(){try{const p=await api("plans"),c=p.find(x=>x[2]);if(c){planName=c[1];gameOn=/high|ultimate/i.test(c[1])}$("xGameT").textContent=gameOn?"Game Mode: Active":"Toggle Game Mode";drawC4()}catch{}}
async function cleanTemp(){if(!confirm("Delete files in your Temp folder?"))return false;return await api("rep?k=tempclean")}
const trimRam=async e=>{e.stopPropagation();const r=await api("trim");toast("Memory trimmed",`Trimmed ${r.n} processes, ${B(r.freed)} more RAM available`)};
const setT=(id,v,b,p,s,sp)=>{$("x"+id+"V").textContent=v;$("x"+id+"B").textContent=b;$("x"+id+"Bar").style.width=Math.max(2,Math.min(100,p))+"%";$("x"+id+"S").textContent=s;if(sp!=null)$("x"+id+"Sp").innerHTML=sp};
function drawC4(){const s=LST||{};if(c4m=="gpu"){$("xc4L").textContent="GPU Load & VRAM";if(!GL||GL.na)setT("c4","n/a","",0,(GL&&GL.na)||"Waiting for GPU data...","");else setT("c4",GL.util+"%",GL.temp+" °C",GL.util,GL.mu+" / "+GL.mt+" MiB • "+GL.name,spk(GH.u,"#34d399"))}else{$("xc4L").textContent="Battery";setT("c4",s.bat?s.bat.p+"%":"No battery",s.bat?(s.bat.plug?"Plugged in":"On battery"):"",s.bat?s.bat.p:0,"Power plan: "+planName,"")}}
async function tick(){const s=await api("stats"),n=Date.now();LST=s;H.cpu=[...H.cpu,s.cpu].slice(-12);H.mem=[...H.mem,s.mem].slice(-12);
setT("cpu",s.cpu+"%",s.freq?(s.freq/1000).toFixed(2)+" GHz":"",s.cpu,s.cores+" logical cores",spk(H.cpu,"#38bdf8"));setT("mem",s.mem+"%",B(s.memt)+" total",s.mem,B(s.memu)+" / "+B(s.memt),spk(H.mem,"#818cf8"));setT("dsk",s.disk+"%","System drive",s.disk,B(s.diskf)+" free of "+B(s.diskt),"");
if(c4m==null)c4m=s.bat?"bat":"gpu";drawC4();
if(lastN){const d=(n-lastN.t)/1000;$("xDn").textContent=B((s.recv-lastN.r)/d)+"/s";$("xUp").textContent=B((s.sent-lastN.s)/d)+"/s"}lastN={t:n,r:s.recv,s:s.sent};
$("xAdmT").textContent=(s.admin?"Administrator":"Standard user")+" • Win "+(s.winv||"").split(" ")[0];$("xAdm").className="pill "+(s.admin?"ok":"warn");$("xBuild").textContent="Build "+(s.winv||"").split(".").pop()}
function renderSide(){const q=Q.toLowerCase(),vis=k=>active(k)&&(!q||(V[k].t+" "+V[k].d+" "+catOf(k).t).toLowerCase().includes(q));
const row=(k,star)=>`<button class="nv ${k==curK?"on":""}" onclick="go('${k}')"><span class=ni style="--cc:${ACC[catOf(k).a]}">${ico(IC[k][0],V[k].ic)}</span><span class=tx>${E(V[k].t)}</span>${star?`<i class=fv onclick="event.stopPropagation();fav('${k}')">★</i>`:""}</button>`;
let h=`<button class="home ${curK=="ov"?"on":""}" onclick="go('ov')"><span style="display:flex;gap:10px;align-items:center">${ico("layout-dashboard","▦")} Overview &amp; Health</span><span class=kbd>Home</span></button>`;
h+=`<div class=sh><span style=color:#fbbf24>★ Pinned Favorites</span><span class=mono>${FAVS.length}</span></div>`+(FAVS.filter(active).length?FAVS.filter(active).map(k=>row(k,1)).join(""):`<div class=emp>Click ★ on any card to pin</div>`);
h+=`<div class=sh><span>Recently Used</span></div>`+REC.filter(active).map(k=>row(k)).join("");
h+=`<div class=sh><span>All Categories</span><a onclick="togAll()">${OPEN.size?"Collapse all":"Expand all"}</a></div>`;
let cnt=0;CATS.forEach(c=>{const m=c.ks.filter(vis);cnt+=m.length;if(!m.length)return;const o=OPEN.has(c.id)||q;h+=`<div class=cg><div class=ch onclick="tog('${c.id}')"><span style="display:flex;gap:6px;align-items:center">${ico(o?"chevron-down":"chevron-right",o?"▾":"▸")} ${c.t}</span><span class="cn mono">${m.length}</span></div>${o?`<div class=ci>${m.map(k=>row(k)).join("")}</div>`:""}</div>`});
$("xNav").innerHTML=h;$("xCount").textContent=cnt+" module"+(cnt==1?"":"s");icons()}
window.tog=id=>{OPEN.has(id)?OPEN.delete(id):OPEN.add(id);renderSide()};window.togAll=()=>{OPEN.size?OPEN.clear():CATS.forEach(c=>OPEN.add(c.id));renderSide()};
window.fav=k=>{const i=FAVS.indexOf(k);if(i<0){FAVS.push(k);toast("Pinned "+V[k].t)}else{FAVS.splice(i,1);toast("Unpinned "+V[k].t)}SVL("fav",FAVS);renderSide();curK=="ov"?renderGrid():starSync()};
const card=(k,tag)=>{const f=FAVS.includes(k),b=IC[k][1];return `<div class="fcard ${den}" role=button tabindex=0 onclick="go('${k}')" onkeydown="if(event.key=='Enter')go('${k}')">${ibox(k)}<div class=cb><div class=ct><h3>${E(V[k].t)}</h3><span class=cx>${tag?`<em>${catOf(k).t}</em>`:""}${b&&den=="comfortable"?`<em class=mono>${b}</em>`:""}<button class="stb ${f?"on":""}" onclick="event.stopPropagation();fav('${k}')" title="${f?"Unpin":"Pin favorite"}">${f?"★":"☆"}</button></span></div><p>${E(V[k].d)}</p></div></div>`};
function renderGrid(){const q=Q.toLowerCase(),vis=k=>active(k)&&(!q||(V[k].t+" "+V[k].d+" "+catOf(k).t).toLowerCase().includes(q));
$("xPills").innerHTML=[["all","All Tools ("+Object.keys(IC).filter(active).length+")"],["fav","★ Favorites ("+FAVS.length+")"],...CATS.map(c=>[c.id,c.t])].map(p=>`<button class="${catF==p[0]?"on":""}" onclick="catF='${p[0]}';renderGrid()">${p[1]}</button>`).join("");
$("xDen").querySelectorAll("button").forEach(b=>b.classList.toggle("on",b.dataset.d==den));$("xVm").querySelectorAll("button").forEach(b=>b.classList.toggle("on",b.dataset.v==vm));
let h="",tot=0,all=[];CATS.forEach(c=>{if(catF!="all"&&catF!="fav"&&catF!=c.id)return;const m=c.ks.filter(k=>vis(k)&&(catF!="fav"||FAVS.includes(k)));if(!m.length)return;tot+=m.length;if(vm=="alpha")all.push(...m);else h+=`<div class=sec><h2>${c.t}<em>${m.length}</em></h2><div class="mg ${den}">${m.map(k=>card(k)).join("")}</div></div>`});
if(vm=="alpha"&&all.length)h=`<div class=sec><h2>All Tools (A–Z)<em>${all.length}</em></h2><div class="mg ${den}">${all.sort((a,b)=>V[a].t.localeCompare(V[b].t)).map(k=>card(k,1)).join("")}</div></div>`;
$("xSecs").innerHTML=h;$("xEmpty").style.display=tot?"none":"";icons()}
const starSync=()=>{const f=FAVS.includes(curK);$("xWbStar").innerHTML=`${ico("star","☆")} ${f?"Pinned":"Pin Favorite"}`;$("xWbStar").classList.toggle("on",f);icons()};
function go(k){cl&&cl();cl=null;curK=k;
if(k=="ov"){$("xWb").style.display="none";$("xHome").style.display="";$("xCrumb").textContent="Overview & Health";renderGrid()}
else{const c=catOf(k);OPEN.add(c.id);REC=[k,...REC.filter(x=>x!=k)].slice(0,4);SVL("rec",REC);$("xHome").style.display="none";$("xWb").style.display="";$("xCrumb").textContent=c.t+" › "+V[k].t;
$("xWbIc").innerHTML=ibox(k);$("xWbT").textContent=V[k].t;$("xWbC").textContent=c.t;$("xWbD").textContent=V[k].d;$("xWbNat").style.display=NAT.includes(k)?"":"none";starSync();
$("xWbBody").innerHTML="";cl=V[k].r($("xWbBody"))||null;$("xMain").scrollTo(0,0)}
renderSide();icons()}
let cmdI=0,cmdM=[];
function openCmd(){$("xCmd").style.display="flex";$("xCmdIn").value="";cmdI=0;cmdList();setTimeout(()=>$("xCmdIn").focus(),20)}
const closeCmd=()=>{$("xCmd").style.display="none"};
function cmdList(){const t=$("xCmdIn").value.trim().toLowerCase();cmdM=Object.keys(IC).filter(k=>active(k)&&(!t||(V[k].t+" "+V[k].d+" "+catOf(k).t).toLowerCase().includes(t)));if(cmdI>=cmdM.length)cmdI=0;
$("xCmdRes").innerHTML=cmdM.length?cmdM.slice(0,12).map((k,i)=>`<button class="cr ${i==cmdI?"on":""}" onclick="closeCmd();go('${k}')">${ibox(k,"sm")}<span style="flex:1;min-width:0"><b style=display:block>${E(V[k].t)}</b><span class=sub>${E(V[k].d)}</span></span><span class=kbd>${catOf(k).t}</span></button>`).join(""):`<div class=emp style="padding:28px;text-align:center">No tools match. Press <span class=kbd>Alt+Enter</span> to search Google.</div>`;icons()}
const gsearch=()=>{window.open("https://www.google.com/search?q="+encodeURIComponent($("xCmdIn").value.trim()||"Windows 11 Toolbox"));closeCmd()};

/* ---- boot ---- */
applyAccent(LS("acc","#38bdf8"));setTheme(LS("theme",0));applyLook();wcBind();window.addEventListener("pywebviewready",wcInit);window.__booted=true;document.body.style.zoom=LS("zm",100)/100;if(LS("hc",0))document.body.classList.add("hc");
$("xHero").innerHTML=tcard("cpu","CPU Utilization","cpu","▣","56,189,248","tm")+tcard("mem","Memory","memory-stick","▤","129,140,248","rm",`<button class=mini onclick="trimRam(event)" title="Release unused memory from running apps">Trim RAM</button>`)+tcard("dsk","Storage (system drive)","hard-drive","◉","34,211,238","da")+tcard("c4","Battery","battery-charging","⚡","52,211,153","gp",`<button class=mini onclick="event.stopPropagation();c4m=c4m=='gpu'?'bat':'gpu';drawC4()">Switch</button>`);
renderDock();
$("xSbt").onclick=()=>$("xSide").classList.toggle("off");$("xThemeB").onclick=()=>setTheme(LS("theme",0)+1);$("xCmdBtn").onclick=openCmd;
$("xFilter").oninput=e=>{Q=e.target.value;$("xFilterX").style.display=Q?"":"none";if(curK!="ov")go("ov");else{renderGrid();renderSide()}};$("xFilterX").onclick=()=>{Q="";catF="all";$("xFilter").value="";$("xFilterX").style.display="none";renderGrid();renderSide()};
$("xEmptyB").onclick=()=>$("xFilterX").onclick();
$("xDen").querySelectorAll("button").forEach(b=>b.onclick=()=>{den=b.dataset.d;SVL("den",den);renderGrid()});$("xVm").querySelectorAll("button").forEach(b=>b.onclick=()=>{vm=b.dataset.v;SVL("vm",vm);renderGrid()});
const wbText=()=>[...$("xWbBody").querySelectorAll("pre,textarea")].map(e=>e.tagName=="TEXTAREA"?e.value:e.textContent).filter(t=>t&&t.trim()).join("\n\n");
$("xWbCopy").onclick=async()=>{const t=wbText();if(!t)return toast("Nothing to copy yet");try{await navigator.clipboard.writeText(t);toast("Copied")}catch{toast("Copy failed")}};
$("xWbSave").onclick=()=>{const t=wbText();if(!t)return toast("Nothing to save yet");const a=document.createElement("a");a.href=URL.createObjectURL(new Blob([t],{type:"text/plain"}));a.download=V[curK].t.replace(/\W+/g,"-")+".txt";a.click()};
$("xWbAsk").onclick=()=>{const t=wbText();if(!t)return toast("Nothing to explain yet");askV(t)};
$("xWbBack").onclick=()=>go("ov");$("xWbStar").onclick=()=>fav(curK);$("xWbNat").onclick=async()=>toast(await api("native?k="+curK));
$("xCmdIn").oninput=()=>{cmdI=0;cmdList()};$("xCmdIn").onkeydown=e=>{const c=Math.max(1,Math.min(12,cmdM.length));if(e.key=="ArrowDown"){e.preventDefault();cmdI=(cmdI+1)%c;cmdList()}else if(e.key=="ArrowUp"){e.preventDefault();cmdI=(cmdI-1+c)%c;cmdList()}else if(e.key=="Enter"){e.preventDefault();if(e.altKey||!cmdM.length)gsearch();else{const k=cmdM[cmdI];closeCmd();go(k)}}};
$("xCmdG").onclick=gsearch;$("xCmd").onclick=e=>{if(e.target.id=="xCmd")closeCmd()};
document.addEventListener("keydown",e=>{if((e.ctrlKey||e.metaKey)&&e.key.toLowerCase()=="k"){e.preventDefault();openCmd()}else if(e.key=="/"&&!/INPUT|TEXTAREA|SELECT/.test(document.activeElement.tagName)){e.preventDefault();$("xFilter").focus()}else if(e.key=="Escape")closeCmd()});
const noMotion=matchMedia("(prefers-reduced-motion:reduce)").matches;
document.addEventListener("mousemove",e=>{const c=e.target.closest&&e.target.closest(".fcard");if(!c)return;const r=c.getBoundingClientRect(),x=e.clientX-r.left,y=e.clientY-r.top;c.style.setProperty("--mx",x+"px");c.style.setProperty("--my",y+"px");if(!noMotion)c.style.transform=`perspective(900px) rotateX(${((y/r.height-.5)*-3.5).toFixed(2)}deg) rotateY(${((x/r.width-.5)*3.5).toFixed(2)}deg) translateY(-2px)`});
document.addEventListener("mouseout",e=>{const c=e.target.closest&&e.target.closest(".fcard");if(c)c.style.transform=""});
go("ov");icons();window.addEventListener("load",icons);
api("settings").then(s=>{OFFM=new Set(s.offeff||[]);window.LITEF=!!s.lite;window.__NATIVE=!!s.nativeNow;wcInit();renderSide();if(curK=="ov")renderGrid()}).catch(()=>0);
api("native").then(r=>{NAT=r;if(curK!="ov")$("xWbNat").style.display=NAT.includes(curK)?"":"none"}).catch(()=>0);
api("lockinfo").then(r=>{if(r.locked){const d=document.createElement("div");d.className="pal";d.innerHTML=`<div class=card><b>Toolbox is locked</b><input id=lk type=password placeholder=Password style="width:100%;margin:12px 0"><button class=pri id=lb>Unlock</button></div>`;document.body.appendChild(d);const u=async()=>{await api("unlock",{pw:$("lk").value});d.remove();go(curK);tick().catch(()=>0)};$("lb").onclick=u;$("lk").onkeydown=e=>e.key=="Enter"&&u();$("lk").focus()}}).catch(()=>0);
tick().catch(()=>0);setInterval(()=>tick().catch(()=>0),2000);planSync();setInterval(planSync,60000);
setInterval(()=>api("ndget").then(r=>{$("nd").style.display=r.new.length?"":"none";$("nd").textContent=r.new.length+" new device(s)"}).catch(()=>0),10000);
let lastHev=-1;setInterval(()=>api("handevent").then(e=>{if(lastHev<0)lastHev=e.seq;else if(e.seq>lastHev){lastHev=e.seq;if(e.go&&V[e.go]&&active(e.go))go(e.go)}}).catch(()=>0),1500);
setInterval(()=>gchk().catch(()=>0),3000);gchk().catch(()=>0);
if(!LS("seen",0)){SVL("seen",1);toast("Welcome to your toolbox","Ctrl+K opens the command palette. Star a tool to pin it.")}
</script></body></html>"""

if __name__ == "__main__":
    if len(sys.argv) > 2 and sys.argv[1] == "run": sys.exit(cli(sys.argv[2]))
    try: hand_key()
    except Exception: pass
    for fn in (hist_loop, crash_loop, sk_loop): threading.Thread(target=fn, daemon=True).start()
    srv = ThreadingHTTPServer(("127.0.0.1", PORT), H)
    print(f"Windows 11 Toolbox running at http://127.0.0.1:{PORT}  (admin: {admin()})")
    try:  # own window if pywebview is installed (pip install pywebview), else the browser
        import webview
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        native = bool(settings().get("native")) or os.environ.get("TOOLBOX_NATIVE") == "1" or os.path.exists(os.path.join(os.path.dirname(os.path.abspath(sys.argv[0])), "native.flag"))
        _WIN["native"] = native
        _WIN["w"] = webview.create_window("Windows 11 Toolbox", f"http://127.0.0.1:{PORT}/", width=1400, height=900, min_size=(1000, 640), background_color="#060911", js_api=WinApi(), **({} if native else {"frameless": True, "easy_drag": False}))
        try: webview.start(private_mode=False, storage_path=os.path.join(os.path.expanduser("~"), ".toolbox_webview"))
        except TypeError: webview.start()
    except ImportError:
        webbrowser.open(f"http://127.0.0.1:{PORT}/"); srv.serve_forever()
