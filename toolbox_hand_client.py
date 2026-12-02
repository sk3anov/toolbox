"""Call trigger("sign name") from your hand tracking app to run the shortcut you set in the toolbox
(Hand Shortcuts page). It reads a private key from ~/.toolbox_hand.json, so only programs running as you can use it."""
import json, os, urllib.request

def trigger(sign):
    cfg = json.load(open(os.path.expanduser("~/.toolbox_hand.json")))
    req = urllib.request.Request(f"http://127.0.0.1:{cfg['port']}/api/hand", json.dumps({"sign": sign}).encode(),
                                 {"X-Hand-Key": cfg["key"], "Content-Type": "application/json"})
    try:
        return json.loads(urllib.request.urlopen(req, timeout=3).read())
    except Exception as e:   # toolbox not running, or no shortcut mapped
        return {"ok": False, "msg": str(e)}

if __name__ == "__main__":
    import sys
    print(trigger(sys.argv[1] if len(sys.argv) > 1 else "test"))
