from shieldsim.model import Request

CHROME_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"


def hreq(t, path="event", ev=1, sid="h1", ip="res-1", asn="AS-RES-1", **kw):
    """Запрос «нормального» человека (десктоп Chrome, JS, статика, ввод)."""
    d = dict(t=t, agent=sid, kind="human_desktop", group="human", ip=ip, asn=asn, ua=CHROME_UA, ja4="chrome_win",
             h2="h2_chrome", hdr="hdr_chrome", sid=sid, path=path, event=ev, js_ok=True, statics=3, inputs=1,
             solve_p=0.9)
    d.update(kw)
    return Request(**d)


def human_warmup(sh, sid="h1", t0=0.0, n=6, ip="res-1", asn="AS-RES-1"):
    """Несколько страниц, чтобы сессия стала классом human."""
    t = t0
    last = None
    for i in range(n):
        t += 20
        last = sh.handle(hreq(t, "event", i + 1, sid, ip, asn))
        sh.handle(hreq(t + 0.4, "prices", i + 1, sid, ip, asn))
    return t, last


def googlebot(t, ip="g-1", ev=1, rdns=True):
    return Request(t=t, agent="gb", kind="googlebot", group="search", ip=ip, asn="AS-SEARCH-G",
                   ua="Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)", ja4="googlebot",
                   h2="h2_bot", hdr="hdr_bot", path="event", event=ev, claim="googlebot", rdns_ok=rdns,
                   referer_catalog=False)
