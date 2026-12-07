"""SealedAsyncInvite — desktop control room.

Run:  python app.py     (then open http://localhost:8081)

The UI is a thin, purely presentational layer over `protocol.engine.Engine`.
It never touches keys or crypto directly: it calls engine actions and renders
`engine.snapshot()`.
"""

from __future__ import annotations

import html as H
import time

from nicegui import ui

from protocol.engine import Engine
from protocol.peer import DEFAULT_INVITE_TTL, GRACE_SECONDS

# --------------------------------------------------------------------------- #
# Engine
# --------------------------------------------------------------------------- #

engine = Engine(seed=11)
engine.bootstrap(["alice", "bob", "carol"])

# --------------------------------------------------------------------------- #
# Styling
# --------------------------------------------------------------------------- #

CSS = """
:root{
  --bg:#06070a; --bg2:#0a0c12;
  --panel:rgba(255,255,255,.035);
  --panel2:rgba(255,255,255,.055);
  --border:rgba(255,255,255,.085);
  --border2:rgba(255,255,255,.14);
  --text:#e9edf5; --muted:#8b93a7; --dim:#5d6478;
  --accent:#35e0c0; --accent2:#6ea8ff;
  --warn:#ffb454; --danger:#ff6b81; --ok:#4ade80;
  --mono:'JetBrains Mono',ui-monospace,SFMono-Regular,Menlo,monospace;
}
*{box-sizing:border-box}
html,body{background:var(--bg)!important;color:var(--text);
  font-family:'Inter',-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;
  -webkit-font-smoothing:antialiased;}
.nicegui-content{padding:0!important;gap:0!important;max-width:100%!important}
body::before{content:'';position:fixed;inset:0;pointer-events:none;z-index:0;
  background:
    radial-gradient(900px 500px at 12% -8%, rgba(53,224,192,.10), transparent 60%),
    radial-gradient(800px 500px at 92% 0%, rgba(110,168,255,.09), transparent 60%),
    radial-gradient(700px 600px at 50% 110%, rgba(53,224,192,.05), transparent 60%);
}
.app{position:relative;z-index:1;padding:22px 26px 40px;max-width:1680px;margin:0 auto}

/* ---------- header ---------- */
.hdr{display:flex;align-items:center;justify-content:space-between;gap:20px;
  padding:16px 22px;border:1px solid var(--border);border-radius:18px;
  background:linear-gradient(180deg,rgba(255,255,255,.05),rgba(255,255,255,.015));
  backdrop-filter:blur(18px);box-shadow:0 20px 50px -30px rgba(0,0,0,.9)}
.brand{display:flex;align-items:center;gap:14px}
.logo{width:42px;height:42px;border-radius:13px;display:grid;place-items:center;
  background:linear-gradient(145deg,rgba(53,224,192,.22),rgba(110,168,255,.14));
  border:1px solid rgba(53,224,192,.35);box-shadow:0 0 26px -6px rgba(53,224,192,.5)}
.logo svg{width:22px;height:22px}
.brand h1{font-size:17px;font-weight:650;letter-spacing:-.2px;margin:0;line-height:1.2}
.brand p{margin:2px 0 0;font-size:11.5px;color:var(--muted);letter-spacing:.2px}
.live{display:flex;align-items:center;gap:8px;font-size:11.5px;color:var(--muted);
  padding:7px 13px;border:1px solid var(--border);border-radius:999px;background:rgba(255,255,255,.03)}
.pulse{width:7px;height:7px;border-radius:50%;background:var(--accent);
  box-shadow:0 0 0 0 rgba(53,224,192,.6);animation:pulse 2.2s infinite}
@keyframes pulse{0%{box-shadow:0 0 0 0 rgba(53,224,192,.55)}70%{box-shadow:0 0 0 9px rgba(53,224,192,0)}100%{box-shadow:0 0 0 0 rgba(53,224,192,0)}}

/* ---------- stats ---------- */
.stats{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin-top:14px}
.stat{padding:14px 18px;border:1px solid var(--border);border-radius:14px;
  background:var(--panel);backdrop-filter:blur(14px)}
.stat .k{font-size:10.5px;letter-spacing:.9px;text-transform:uppercase;color:var(--dim);font-weight:600}
.stat .v{font-size:24px;font-weight:680;letter-spacing:-.5px;margin-top:4px;
  font-variant-numeric:tabular-nums}
.stat .v small{font-size:12px;color:var(--muted);font-weight:500;margin-left:4px}

/* ---------- layout ---------- */
.main{display:flex;gap:16px;margin-top:16px;align-items:flex-start;width:100%}
.main>.controls{width:340px;flex:0 0 340px}
.main>.stage{flex:1 1 auto;min-width:0}
@media(max-width:1100px){.main{flex-direction:column}.main>.controls{width:100%;flex:1 1 auto;position:static}.stats{grid-template-columns:repeat(2,1fr)}}

/* ---------- controls ---------- */
.controls{border:1px solid var(--border);border-radius:18px;padding:6px 16px 16px;
  background:linear-gradient(180deg,rgba(255,255,255,.045),rgba(255,255,255,.012));
  backdrop-filter:blur(18px);position:sticky;top:16px}
.ctl-group{padding:14px 0;border-bottom:1px solid rgba(255,255,255,.055)}
.ctl-group:last-child{border-bottom:none}
.ctl-title{font-size:10.5px;letter-spacing:1px;text-transform:uppercase;color:var(--dim);
  font-weight:700;margin-bottom:10px;display:flex;align-items:center;gap:7px}
.ctl-title .n{width:16px;height:16px;border-radius:5px;display:grid;place-items:center;
  font-size:9px;background:rgba(53,224,192,.14);color:var(--accent);border:1px solid rgba(53,224,192,.25)}
.q-field--dark .q-field__control{background:rgba(255,255,255,.04)!important;
  border-radius:10px!important;min-height:38px!important}
.q-field--dark .q-field__native,.q-field--dark .q-field__input{color:var(--text)!important;font-size:13px!important}
.q-field--dark .q-field__label{color:var(--muted)!important;font-size:12px!important}
.q-field--dark .q-field__control:before{border-color:var(--border)!important}
.q-field--dark .q-field__control:hover:before{border-color:var(--border2)!important}
.q-menu{background:#12141c!important;border:1px solid var(--border2)!important;border-radius:12px!important}
.q-item{color:var(--text)!important;font-size:13px!important}
.q-item--active{color:var(--accent)!important;background:rgba(53,224,192,.08)!important}
.q-slider__track-container{height:3px!important}
.q-slider__track{background:linear-gradient(90deg,var(--accent),var(--accent2))!important}
.q-slider__thumb{color:var(--accent)!important}
.btn{border-radius:10px!important;font-size:12.5px!important;font-weight:600!important;
  letter-spacing:.1px;text-transform:none!important;min-height:36px!important;
  transition:transform .12s ease,box-shadow .2s ease,filter .2s ease}
.btn:hover{transform:translateY(-1px);filter:brightness(1.08)}
.btn:active{transform:translateY(0)}
.btn-primary{background:linear-gradient(135deg,#2fd6b8,#3aa8f0)!important;color:#04120f!important;
  box-shadow:0 8px 22px -10px rgba(53,224,192,.7)}
.btn-ghost{background:rgba(255,255,255,.05)!important;color:var(--text)!important;
  border:1px solid var(--border2)!important}
.btn-warn{background:rgba(255,180,84,.12)!important;color:var(--warn)!important;
  border:1px solid rgba(255,180,84,.3)!important}
.btn-danger{background:rgba(255,107,129,.12)!important;color:var(--danger)!important;
  border:1px solid rgba(255,107,129,.3)!important}
.row2{display:grid;grid-template-columns:1fr 1fr;gap:8px}

/* ---------- stage ---------- */
.stage{display:flex;flex-direction:column;gap:16px;min-width:0}
.section-h{display:flex;align-items:center;justify-content:space-between;margin-bottom:2px}
.section-h h2{font-size:13px;font-weight:650;letter-spacing:.2px;margin:0;color:var(--text)}
.section-h .hint{font-size:11px;color:var(--dim)}

/* ---------- peer cards ---------- */
.peers{display:flex;flex-wrap:wrap;gap:14px;width:100%}
.peers>.peer-card{flex:1 1 300px;min-width:280px}
.peer-card{border:1px solid var(--border);border-radius:18px;padding:16px 16px 14px;
  background:linear-gradient(180deg,rgba(255,255,255,.05),rgba(255,255,255,.014));
  backdrop-filter:blur(16px);position:relative;overflow:hidden;
  animation:fadeUp .45s cubic-bezier(.2,.7,.3,1) both;
  transition:border-color .25s ease,transform .25s ease,box-shadow .25s ease}
.peer-card:hover{border-color:var(--border2);transform:translateY(-2px);
  box-shadow:0 24px 50px -34px rgba(0,0,0,.95)}
.peer-card::after{content:'';position:absolute;inset:0 0 auto 0;height:1px;
  background:linear-gradient(90deg,transparent,rgba(53,224,192,.5),transparent);opacity:.6}
@keyframes fadeUp{from{opacity:0;transform:translateY(10px)}to{opacity:1;transform:none}}
.pc-head{display:flex;align-items:center;gap:11px}
.avatar{width:38px;height:38px;border-radius:12px;display:grid;place-items:center;
  font-weight:700;font-size:15px;color:#04120f;
  background:linear-gradient(145deg,#35e0c0,#6ea8ff);flex:none;
  box-shadow:0 6px 18px -8px rgba(53,224,192,.8)}
.pc-id{flex:1;min-width:0}
.pc-name{font-size:14.5px;font-weight:650;letter-spacing:-.1px;text-transform:capitalize}
.pc-hash{font-family:var(--mono);font-size:10.5px;color:var(--muted);margin-top:1px;
  letter-spacing:.3px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.epoch-badge{text-align:right;flex:none;padding:5px 10px;border-radius:10px;
  background:rgba(53,224,192,.08);border:1px solid rgba(53,224,192,.22)}
.epoch-badge span{display:block;font-size:8.5px;letter-spacing:1.1px;color:var(--accent);font-weight:700}
.epoch-badge b{font-size:19px;font-weight:700;line-height:1;font-variant-numeric:tabular-nums;
  color:#dffcf5;text-shadow:0 0 18px rgba(53,224,192,.5)}
.pc-device{display:flex;align-items:center;gap:7px;margin-top:12px;padding:8px 10px;
  border-radius:10px;background:rgba(255,255,255,.03);border:1px solid rgba(255,255,255,.05);
  font-family:var(--mono);font-size:10.5px;color:var(--muted)}
.dot{width:6px;height:6px;border-radius:50%;flex:none}
.dot.ok{background:var(--ok);box-shadow:0 0 8px rgba(74,222,128,.8)}
.dot.warn{background:var(--warn);box-shadow:0 0 8px rgba(255,180,84,.8)}
.dot.off{background:var(--dim)}
.pc-sec{margin-top:13px}
.pc-label{font-size:9.5px;letter-spacing:1px;text-transform:uppercase;color:var(--dim);
  font-weight:700;margin-bottom:6px;display:flex;justify-content:space-between}
.pc-label em{font-style:normal;color:var(--muted);letter-spacing:0;text-transform:none;font-weight:500}
.chip{display:inline-flex;align-items:center;gap:5px;padding:3px 8px;border-radius:7px;
  font-size:10.5px;font-family:var(--mono);margin:0 4px 4px 0;
  background:rgba(255,255,255,.045);border:1px solid rgba(255,255,255,.07);color:var(--muted)}
.chip b{color:var(--text);font-weight:600}
.chip.grace{background:rgba(255,180,84,.1);border-color:rgba(255,180,84,.28);color:var(--warn)}
.chip.pending{background:rgba(110,168,255,.1);border-color:rgba(110,168,255,.26);color:#a9c8ff}
.chip.consumed{background:rgba(74,222,128,.1);border-color:rgba(74,222,128,.26);color:#8ef0b0}
.chip.superseded{background:rgba(255,180,84,.1);border-color:rgba(255,180,84,.26);color:var(--warn)}
.chip.expired{background:rgba(255,107,129,.08);border-color:rgba(255,107,129,.22);color:#ff9aa8}
.chip.session{background:rgba(53,224,192,.09);border-color:rgba(53,224,192,.24);color:#8ff3e0}
.empty{font-size:11px;color:var(--dim);font-style:italic;padding:2px 0}
.gracebar{height:3px;border-radius:2px;background:rgba(255,255,255,.07);margin-top:6px;overflow:hidden}
.gracebar i{display:block;height:100%;background:linear-gradient(90deg,var(--warn),var(--danger));
  border-radius:2px;transition:width .4s linear}

/* ---------- feed ---------- */
.feed-wrap{border:1px solid var(--border);border-radius:18px;overflow:hidden;
  background:linear-gradient(180deg,rgba(255,255,255,.04),rgba(255,255,255,.01));
  backdrop-filter:blur(16px)}
.feed-head{display:flex;align-items:center;justify-content:space-between;
  padding:13px 18px;border-bottom:1px solid rgba(255,255,255,.06)}
.feed-head h2{font-size:13px;font-weight:650;margin:0}
.feed-head .cnt{font-size:10.5px;color:var(--dim);font-family:var(--mono)}
.feed{max-height:340px;overflow-y:auto;padding:6px 0}
.feed::-webkit-scrollbar{width:8px}
.feed::-webkit-scrollbar-thumb{background:rgba(255,255,255,.1);border-radius:4px}
.feed::-webkit-scrollbar-track{background:transparent}
.fi{display:grid;grid-template-columns:64px 1fr;gap:12px;padding:7px 18px;
  border-left:2px solid transparent;animation:slideIn .3s ease both}
@keyframes slideIn{from{opacity:0;transform:translateX(-6px)}to{opacity:1;transform:none}}
.fi:hover{background:rgba(255,255,255,.025)}
.fi .t{font-family:var(--mono);font-size:10px;color:var(--dim);padding-top:2px}
.fi .b{font-size:12px;color:var(--muted);line-height:1.45}
.fi .b b{color:var(--text);font-weight:600;text-transform:capitalize}
.fi .b .k{font-family:var(--mono);font-size:10px;padding:1px 6px;border-radius:5px;
  margin-right:6px;letter-spacing:.2px}
.k-invite{border-left-color:var(--accent2)}
.k-invite .k{background:rgba(110,168,255,.12);color:#a9c8ff}
.k-session{border-left-color:var(--accent)}
.k-session .k{background:rgba(53,224,192,.12);color:#8ff3e0}
.k-device{border-left-color:var(--warn)}
.k-device .k{background:rgba(255,180,84,.12);color:var(--warn)}
.k-network{border-left-color:var(--dim)}
.k-network .k{background:rgba(255,255,255,.06);color:var(--muted)}
.k-reject{border-left-color:var(--danger)}
.k-reject .k{background:rgba(255,107,129,.12);color:#ff9aa8}
.k-identity{border-left-color:#8b7bff}
.k-identity .k{background:rgba(139,123,255,.12);color:#b9aeff}

/* ---------- footer ---------- */
.rules{display:flex;flex-wrap:wrap;gap:8px;margin-top:16px}
.rule{font-size:10.5px;color:var(--muted);padding:6px 11px;border-radius:8px;
  background:rgba(255,255,255,.03);border:1px solid rgba(255,255,255,.06)}
.rule b{color:var(--accent);font-weight:600}
"""

# --------------------------------------------------------------------------- #
# Render helpers
# --------------------------------------------------------------------------- #

KIND_CLASS = {
    "invite": "k-invite",
    "session": "k-session",
    "device": "k-device",
    "network": "k-network",
    "identity": "k-identity",
}


def _kind_class(kind: str) -> str:
    if "rejected" in kind or "dropped" in kind:
        return "k-reject"
    return KIND_CLASS.get(kind.split(".")[0], "k-network")


def _fmt_time(ts: float) -> str:
    return time.strftime("%H:%M:%S", time.localtime(ts))


def _fmt_ttl(sec: float) -> str:
    if sec <= 0:
        return "expired"
    if sec < 60:
        return f"{int(sec)}s"
    return f"{int(sec // 60)}m {int(sec % 60)}s"


def render_peers(snap: dict) -> str:
    cards = []
    for i, p in enumerate(snap["peers"]):
        initial = p["name"][0].upper()
        known = p["known"]
        known_html = "".join(
            f'<span class="chip{" grace" if k["in_grace"] else ""}">'
            f'{H.escape(k["label"])} <b>E{k["epoch"]}</b>'
            + (f' · grace {int(k["grace_left"])}s' if k["in_grace"] else "")
            + "</span>"
            for k in known
        ) or '<div class="empty">no peers learned yet</div>'

        out = p["outgoing"]
        out_html = "".join(
            f'<span class="chip {o["status"]}">{H.escape(o["invitee"])} · {o["status"]}'
            + (f' E{o["consumed_epoch"]}' if o["consumed_epoch"] is not None else "")
            + "</span>"
            for o in out
        )
        inc = p["incoming"]
        inc_html = "".join(
            f'<span class="chip {i2["status"]}">from {H.escape(i2["inviter"])} · {i2["status"]}'
            f' · {_fmt_ttl(i2["expires_in"])}</span>'
            for i2 in inc
        )
        invites_html = out_html + inc_html or '<div class="empty">no invitations</div>'

        sess = p["sessions"]
        sess_html = "".join(
            f'<span class="chip session">{H.escape(s["peer"])} · {s["fingerprint"][:10]}'
            f' · E{s["epoch"]}</span>'
            for s in sess
        ) or '<div class="empty">no active sessions</div>'

        grace_chip = ""
        if any(k["in_grace"] for k in known):
            g = max(k["grace_left"] for k in known if k["in_grace"])
            pct = max(0, min(100, (g / GRACE_SECONDS) * 100))
            grace_chip = (
                f'<div class="gracebar"><i style="width:{pct:.0f}%"></i></div>'
            )

        dev_state = "active" if p["revoked_count"] == 0 else f"rotated ×{p['revoked_count']}"
        dot_cls = "ok" if p["revoked_count"] == 0 else "warn"

        cards.append(
            f"""
        <div class="peer-card" style="animation-delay:{i * 60}ms">
          <div class="pc-head">
            <div class="avatar">{initial}</div>
            <div class="pc-id">
              <div class="pc-name">{H.escape(p['name'])}</div>
              <div class="pc-hash">IK {p['short_id']}</div>
            </div>
            <div class="epoch-badge"><span>EPOCH</span><b>{p['epoch']}</b></div>
          </div>
          <div class="pc-device">
            <span class="dot {dot_cls}"></span>
            DK {p['device_short']} · {dev_state}
          </div>
          {grace_chip}
          <div class="pc-sec">
            <div class="pc-label">Known peers <em>{len(known)}</em></div>
            {known_html}
          </div>
          <div class="pc-sec">
            <div class="pc-label">Invitations <em>{len(out) + len(inc)}</em></div>
            {invites_html}
          </div>
          <div class="pc-sec">
            <div class="pc-label">Sessions <em>{len(sess)}</em></div>
            {sess_html}
          </div>
        </div>"""
        )
    return f'<div class="peers">{"".join(cards)}</div>'


def render_feed(snap: dict) -> str:
    items = []
    for ev in snap["feed"]:
        cls = _kind_class(ev["kind"])
        items.append(
            f'<div class="fi {cls}">'
            f'<div class="t">{_fmt_time(ev["at"])}</div>'
            f'<div class="b"><span class="k">{H.escape(ev["kind"])}</span>'
            f'<b>{H.escape(ev["actor"])}</b> — {H.escape(ev["detail"])}</div>'
            f"</div>"
        )
    body = "".join(items) or '<div class="fi"><div class="t"></div><div class="b empty">no events yet</div></div>'
    return (
        f'<div class="feed-wrap">'
        f'<div class="feed-head"><h2>Activity timeline</h2>'
        f'<span class="cnt">{len(snap["feed"])} events · {snap["pending"]} in flight</span></div>'
        f'<div class="feed">{body}</div></div>'
    )


def render_stats(snap: dict) -> str:
    peers = snap["peers"]
    sessions = sum(len(p["sessions"]) for p in peers)
    consumed = sum(
        1 for p in peers for o in p["outgoing"] if o["status"] == "consumed"
    )
    max_epoch = max((p["epoch"] for p in peers), default=0)
    return f"""
    <div class="stats">
      <div class="stat"><div class="k">Peers online</div><div class="v">{len(peers)}</div></div>
      <div class="stat"><div class="k">Messages in flight</div><div class="v">{snap['pending']}</div></div>
      <div class="stat"><div class="k">Active sessions</div><div class="v">{sessions}</div></div>
      <div class="stat"><div class="k">Highest epoch</div><div class="v">{max_epoch}<small>· {consumed} consumed</small></div></div>
    </div>"""


# --------------------------------------------------------------------------- #
# UI
# --------------------------------------------------------------------------- #

ui.add_head_html(
    '<link rel="preconnect" href="https://fonts.googleapis.com">'
    '<link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500&display=swap" rel="stylesheet">'
)
ui.add_css(CSS)

with ui.column().classes("app w-full"):
    # ---- header ----
    ui.html(
        """
    <div class="hdr">
      <div class="brand">
        <div class="logo">
          <svg viewBox="0 0 24 24" fill="none" stroke="#35e0c0" stroke-width="1.8"
               stroke-linecap="round" stroke-linejoin="round">
            <rect x="4" y="10" width="16" height="10" rx="2.5"/>
            <path d="M8 10V7a4 4 0 0 1 8 0v3"/>
            <circle cx="12" cy="15" r="1.4" fill="#35e0c0" stroke="none"/>
          </svg>
        </div>
        <div>
          <h1>SealedAsyncInvite</h1>
          <p>Asynchronous, sealed, single-use invitations with device-epoch recovery</p>
        </div>
      </div>
      <div class="live"><span class="pulse"></span> simulation live</div>
    </div>"""
    )

    stats_el = ui.html(render_stats(engine.snapshot()))

    with ui.row().classes("main w-full").style("flex-wrap:nowrap"):
        # ---------------- controls ----------------
        with ui.column().classes("controls").style("width:340px;flex:0 0 340px"):
            # add peer
            with ui.column().classes("ctl-group w-full").style("gap:8px"):
                ui.html('<div class="ctl-title"><span class="n">1</span>Identity</div>')
                with ui.row().classes("w-full").style("gap:8px;flex-wrap:nowrap"):
                    new_peer = (
                        ui.input(placeholder="peer name")
                        .props("dark dense outlined")
                        .classes("flex-1")
                    )
                    ui.button("Add", on_click=lambda: add_peer()).classes("btn btn-ghost")

            # create invite
            with ui.column().classes("ctl-group w-full").style("gap:8px"):
                ui.html('<div class="ctl-title"><span class="n">2</span>Create invitation</div>')
                inviter_sel = ui.select([], label="Inviter").props("dark dense outlined").classes("w-full")
                invitee_sel = ui.select([], label="Invitee").props("dark dense outlined").classes("w-full")
                ttl_in = (
                    ui.number(label="TTL (seconds)", value=int(DEFAULT_INVITE_TTL), min=5, max=3600, step=5)
                    .props("dark dense outlined")
                    .classes("w-full")
                )
                ui.button("Seal & send invite", on_click=lambda: do_create_invite()).classes(
                    "btn btn-primary w-full"
                )

            # accept
            with ui.column().classes("ctl-group w-full").style("gap:8px"):
                ui.html('<div class="ctl-title"><span class="n">3</span>Accept invitation</div>')
                accept_sel = ui.select([], label="Open invitation").props("dark dense outlined").classes("w-full")
                ui.button("Consume & prove", on_click=lambda: do_accept()).classes(
                    "btn btn-primary w-full"
                )

            # recover
            with ui.column().classes("ctl-group w-full").style("gap:8px"):
                ui.html('<div class="ctl-title"><span class="n">4</span>Device recovery</div>')
                recover_sel = ui.select([], label="Peer").props("dark dense outlined").classes("w-full")
                ui.button("Revoke device · epoch +1", on_click=lambda: do_recover()).classes(
                    "btn btn-warn w-full"
                )

            # network
            with ui.column().classes("ctl-group w-full").style("gap:10px"):
                ui.html('<div class="ctl-title"><span class="n">5</span>Network</div>')
                delay_s = ui.slider(min=0, max=3, step=0.1, value=0).props("dark label").classes("w-full")
                ui.html('<div style="font-size:10.5px;color:#5d6478;margin-top:-8px">max delay</div>')
                reorder_s = ui.slider(min=0, max=3, step=0.1, value=0).props("dark label").classes("w-full")
                ui.html('<div style="font-size:10.5px;color:#5d6478;margin-top:-8px">reorder window</div>')
                drop_s = ui.slider(min=0, max=1, step=0.05, value=0).props("dark label").classes("w-full")
                ui.html('<div style="font-size:10.5px;color:#5d6478;margin-top:-8px">drop rate</div>')
                with ui.row().classes("w-full").style("gap:8px;flex-wrap:nowrap"):
                    ui.button("Apply", on_click=lambda: apply_chaos()).classes("btn btn-ghost flex-1")
                    ui.button("Chaos burst", on_click=lambda: chaos_burst()).classes("btn btn-danger flex-1")
                with ui.row().classes("w-full").style("gap:8px;flex-wrap:nowrap"):
                    ui.button("Deliver all", on_click=lambda: deliver_all()).classes("btn btn-primary flex-1")
                    ui.button("Run demo", on_click=lambda: run_demo()).classes("btn btn-ghost flex-1")

        # ---------------- stage ----------------
        with ui.column().classes("stage").style("flex:1 1 auto;min-width:0;width:100%;align-items:stretch"):
            with ui.column().classes("w-full").style("gap:8px;width:100%;align-items:stretch"):
                ui.html(
                    '<div class="section-h"><h2>Peer state</h2>'
                    '<span class="hint">highest epoch + device key seen per identity</span></div>'
                )
                peers_el = ui.html(render_peers(engine.snapshot()))
            feed_el = ui.html(render_feed(engine.snapshot()))

    ui.html(
        """
    <div class="rules">
      <div class="rule"><b>IK</b> long-term, never compromised</div>
      <div class="rule"><b>DK + epoch</b> disposable, versioned</div>
      <div class="rule"><b>Invite</b> bound · expiring · single-use</div>
      <div class="rule"><b>Proof</b> higher epoch supersedes</div>
      <div class="rule"><b>Recovery</b> revocation → epoch +1</div>
      <div class="rule"><b>Grace</b> bounded inconsistency</div>
    </div>"""
    )


# --------------------------------------------------------------------------- #
# Actions
# --------------------------------------------------------------------------- #


def refresh() -> None:
    snap = engine.snapshot()
    stats_el.set_content(render_stats(snap))
    peers_el.set_content(render_peers(snap))
    feed_el.set_content(render_feed(snap))
    refresh_controls(snap)


def refresh_controls(snap: dict | None = None) -> None:
    snap = snap or engine.snapshot()
    names = [p["name"] for p in snap["peers"]]
    inviter_sel.set_options(names, value=inviter_sel.value if inviter_sel.value in names else (names[0] if names else None))
    invitee_sel.set_options(names, value=invitee_sel.value if invitee_sel.value in names else (names[1] if len(names) > 1 else None))
    recover_sel.set_options(names, value=recover_sel.value if recover_sel.value in names else (names[0] if names else None))

    open_invites = {}
    for p in snap["peers"]:
        for i in p["incoming"]:
            if i["status"] == "open":
                label = f'{p["name"]} ← {i["inviter"]} · {i["invite_id"][-6:]}'
                open_invites[label] = (p["name"], i["invite_id"])
    accept_sel.set_options(list(open_invites.keys()), value=accept_sel.value if accept_sel.value in open_invites else (list(open_invites)[0] if open_invites else None))
    accept_sel._open_invites = open_invites  # type: ignore[attr-defined]


def add_peer() -> None:
    name = (new_peer.value or "").strip().lower()
    if not name:
        ui.notify("Enter a peer name", type="warning")
        return
    if name in engine.peers:
        ui.notify(f"{name} already exists", type="warning")
        return
    engine.add_peer(name)
    # let the newcomer learn everyone and be learned
    for other in engine.peers.values():
        if other.name != name:
            other.learn_peer(engine.peers[name].device_cert)
            engine.peers[name].learn_peer(other.device_cert)
    new_peer.value = ""
    refresh()
    ui.notify(f"Identity {name} created", type="positive")


def do_create_invite() -> None:
    a, b = inviter_sel.value, invitee_sel.value
    if not a or not b:
        ui.notify("Pick an inviter and an invitee", type="warning")
        return
    if a == b:
        ui.notify("Inviter and invitee must differ", type="warning")
        return
    try:
        engine.create_invite(a, b, ttl=float(ttl_in.value or DEFAULT_INVITE_TTL))
    except Exception as exc:
        ui.notify(str(exc), type="negative")
        return
    refresh()
    ui.notify(f"Invitation sealed to {b}", type="positive")


def do_accept() -> None:
    mapping = getattr(accept_sel, "_open_invites", {})
    choice = accept_sel.value
    if not choice or choice not in mapping:
        ui.notify("No open invitation selected", type="warning")
        return
    peer_name, invite_id = mapping[choice]
    try:
        engine.accept_invite(peer_name, invite_id)
    except Exception as exc:
        ui.notify(str(exc), type="negative")
        return
    refresh()
    ui.notify("Consumption proof sent", type="positive")


def do_recover() -> None:
    name = recover_sel.value
    if not name:
        ui.notify("Pick a peer", type="warning")
        return
    engine.recover(name)
    refresh()
    ui.notify(f"{name} recovered · epoch advanced", type="positive")


def apply_chaos() -> None:
    engine.set_chaos(float(delay_s.value), float(reorder_s.value), float(drop_s.value))
    refresh()
    ui.notify("Network conditions applied", type="info")


def chaos_burst() -> None:
    delay_s.value = 1.4
    reorder_s.value = 2.4
    drop_s.value = 0.1
    engine.set_chaos(1.4, 2.4, 0.1)
    refresh()
    ui.notify("Chaos burst: delay + reorder + 10% loss", type="warning")


def deliver_all() -> None:
    results = engine.deliver_all()
    refresh()
    ok = sum(1 for r in results if r["ok"])
    ui.notify(f"Delivered {len(results)} messages · {ok} accepted", type="positive")


def run_demo() -> None:
    names = list(engine.peers)
    if len(names) < 2:
        ui.notify("Need at least two peers", type="warning")
        return
    a, b = names[0], names[1]
    inv = engine.create_invite(a, b)
    engine.deliver_all()
    engine.accept_invite(b, inv.invite_id)
    engine.deliver_all()
    engine.recover(b)
    engine.deliver_all()
    refresh()
    ui.notify(f"Demo: {a} → {b} invite, accept, then {b} recovery", type="positive")


# live refresh for countdowns / grace bars
ui.timer(0.8, lambda: refresh())

refresh_controls()

if __name__ in {"__main__", "__mp_main__"}:
    ui.run(host="0.0.0.0", port=8081, title="SealedAsyncInvite", reload=False, show=False)
