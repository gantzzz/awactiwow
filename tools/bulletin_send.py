#!/usr/bin/env python3
"""Bulletin Distributor daemon and synchronous RPC client for awactiwow.

Talks persistently to awactiwow's control socket and exposes a synchronous
JSON-line RPC socket for fast probes.

Strict IDS class routing:
  - com.apple.private.alloy.bulletindistributor          -> class=c ONLY
  - com.apple.private.alloy.bulletindistributor.settings -> class=d ONLY

Verified watchOS 23S303 defaults:
  - updateType = 0 (Add), shouldPlayLightsAndSirens = 1 (True)
  - publicationDate (f18) = now (Unix seconds), replyToken (f43) = bulletin_id
  - type=9 (DidPlayLightsAndSirens) decoded live for immediate didPlay verdicts.
"""
import argparse
import base64
import datetime
import hashlib
import json
import os
import shutil
import signal
import socket
import stat
import struct
import sys
import tempfile
import threading
import time
import uuid

def _default_ctl_socket() -> str:
    xdg = os.environ.get("XDG_RUNTIME_DIR")
    if xdg:
        return os.path.join(xdg, "awactiwow", "ctl.sock")
    return os.path.join("/tmp/awactiwow-%d" % os.getuid(), "ctl.sock")


CTL_SOCKET = os.environ.get("AW_CTL_SOCKET", _default_ctl_socket())
DAEMON_SOCKET = os.environ.get("AW_BULLETIN_SOCKET", os.path.join(os.environ.get("XDG_RUNTIME_DIR", "/tmp/awactiwow-%d" % os.getuid()), "awactiwow", "bulletin.sock"))
EVENTS_LOG = os.environ.get("AW_BULLETIN_EVENTS", os.path.join(os.environ.get("XDG_RUNTIME_DIR", "/tmp/awactiwow-%d" % os.getuid()), "aw-bulletin-events.jsonl"))

DATA_TOPIC = "com.apple.private.alloy.bulletindistributor"
SETTINGS_TOPIC = "com.apple.private.alloy.bulletindistributor.settings"

TYPE_ADD_BULLETIN = 1
TYPE_DID_PLAY = 9
TYPE_ACK_INITIAL_SEQUENCE = 12
TYPE_SET_SECTION_INFO = 13
TYPE_STATE_CARRIER = 16
TYPE_PAIRED_DEVICE_READY = 17


def fp(u):
    """Short non-reversible session fingerprint for logs."""
    return hashlib.sha256(u.bytes).hexdigest()[:6] if u is not None else None


def iso_now():
    return datetime.datetime.now().isoformat(timespec="milliseconds")


def parse_kv(line):
    return dict(p.split("=", 1) for p in line.split(" ") if "=" in p)


def topic_class(topic):
    if topic == DATA_TOPIC:
        return "c"
    if topic == SETTINGS_TOPIC:
        return "d"
    raise ValueError("unsupported bulletin topic: %s" % topic)


# ---------------- protobuf helpers ----------------
def vi(v):
    if v < 0:
        v &= (1 << 64) - 1
    out = bytearray()
    while True:
        b = v & 0x7F
        v >>= 7
        if v:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def rdvi(b, i):
    sh = 0
    v = 0
    while True:
        c = b[i]
        i += 1
        v |= (c & 0x7F) << sh
        if not (c & 0x80):
            return v, i
        sh += 7
        if sh > 63:
            raise ValueError("varint overflow")


def tag(f, w):
    return vi((f << 3) | w)


def f_varint(f, v):
    return tag(f, 0) + vi(v)


def f_bytes(f, b):
    return tag(f, 2) + vi(len(b)) + b


def f_str(f, s):
    return f_bytes(f, s.encode("utf-8"))


def f_double(f, val):
    return tag(f, 1) + struct.pack("<d", float(val))


def pb_iter(b):
    i = 0
    while i < len(b):
        start = i
        key, i = rdvi(b, i)
        f = key >> 3
        w = key & 7
        if w == 0:
            v, i = rdvi(b, i)
            yield f, w, v, start, i
        elif w == 2:
            ln, i = rdvi(b, i)
            yield f, w, b[i:i + ln], start, i + ln
            i += ln
        elif w == 1:
            yield f, w, b[i:i + 8], start, i + 8
            i += 8
        elif w == 5:
            yield f, w, b[i:i + 4], start, i + 4
            i += 4
        else:
            raise ValueError("unsupported wire type %d" % w)


# ---------------- trailer (BLTPBTransportData) ----------------
def encode_trailer(seq, flag, sess, state):
    body = f_varint(1, seq)
    if flag:
        body += f_varint(2, 1)
    body += f_bytes(3, sess.bytes)
    if state is not None:
        body += f_varint(4, state)
    return body + struct.pack("<H", len(body))


def split_trailer(raw):
    if len(raw) < 4:
        return raw, None
    tlen = struct.unpack("<H", raw[-2:])[0]
    if tlen <= 0 or tlen > len(raw) - 2:
        return raw, None
    tb = raw[-2 - tlen:-2]
    mb = raw[:-2 - tlen]
    tr = {"seq": None, "flag": False, "session": None, "state": None}
    for f, w, v, _, _ in pb_iter(tb):
        if f == 1 and w == 0:
            tr["seq"] = v
        elif f == 2 and w == 0:
            tr["flag"] = v != 0
        elif f == 3 and w == 2 and len(v) == 16:
            tr["session"] = uuid.UUID(bytes=bytes(v))
        elif f == 4 and w == 0:
            tr["state"] = v
    return mb, tr


def pack_with_trailer(core, sess, seq, flag, state):
    return core + encode_trailer(seq, flag, sess, state)


# ---------------- BLT protobuf messages ----------------
def ack_encode(assertion, session, state):
    out = b""
    if assertion is not None:
        out += f_varint(1, 1 if assertion else 0)
    if session is not None:
        out += f_bytes(2, session.bytes)
    if state is not None:
        out += f_varint(3, state)
    return out


def ack_decode(b):
    a = {"assertion": None, "session": None, "state": None}
    for f, w, v, _, _ in pb_iter(b):
        if f == 1 and w == 0:
            a["assertion"] = bool(v)
        elif f == 2 and w == 2 and len(v) == 16:
            a["session"] = uuid.UUID(bytes=bytes(v))
        elif f == 3 and w == 0:
            a["state"] = v
    return a


def did_play_decode(b):
    """Decode type=9 BLTPBHandleDidPlayLightsAndSirensReplyRequest."""
    out = {
        "did_play": None,
        "publisher_match_id": None,
        "section_id": None,
        "date": None,
        "reply_token": None,
    }
    for f, w, v, _, _ in pb_iter(b):
        if f == 1 and w == 0:
            out["did_play"] = bool(v)
        elif f == 2 and w == 2:
            out["publisher_match_id"] = bytes(v).decode("utf-8", "replace")
        elif f == 3 and w == 2:
            out["section_id"] = bytes(v).decode("utf-8", "replace")
        elif f == 4 and w == 1 and len(v) == 8:
            out["date"] = struct.unpack("<d", v)[0]
        elif f == 5 and w == 2:
            out["reply_token"] = bytes(v).decode("utf-8", "replace")
    return out


def section_info_encode(section_id, display, watch_section_id=None,
                        phone_mirrored=False, extra=None):
    """Encode BLTPBSetSectionInfoRequest (type=13 on settings topic)."""
    si = (
        f_str(1, section_id)
        + f_varint(6, 1)    # showsInNotificationCenter
        + f_varint(7, 1)    # showsInLockScreen
        + f_varint(8, 1)    # showsOnExternalDevices
        + f_varint(11, 2)   # alertType = Banner
        + f_varint(13, 1)   # allowsNotifications
        + f_str(15, display)
        + f_varint(28, 2)   # authorizationStatus = Authorized
        + f_varint(30, 2)   # lockScreenSetting = Enabled
        + f_varint(31, 2)   # notificationCenterSetting = Enabled
    )
    if phone_mirrored:
        si += f_varint(24, 1)  # phoneAllowsNotifications
        si += f_varint(29, 2)  # phoneAuthorizationStatus = Authorized
    if watch_section_id:
        si += f_str(33, watch_section_id)
    if extra:
        for k, val in extra.items():
            fn = int(k)
            if isinstance(val, str) and val.startswith("s:"):
                si += f_str(fn, val[2:])
            elif isinstance(val, str) and val.startswith("b:"):
                si += f_bytes(fn, val[2:].encode("utf-8"))
            elif isinstance(val, str) and not val.lstrip("-").isdigit():
                si += f_str(fn, val)
            else:
                si += f_varint(fn, int(val))
    return f_bytes(1, si)


def bulletin_encode(bulletin_id, section_id, section_display, title, subtitle,
                    message_title, pub_id, record_id, includes_sound,
                    sound_alert_type, ts_ms, reply_token=None,
                    universal_section=None, priority_flags=False):
    now_sec = ts_ms / 1000.0
    tok = bulletin_id if reply_token is None else reply_token
    b = b""
    b += f_str(1, bulletin_id)
    b += f_str(2, section_id)
    b += f_str(3, section_display)
    b += f_str(4, title)
    if subtitle is not None:
        b += f_str(5, subtitle)
    b += f_str(6, message_title)
    b += f_double(7, now_sec)      # date
    b += f_varint(10, 59)          # feed -> destinations=0x0f
    b += f_str(12, record_id)
    b += f_str(13, pub_id)
    b += f_varint(15, 2)           # sectionSubtype
    b += f_double(18, now_sec)     # publicationDate
    b += f_varint(19, 1 if includes_sound else 0)
    if universal_section is not None:
        b += f_str(22, universal_section)
    b += f_varint(24, sound_alert_type)
    b += f_varint(30, 1)           # turnsOnDisplay
    b += f_varint(35, 1)           # ignoresQuietMode
    if tok:
        b += f_str(43, tok)        # replyToken
    if priority_flags:
        b += f_varint(49, 1)       # preemptsPresentedAlert
        b += f_varint(50, 1)       # suppressDelayForForwardedBulletins
        b += f_varint(56, 2)       # interruptionLevel = TimeSensitive
    return b


def add_bulletin_request_encode(update_type=0, sirens=True, **kw):
    ts_ms = kw["ts_ms"]
    core = f_bytes(1, bulletin_encode(**kw))
    core += f_varint(2, 1 if sirens else 0)
    core += f_double(3, ts_ms / 1000.0)
    core += f_varint(4, update_type)
    return core


# ---------------- transport session state machine ----------------
class Session:
    def __init__(self):
        self.local = uuid.uuid4()
        self.peer = None
        self.seq = 1
        self.state = 1
        self.retired_through = -1
        self.received = set()

    def wrap(self, core):
        p = pack_with_trailer(
            core,
            self.local,
            self.seq,
            self.state == 1,
            None if self.state == 0 else self.state,
        )
        self.seq += 1
        return p

    def receive(self, type_, response, payload):
        mp, tr = split_trailer(payload)
        if tr is None or tr["seq"] is None or tr["session"] is None:
            raise ValueError("invalid bulletin trailer")
        st = tr["state"]
        if st is not None and not (0 <= st <= 2):
            raise ValueError("invalid session state")
        ack = (
            ack_decode(mp)
            if (type_ == TYPE_ACK_INITIAL_SEQUENCE and not response)
            else None
        )
        if self.peer is None or tr["session"] != self.peer:
            self.peer = tr["session"]
            self.received = set()
            self.retired_through = -1
        if tr["seq"] <= self.retired_through or tr["seq"] in self.received:
            return None, mp, tr, ack
        self.received.add(tr["seq"])
        if len(self.received) > 256:
            self.received.discard(min(self.received))
        out_ack = None
        if st is not None and st != 0:
            out_ack = ack_encode(None, self.peer, st)
        if ack is not None:
            if ack["assertion"] is True:
                self.state = 1
            elif ack["session"] is None:
                self.state = 0
            elif self.local == ack["session"]:
                if ack["state"] == 1:
                    self.state = 2
                elif ack["state"] == 2:
                    self.state = 0
        return out_ack, mp, tr, ack


# ---------------- persistent daemon ----------------
class BulletinDaemon:
    def __init__(self, ctl_socket=CTL_SOCKET, daemon_socket=DAEMON_SOCKET,
                 events_log=EVENTS_LOG):
        self.ctl_socket = ctl_socket
        self.daemon_socket = daemon_socket
        self.events_log = events_log

        self.cv = threading.Condition()
        self.probe_lock = threading.Lock()
        self.ctl_write_lock = threading.Lock()
        self.log_lock = threading.Lock()

        self.stop = False
        self.ctl_sock = None
        self.console_connected = False
        self.link_ready = False
        self.urgent_c_ready = False
        self.urgent_d_ready = False
        self.blt_mapped = False
        self.ids_data_active = 0
        self.peer_disconnected = False
        self.pass_num = 0
        self.section_synced = False
        self.sessions = {DATA_TOPIC: Session(), SETTINGS_TOPIC: Session()}
        self.active_probe = None

    def log_event(self, kind, **fields):
        if not self.events_log:
            return
        rec = {"ts": round(time.time(), 3), "iso": iso_now(), "kind": kind}
        rec.update(fields)
        try:
            with self.log_lock:
                parent = os.path.dirname(self.events_log)
                if parent:
                    os.makedirs(parent, exist_ok=True)
                with open(self.events_log, "a", encoding="utf-8") as fh:
                    fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
        except OSError:
            pass

    def _reset_sessions_locked(self, reason):
        self.sessions = {DATA_TOPIC: Session(), SETTINGS_TOPIC: Session()}
        self.section_synced = False
        self.log_event(
            "session_reset",
            reason=reason,
            pass_num=self.pass_num,
            data_fp=fp(self.sessions[DATA_TOPIC].local),
            settings_fp=fp(self.sessions[SETTINGS_TOPIC].local),
        )
        print(
            "[daemon] session reset (%s, pass=%d) data_fp=%s"
            % (reason, self.pass_num, fp(self.sessions[DATA_TOPIC].local)),
            flush=True,
        )

    def _status_locked(self):
        ds = self.sessions[DATA_TOPIC]
        ss = self.sessions[SETTINGS_TOPIC]
        return {
            "console_connected": self.console_connected,
            "link_ready": self.link_ready,
            "urgent_c_ready": self.urgent_c_ready,
            "urgent_d_ready": self.urgent_d_ready,
            "blt_mapped": self.blt_mapped,
            "ids_data_active": self.ids_data_active,
            "peer_disconnected": self.peer_disconnected,
            "pass": self.pass_num,
            "session_state": ds.state,
            "peer_seen": ds.peer is not None,
            "settings_session_state": ss.state,
            "section_synced": self.section_synced,
        }

    def send_ctl(self, line):
        with self.ctl_write_lock:
            sock = self.ctl_sock
            if sock is None:
                return False
            try:
                sock.sendall((line + "\n").encode("utf-8"))
                return True
            except OSError:
                return False

    def send_app(self, topic, type_, payload_bytes):
        cls = topic_class(topic)
        payload_hex = payload_bytes.hex()
        ok = self.send_ctl(
            "cmd=app service=%s type=%d hex=%s class=%s"
            % (topic, type_, payload_hex, cls)
        )
        self.log_event(
            "tx",
            topic=topic,
            type=type_,
            cls=cls,
            size=len(payload_bytes),
            ok=ok,
        )
        return ok, cls

    def _handle_ctl_line(self, line):
        parts = parse_kv(line)
        ev = parts.get("ev", "")
        if not ev:
            return

        if ev == "status":
            with self.cv:
                new_pass = int(parts.get("pass", str(self.pass_num)) or 0)
                if new_pass and self.pass_num and new_pass != self.pass_num:
                    self.pass_num = new_pass
                    self._reset_sessions_locked("pass_change")
                elif new_pass:
                    self.pass_num = new_pass
                self.link_ready = parts.get("link_ready", "0") == "1"
                self.urgent_c_ready = parts.get("urgent_c_ready", "0") == "1"
                self.urgent_d_ready = parts.get("urgent_d_ready", "0") == "1"
                self.blt_mapped = parts.get("blt_mapped", "0") == "1"
                self.ids_data_active = int(parts.get("ids_data_active", "0") or 0)
                self.peer_disconnected = parts.get("peer_disconnected", "0") == "1"
                self.cv.notify_all()
            return

        if ev == "link_ready":
            with self.cv:
                self.pass_num = int(parts.get("pass", str(self.pass_num + 1)) or 1)
                self.link_ready = True
                self.urgent_c_ready = False
                self.urgent_d_ready = False
                self.blt_mapped = False
                self.peer_disconnected = False
                self._reset_sessions_locked("link_ready")
                self.cv.notify_all()
            self.log_event("link_ready", pass_num=self.pass_num)
            self.send_ctl("cmd=status")
            return

        if ev == "link_down":
            why = parts.get("why", "unknown")
            with self.cv:
                self.link_ready = False
                self.urgent_c_ready = False
                self.urgent_d_ready = False
                self.blt_mapped = False
                self.peer_disconnected = why == "peer_disconnected"
                self._reset_sessions_locked("link_down:" + why)
                if self.active_probe is not None:
                    self.active_probe["link_down"] = why
                self.cv.notify_all()
            self.log_event("link_down", pass_num=self.pass_num, why=why)
            return

        if ev == "lane_ready":
            cls = parts.get("class", "")
            with self.cv:
                if cls == "c":
                    self.urgent_c_ready = True
                elif cls == "d":
                    self.urgent_d_ready = True
                self.cv.notify_all()
            self.log_event(
                "lane_ready",
                cls=cls,
                flow=parts.get("flow"),
                service=parts.get("service"),
            )
            return

        if ev == "service_map":
            svc = parts.get("service", "")
            self.log_event(
                "service_map",
                service=svc,
                stream=parts.get("stream"),
                flow=parts.get("flow"),
            )
            if "bulletindistributor" in svc:
                with self.cv:
                    self.blt_mapped = True
                    self.cv.notify_all()
            return

        if ev == "app_tx":
            svc = parts.get("service", "")
            seq = int(parts.get("seq", "-1") or -1)
            type_ = int(parts.get("type", "0") or 0)
            cls = parts.get("class", "")
            self.log_event("app_tx", service=svc, type=type_, cls=cls, seq=seq)
            with self.cv:
                p = self.active_probe
                if p is not None and svc in (DATA_TOPIC, SETTINGS_TOPIC):
                    p["tx_seqs"].add(seq)
                    if svc == DATA_TOPIC and type_ == TYPE_ADD_BULLETIN:
                        p["bulletin_seq"] = seq
                    self.cv.notify_all()
            return

        if ev == "app_ack":
            seq = int(parts.get("seq", "-1") or -1)
            cls = parts.get("class", "")
            with self.cv:
                p = self.active_probe
                if p is not None and (seq == p.get("bulletin_seq") or seq in p["tx_seqs"]):
                    p["ids_acked"] = True
                    p["acked_seqs"].append(seq)
                    self.cv.notify_all()
            self.log_event("app_ack", seq=seq, cls=cls, flow=parts.get("flow"))
            return

        if ev == "err":
            self.log_event("err", line=line)
            if parts.get("cmd") == "app" and parts.get("why") == "no_lane":
                with self.cv:
                    if self.active_probe is not None:
                        self.active_probe["no_lane"] = parts.get("class", "?")
                    self.cv.notify_all()
            return

        if ev == "app_rx":
            topic = parts.get("service", "")
            if topic not in (DATA_TOPIC, SETTINGS_TOPIC):
                return
            type_ = int(parts.get("type", "0") or 0)
            resp = parts.get("response", "0") == "1"
            cls = parts.get("class", "")
            hex_ = parts.get("hex", "")
            raw = bytes.fromhex(hex_) if hex_ else b""

            entry = {
                "ts": round(time.time(), 3),
                "topic": "data" if topic == DATA_TOPIC else "settings",
                "type": type_,
                "response": resp,
                "class": cls,
                "size": len(raw),
            }
            out_ack = None
            decoded_t9 = None

            with self.cv:
                sess = self.sessions[topic]
                try:
                    out_ack, core, tr, ack = sess.receive(type_, resp, raw)
                    entry["trailer"] = {
                        "seq": tr["seq"],
                        "flag": tr["flag"],
                        "state": tr["state"],
                        "sess": fp(tr["session"]),
                    }
                    entry["session_state"] = sess.state
                except ValueError as e:
                    core = raw
                    ack = None
                    entry["trailer_error"] = str(e)

                if ack is not None:
                    entry["ack"] = {
                        "assertion": ack["assertion"],
                        "session": fp(ack["session"]),
                        "state": ack["state"],
                    }
                elif type_ == TYPE_DID_PLAY and topic == DATA_TOPIC:
                    try:
                        decoded_t9 = did_play_decode(core)
                        entry["did_play"] = decoded_t9
                    except Exception as e:
                        entry["decode_error"] = str(e)
                elif type_ == TYPE_SET_SECTION_INFO and topic == SETTINGS_TOPIC:
                    entry["settings_resp_len"] = len(core)
                elif type_ == TYPE_PAIRED_DEVICE_READY and topic == DATA_TOPIC:
                    entry["paired_ready"] = True

                p = self.active_probe
                if p is not None:
                    p["rx"].append(entry)
                    if topic == DATA_TOPIC and ack is not None:
                        p["data_ack_seen"] = True
                    if topic == SETTINGS_TOPIC and type_ in (
                        TYPE_SET_SECTION_INFO,
                        TYPE_ACK_INITIAL_SEQUENCE,
                    ):
                        p["settings_ack_seen"] = True
                    if decoded_t9 is not None and p.get("bulletin_sent"):
                        tok = decoded_t9.get("reply_token")
                        pub = decoded_t9.get("publisher_match_id")
                        bid = p.get("bulletin_id")
                        if (
                            tok == bid
                            or pub == bid
                            or (not tok and not pub)
                        ):
                            p["type9"] = decoded_t9
                    self.cv.notify_all()

                ack_payload = sess.wrap(out_ack) if out_ack is not None else None

            self.log_event("rx", **entry)
            print(
                "[rx:%s] type=%d resp=%d size=%d state=%s%s"
                % (
                    entry["topic"],
                    type_,
                    1 if resp else 0,
                    len(raw),
                    entry.get("session_state", "?"),
                    (" did_play=%s" % decoded_t9["did_play"]) if decoded_t9 else "",
                ),
                flush=True,
            )
            if ack_payload is not None:
                self.send_app(topic, TYPE_ACK_INITIAL_SEQUENCE, ack_payload)

    def _console_loop(self):
        buf = b""
        while not self.stop:
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                sock.connect(self.ctl_socket)
                sock.settimeout(0.5)
            except OSError:
                sock.close()
                time.sleep(0.5)
                continue

            with self.ctl_write_lock:
                self.ctl_sock = sock
            with self.cv:
                self.console_connected = True
                self.cv.notify_all()
            print("[daemon] connected to %s" % self.ctl_socket, flush=True)
            self.log_event("console_connected", socket=self.ctl_socket)
            self.send_ctl("cmd=status")
            buf = b""

            while not self.stop:
                try:
                    chunk = sock.recv(65536)
                except socket.timeout:
                    continue
                except OSError:
                    break
                if not chunk:
                    break
                buf += chunk
                while b"\n" in buf:
                    raw_line, buf = buf.split(b"\n", 1)
                    self._handle_ctl_line(raw_line.decode("utf-8", "replace").strip())

            with self.ctl_write_lock:
                self.ctl_sock = None
            try:
                sock.close()
            except OSError:
                pass
            with self.cv:
                self.console_connected = False
                self.link_ready = False
                self.urgent_c_ready = False
                self.urgent_d_ready = False
                self.blt_mapped = False
                if self.active_probe is not None:
                    self.active_probe["link_down"] = "console_closed"
                self.cv.notify_all()
            print("[daemon] console disconnected; reconnecting...", flush=True)
            self.log_event("console_disconnected")
            time.sleep(0.5)

    def _wait_ready(self, req):
        timeout = float(req.get("timeout", 60.0))
        req_d = bool(req.get("require_d", False))
        req_blt = bool(req.get("require_blt_mapped", False))
        deadline = time.time() + timeout
        with self.cv:
            while not self.stop:
                ready = (
                    self.console_connected
                    and self.link_ready
                    and self.urgent_c_ready
                    and (not req_d or self.urgent_d_ready)
                    and (not req_blt or self.blt_mapped)
                )
                if ready:
                    res = self._status_locked()
                    res["ok"] = True
                    return res
                left = deadline - time.time()
                if left <= 0:
                    res = self._status_locked()
                    res["ok"] = False
                    res["verdict"] = "timeout"
                    return res
                self.cv.wait(timeout=min(left, 0.5))
        return {"ok": False, "verdict": "stopped"}

    def _run_probe(self, req):
        with self.probe_lock:
            t0 = time.time()
            section = req.get("section", "com.apple.MobileSMS")
            display = req.get("display", "Messages")
            title = req.get("title", "Test")
            body = req.get("body", "Hello from awactiwow")
            subtitle = req.get("subtitle")
            update_type = int(req.get("update_type", 0))
            sirens = bool(req.get("sirens", True))
            sync_section = bool(req.get("sync_section", False))
            section_naked = bool(req.get("section_naked", False))
            watch_section_id = req.get("watch_section_id")
            phone_mirrored = bool(req.get("phone_mirrored", False))
            section_extra = req.get("section_extra") or {}
            send_ready = bool(req.get("send_ready", True))
            wait_settled = bool(req.get("wait_settled", False))
            priority_flags = bool(req.get("priority_flags", False))
            timeout = float(req.get("timeout", 15.0))

            with self.cv:
                st = self._status_locked()
                if not self.console_connected:
                    return {"ok": False, "verdict": "console_disconnected", **st}
                if not (self.link_ready and self.urgent_c_ready):
                    return {"ok": False, "verdict": "link_not_ready", **st}
                if sync_section and not self.urgent_d_ready:
                    return {"ok": False, "verdict": "urgent_d_not_ready", **st}

                bid = str(uuid.uuid4())
                probe = {
                    "bulletin_id": bid,
                    "bulletin_sent": False,
                    "bulletin_seq": None,
                    "tx_seqs": set(),
                    "acked_seqs": [],
                    "ids_acked": False,
                    "data_ack_seen": False,
                    "settings_ack_seen": False,
                    "type9": None,
                    "link_down": None,
                    "no_lane": None,
                    "rx": [],
                }
                self.active_probe = probe

            try:
                # 1. Optional HandlePairedDeviceReady (type=17) & session settle
                if send_ready or wait_settled:
                    with self.cv:
                        ready_payload = self.sessions[DATA_TOPIC].wrap(b"")
                    self.send_app(DATA_TOPIC, TYPE_PAIRED_DEVICE_READY, ready_payload)
                    wait_until = time.time() + (4.0 if wait_settled else 1.5)
                    with self.cv:
                        while time.time() < wait_until and not self.stop:
                            if probe["link_down"] or probe["no_lane"]:
                                break
                            if wait_settled and self.sessions[DATA_TOPIC].state != 1:
                                break
                            if not wait_settled and (probe["data_ack_seen"] or probe["ids_acked"]):
                                break
                            self.cv.wait(timeout=min(wait_until - time.time(), 0.25))

                    # Advance state 2 -> 0 when wait_settled=True
                    if wait_settled and not probe["link_down"] and not probe["no_lane"]:
                        with self.cv:
                            need_step2 = self.sessions[DATA_TOPIC].state == 2
                            p2 = self.sessions[DATA_TOPIC].wrap(b"") if need_step2 else None
                        if p2 is not None:
                            self.send_app(DATA_TOPIC, TYPE_PAIRED_DEVICE_READY, p2)
                            wait_until = time.time() + 4.0
                            with self.cv:
                                while time.time() < wait_until and not self.stop:
                                    if (
                                        probe["link_down"]
                                        or probe["no_lane"]
                                        or self.sessions[DATA_TOPIC].state == 0
                                    ):
                                        break
                                    self.cv.wait(timeout=min(wait_until - time.time(), 0.25))

                # 2. Optional SetSectionInfo (type=13, strict class=d)
                if sync_section and not probe["link_down"] and not probe["no_lane"]:
                    req_core = section_info_encode(
                        section,
                        display,
                        watch_section_id=watch_section_id,
                        phone_mirrored=phone_mirrored,
                        extra=section_extra,
                    )
                    with self.cv:
                        sec_payload = (
                            req_core
                            if section_naked
                            else self.sessions[SETTINGS_TOPIC].wrap(req_core)
                        )
                    self.send_app(SETTINGS_TOPIC, TYPE_SET_SECTION_INFO, sec_payload)
                    wait_until = time.time() + 1.5
                    with self.cv:
                        self.section_synced = True
                        while time.time() < wait_until and not self.stop:
                            if (
                                probe["link_down"]
                                or probe["no_lane"]
                                or probe["settings_ack_seen"]
                            ):
                                break
                            self.cv.wait(timeout=min(wait_until - time.time(), 0.25))

                # 3. Fresh AddBulletinRequest (type=1, strict class=c)
                if not probe["link_down"] and not probe["no_lane"]:
                    ts_ms = int(time.time() * 1000)
                    core = add_bulletin_request_encode(
                        update_type=update_type,
                        sirens=sirens,
                        bulletin_id=bid,
                        section_id=section,
                        section_display=display,
                        title=title,
                        subtitle=subtitle,
                        message_title=body,
                        pub_id=bid,
                        record_id=bid,
                        includes_sound=True,
                        sound_alert_type=2,
                        ts_ms=ts_ms,
                        reply_token=bid,
                        universal_section=section,
                        priority_flags=priority_flags,
                    )
                    with self.cv:
                        blt_payload = self.sessions[DATA_TOPIC].wrap(core)
                        probe["bulletin_sent"] = True
                    self.send_app(DATA_TOPIC, TYPE_ADD_BULLETIN, blt_payload)

                    deadline = time.time() + timeout
                    with self.cv:
                        while time.time() < deadline and not self.stop:
                            if (
                                probe["type9"] is not None
                                or probe["link_down"]
                                or probe["no_lane"]
                            ):
                                break
                            self.cv.wait(timeout=min(deadline - time.time(), 0.25))

                with self.cv:
                    elapsed = round(time.time() - t0, 3)
                    t9 = probe["type9"]
                    if probe["no_lane"]:
                        verdict = "no_lane"
                        ok = False
                    elif probe["link_down"]:
                        verdict = "link_down"
                        ok = False
                    elif t9 is not None:
                        verdict = "did_play_yes" if t9.get("did_play") else "did_play_no"
                        ok = True
                    elif probe["data_ack_seen"] or probe["ids_acked"]:
                        verdict = "ack_only"
                        ok = True
                    else:
                        verdict = "no_reply"
                        ok = True

                    result = {
                        "ok": ok,
                        "verdict": verdict,
                        "elapsed_s": elapsed,
                        "bulletin_id": bid,
                        "section": section,
                        "update_type": update_type,
                        "sirens": sirens,
                        "did_play": t9.get("did_play") if t9 else None,
                        "ids_acked": probe["ids_acked"],
                        "session_state": self.sessions[DATA_TOPIC].state,
                        "pass": self.pass_num,
                        "type9": t9,
                        "rx": probe["rx"],
                    }
                    if probe["link_down"]:
                        result["why"] = probe["link_down"]
                    if probe["no_lane"]:
                        result["class"] = probe["no_lane"]
                    self.log_event("probe_verdict", **result)
                    return result
            finally:
                with self.cv:
                    self.active_probe = None

    def _handle_rpc(self, conn):
        try:
            conn.settimeout(5.0)
            data = b""
            while b"\n" not in data and len(data) < 65536:
                chunk = conn.recv(4096)
                if not chunk:
                    break
                data += chunk
            if not data:
                return
            req = json.loads(data.split(b"\n", 1)[0].decode("utf-8"))
            cmd = req.get("cmd", "")
            if cmd == "status":
                with self.cv:
                    resp = {"ok": True, **self._status_locked()}
            elif cmd == "wait_ready":
                resp = self._wait_ready(req)
            elif cmd == "probe":
                resp = self._run_probe(req)
            elif cmd == "quit":
                self.send_ctl("cmd=quit")
                self.stop = True
                with self.cv:
                    self.cv.notify_all()
                resp = {"ok": True, "verdict": "quitting"}
            else:
                resp = {"ok": False, "verdict": "unknown_cmd", "cmd": cmd}
            conn.sendall((json.dumps(resp, ensure_ascii=False) + "\n").encode("utf-8"))
        except Exception as e:
            try:
                err = {"ok": False, "verdict": "rpc_error", "error": str(e)}
                conn.sendall((json.dumps(err) + "\n").encode("utf-8"))
            except OSError:
                pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def serve(self):
        if os.path.lexists(self.daemon_socket):
            existing = os.lstat(self.daemon_socket)
            if not stat.S_ISSOCK(existing.st_mode) or existing.st_uid != os.getuid():
                raise RuntimeError("refusing to replace a non-owned socket path")
            os.unlink(self.daemon_socket)
        os.makedirs(os.path.dirname(self.daemon_socket) or ".", mode=0o700, exist_ok=True)
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(self.daemon_socket)
        os.chmod(self.daemon_socket, 0o600)
        srv.listen(8)
        srv.settimeout(0.5)

        ctl_thread = threading.Thread(target=self._console_loop, daemon=True)
        ctl_thread.start()
        print(
            "[daemon] listening on %s (ctl=%s events=%s)"
            % (self.daemon_socket, self.ctl_socket, self.events_log),
            flush=True,
        )
        try:
            while not self.stop:
                try:
                    conn, _ = srv.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                threading.Thread(
                    target=self._handle_rpc, args=(conn,), daemon=True
                ).start()
        finally:
            self.stop = True
            with self.cv:
                self.cv.notify_all()
            srv.close()
            if os.path.exists(self.daemon_socket):
                try:
                    os.unlink(self.daemon_socket)
                except OSError:
                    pass
            ctl_thread.join(timeout=2.0)


def rpc_call(daemon_socket, payload, timeout=90.0):
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect(daemon_socket)
        sock.sendall((json.dumps(payload, ensure_ascii=False) + "\n").encode("utf-8"))
        buf = b""
        while b"\n" not in buf:
            chunk = sock.recv(65536)
            if not chunk:
                break
            buf += chunk
        if not buf:
            raise RuntimeError("empty reply from bulletin daemon")
        return json.loads(buf.split(b"\n", 1)[0].decode("utf-8"))
    finally:
        sock.close()


# ---------------- self-test suite ----------------
def selftest():
    # 1. Byte-exact trailer / ACK golden vectors from live capture
    m1 = base64.b64decode(
        "QVdCSQEAK2NvbS5hcHBsZS5wcml2YXRlLmFsbG95LmJ1bGxldGluZGlzdHJpYnV0b3IAAAAQAAAAABoIAhABGhDf7saWBZhDxZYS5f06e4q/IAEYAA=="
    )
    m2 = base64.b64decode(
        "QVdCSQEAK2NvbS5hcHBsZS5wcml2YXRlLmFsbG95LmJ1bGxldGluZGlzdHJpYnV0b3IAAAAMAAAAAC4SELHDbBl850fIrc7dcvi22jwYAQgDEAEaEN/uxpYFmEPFlhLl/Tp7ir8gARgA"
    )

    def bodyof(m):
        tl = struct.unpack(">H", m[5:7])[0]
        off = 7 + tl
        type_ = struct.unpack(">I", m[off:off + 4])[0]
        resp = m[off + 4]
        plen = struct.unpack(">I", m[off + 5:off + 9])[0]
        payload = m[off + 9:off + 9 + plen]
        assert len(payload) == plen
        return type_, resp, payload

    t1, _, p1 = bodyof(m1)
    t2, _, p2 = bodyof(m2)
    assert (t1, len(p1)) == (16, 26)
    assert (t2, len(p2)) == (12, 46)
    mb1, tr1 = split_trailer(p1)
    assert mb1 == b"" and (tr1["seq"], tr1["flag"], tr1["state"]) == (2, True, 1)
    assert pack_with_trailer(b"", tr1["session"], 2, True, 1) == p1
    mb2, tr2 = split_trailer(p2)
    ack2 = ack_decode(mb2)
    assert (tr2["seq"], tr2["flag"], tr2["state"]) == (3, True, 1)
    assert ack2["state"] == 1 and ack2["session"] is not None
    assert pack_with_trailer(ack_encode(None, ack2["session"], 1), tr2["session"], 3, True, 1) == p2
    print("[1/5] golden m1/m2 trailer + ack byte-exact: OK")

    # 2. AddBulletin defaults: updateType=0, sirens=1, publicationDate f18, replyToken f43, priority flags
    ts = 1764170000000
    core = add_bulletin_request_encode(
        bulletin_id="bid-42",
        section_id="com.apple.MobileSMS",
        section_display="Messages",
        title="Test",
        subtitle=None,
        message_title="Hello",
        pub_id="bid-42",
        record_id="bid-42",
        includes_sound=True,
        sound_alert_type=2,
        ts_ms=ts,
        priority_flags=True,
    )
    top = {f: v for f, _, v, _, _ in pb_iter(core)}
    assert top[2] == 1, "default shouldPlayLightsAndSirens must be 1"
    assert top[4] == 0, "default updateType must be 0 (Add)"
    blt = {f: v for f, _, v, _, _ in pb_iter(top[1])}
    assert abs(struct.unpack("<d", blt[18])[0] - ts / 1000.0) < 1e-6, "f18 publicationDate missing"
    assert blt[43] == b"bid-42", "f43 replyToken missing"
    assert blt[49] == 1 and blt[50] == 1 and blt[56] == 2, "priority flags missing"
    assert topic_class(DATA_TOPIC) == "c" and topic_class(SETTINGS_TOPIC) == "d"

    # Explicit UTF-8 / Cyrillic round-trip test
    utf8_core = add_bulletin_request_encode(
        bulletin_id="bid-utf8",
        section_id="com.apple.MobileSMS",
        section_display="Messages",
        title="Тест",
        subtitle=None,
        message_title="Привет",
        pub_id="bid-utf8",
        record_id="bid-utf8",
        includes_sound=True,
        sound_alert_type=2,
        ts_ms=ts,
    )
    utf8_top = {f: v for f, _, v, _, _ in pb_iter(utf8_core)}
    utf8_blt = {f: v for f, _, v, _, _ in pb_iter(utf8_top[1])}
    assert bytes(utf8_blt[4]).decode("utf-8") == "Тест", "UTF-8 title round-trip failed"
    assert bytes(utf8_blt[6]).decode("utf-8") == "Привет", "UTF-8 body round-trip failed"
    print("[2/5] AddBulletin defaults (sirens=1, updateType=0, f18, f43, f49/50/56, UTF-8) + strict routing: OK")

    # 3. type=9 DidPlayLightsAndSirens decoder (golden hex vector from java-sender-spec.md)
    vec9 = bytes.fromhex("080112055055422d411a08636f6d2e6368617421000000000000f03f2a05544f4b2d41")
    d9 = did_play_decode(vec9)
    assert d9["did_play"] is True
    assert d9["publisher_match_id"] == "PUB-A"
    assert d9["section_id"] == "com.chat"
    assert d9["date"] == 1.0
    assert d9["reply_token"] == "TOK-A"
    print("[3/5] type=9 did_play_decode golden vector: OK")

    # 4. SetSectionInfo encoder (P2 watchSectionID & P3 phone_mirrored)
    sec_req = section_info_encode(
        "com.awactiwow.test", "Awactiwow", watch_section_id="com.watch.x", phone_mirrored=True
    )
    si_fields = {f: v for f, _, v, _, _ in pb_iter(dict((f, v) for f, _, v, _, _ in pb_iter(sec_req))[1])}
    assert si_fields[1] == b"com.awactiwow.test" and si_fields[13] == 1 and si_fields[24] == 1
    assert si_fields[28] == 2 and si_fields[29] == 2 and si_fields[33] == b"com.watch.x"
    print("[4/5] SetSectionInfo encoder (P2/P3 fields): OK")

    # 5. Full mock UNIX-socket E2E test
    tmp = tempfile.mkdtemp(prefix="aw-blt-test-")
    try:
        ctl_path = os.path.join(tmp, "ctl.sock")
        daemon_path = os.path.join(tmp, "blt.sock")
        events_path = os.path.join(tmp, "events.jsonl")
        seen_tx = []
        watch_sess = Session()
        srv_ready = threading.Event()
        srv_stop = threading.Event()

        def mock_console():
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.bind(ctl_path)
            s.listen(2)
            s.settimeout(0.5)
            srv_ready.set()
            conn = None
            while not srv_stop.is_set() and conn is None:
                try:
                    conn, _ = s.accept()
                except socket.timeout:
                    continue
            if conn is None:
                s.close()
                return
            conn.settimeout(0.2)
            buf = b""
            seq_counter = 10
            # Emit initial pass=1 link_ready + lanes
            conn.sendall(b"ev=link_ready pass=1\n")
            conn.sendall(b"ev=lane_ready class=c flow=50100 service=UTunDelivery-Default-Urgent-C\n")
            conn.sendall(b"ev=lane_ready class=d flow=50101 service=UTunDelivery-Default-Urgent-D\n")
            conn.sendall(b"ev=service_map flow=50100 stream=10 service=com.apple.private.alloy.bulletindistributor\n")

            while not srv_stop.is_set():
                try:
                    chunk = conn.recv(65536)
                except socket.timeout:
                    continue
                except OSError:
                    break
                if not chunk:
                    break
                buf += chunk
                while b"\n" in buf:
                    line, buf = buf.split(b"\n", 1)
                    parts = parse_kv(line.decode("utf-8"))
                    cmd = parts.get("cmd")
                    if cmd == "status":
                        conn.sendall(
                            b"ev=status persistent=1 pass=1 link_ready=1 urgent_c_ready=1 "
                            b"urgent_d_ready=1 blt_mapped=1 ids_data_active=4 peer_disconnected=0\n"
                        )
                    elif cmd == "app":
                        svc = parts["service"]
                        ty = int(parts["type"])
                        cls = parts["class"]
                        raw = bytes.fromhex(parts["hex"])
                        seen_tx.append((svc, ty, cls))
                        seq_counter += 1
                        conn.sendall(
                            ("ev=app_tx service=%s type=%d class=%s seq=%d\n" % (svc, ty, cls, seq_counter)).encode()
                        )
                        conn.sendall(
                            ("ev=app_ack flow=50100 seq=%d class=%s\n" % (seq_counter, cls)).encode()
                        )
                        if svc == DATA_TOPIC and ty == TYPE_ADD_BULLETIN:
                            core_bytes, tr = split_trailer(raw)
                            top_pb = dict((f, v) for f, _, v, _, _ in pb_iter(core_bytes))
                            blt_pb = dict((f, v) for f, _, v, _, _ in pb_iter(top_pb[1]))
                            tok = blt_pb[43].decode("utf-8")
                            # Watch replies with type=12 ACK and type=9 didPlay=1
                            ack_b = watch_sess.wrap(ack_encode(None, tr["session"], tr["state"]))
                            conn.sendall(
                                ("ev=app_rx flow=50100 kind=proto service=%s type=12 response=0 class=c seq=90 flags=0 size=%d hex=%s\n"
                                 % (DATA_TOPIC, len(ack_b), ack_b.hex())).encode()
                            )
                            t9_core = (
                                f_varint(1, 1)
                                + f_str(2, tok)
                                + f_str(3, "com.apple.MobileSMS")
                                + f_double(4, time.time())
                                + f_str(5, tok)
                            )
                            t9_b = watch_sess.wrap(t9_core)
                            conn.sendall(
                                ("ev=app_rx flow=50100 kind=proto service=%s type=9 response=0 class=c seq=91 flags=0 size=%d hex=%s\n"
                                 % (DATA_TOPIC, len(t9_b), t9_b.hex())).encode()
                            )
                        elif svc == SETTINGS_TOPIC and ty == TYPE_SET_SECTION_INFO:
                            _, tr = split_trailer(raw)
                            s_resp = watch_sess.wrap(b"")
                            conn.sendall(
                                ("ev=app_rx flow=50101 kind=proto service=%s type=13 response=1 class=d seq=92 flags=0 size=%d hex=%s\n"
                                 % (SETTINGS_TOPIC, len(s_resp), s_resp.hex())).encode()
                            )
                    elif cmd == "quit":
                        try:
                            conn.sendall(b"ev=quit_ack\n")
                        except OSError:
                            pass
                        srv_stop.set()
                        break
            conn.close()
            s.close()

        ct = threading.Thread(target=mock_console, daemon=True)
        ct.start()
        assert srv_ready.wait(2.0)

        daemon = BulletinDaemon(ctl_path, daemon_path, events_path)
        dt = threading.Thread(target=daemon.serve, daemon=True)
        dt.start()
        for _ in range(40):
            if os.path.exists(daemon_path):
                break
            time.sleep(0.05)

        wr = rpc_call(daemon_path, {"cmd": "wait_ready", "timeout": 3.0, "require_d": True})
        assert wr["ok"] and wr["link_ready"] and wr["urgent_c_ready"] and wr["blt_mapped"], wr

        res = rpc_call(daemon_path, {"cmd": "probe", "sync_section": True, "timeout": 5.0})
        assert res["ok"] and res["verdict"] == "did_play_yes" and res["did_play"] is True, res
        assert res["elapsed_s"] < 3.0, "probe should wake immediately on type=9: %s" % res
        assert res["ids_acked"] is True, res
        # Verify strict IDS class routing on every TX!
        for svc, _, cls in seen_tx:
            expected_cls = "c" if svc == DATA_TOPIC else "d"
            assert cls == expected_cls, "strict routing violation: %s on class=%s" % (svc, cls)

        # Verify ev=link_down resets session and fails fast on subsequent probe
        old_fp = fp(daemon.sessions[DATA_TOPIC].local)
        daemon._handle_ctl_line("ev=link_down pass=1 why=peer_disconnected")
        assert fp(daemon.sessions[DATA_TOPIC].local) != old_fp
        fast_fail = rpc_call(daemon_path, {"cmd": "probe", "timeout": 5.0})
        assert not fast_fail["ok"] and fast_fail["verdict"] == "link_not_ready", fast_fail

        q = rpc_call(daemon_path, {"cmd": "quit"})
        assert q["ok"], q
        srv_stop.set()
        dt.join(timeout=3.0)
        ct.join(timeout=3.0)
        assert os.path.exists(events_path) and os.path.getsize(events_path) > 0
        print("[5/5] mock UNIX-socket E2E (wait_ready, strict c/d, instant type=9, link_down reset, fast-fail): OK")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    print("SELFTEST PASS")


def main():
    ap = argparse.ArgumentParser(description="awactiwow Bulletin Distributor daemon & CLI")
    sub = ap.add_subparsers(dest="cmd", required=True)

    sub.add_parser("selftest", help="run offline protobuf + mock-socket E2E self-tests")

    p_d = sub.add_parser("daemon", help="run persistent bulletin daemon")
    p_d.add_argument("--ctl-socket", default=CTL_SOCKET)
    p_d.add_argument("--socket", default=DAEMON_SOCKET)
    p_d.add_argument("--events", default=EVENTS_LOG)

    p_st = sub.add_parser("status", help="query live daemon & link status")
    p_st.add_argument("--socket", default=DAEMON_SOCKET)

    p_wr = sub.add_parser("wait-ready", help="block until link_ready and Urgent-C lane are up")
    p_wr.add_argument("--socket", default=DAEMON_SOCKET)
    p_wr.add_argument("--timeout", type=float, default=60.0)
    p_wr.add_argument("--require-d", action="store_true")
    p_wr.add_argument("--require-blt-mapped", action="store_true")

    p_pr = sub.add_parser("probe", help="send one bulletin probe and wait for type=9 verdict")
    p_pr.add_argument("--socket", default=DAEMON_SOCKET)
    p_pr.add_argument("--section", default="com.apple.MobileSMS")
    p_pr.add_argument("--display", default="Messages")
    p_pr.add_argument("--title", default="Test")
    p_pr.add_argument("--subtitle", default=None)
    p_pr.add_argument("--body", default="Hello from awactiwow")
    p_pr.add_argument("--update-type", type=int, default=0)
    p_pr.add_argument("--sirens", dest="sirens", action="store_true", default=True)
    p_pr.add_argument("--no-sirens", dest="sirens", action="store_false")
    p_pr.add_argument("--sync-section", action="store_true")
    p_pr.add_argument("--section-naked", action="store_true")
    p_pr.add_argument("--watch-section-id", default=None)
    p_pr.add_argument("--phone-mirrored", action="store_true")
    p_pr.add_argument("--section-extra", default="", help="comma-separated field=val overrides")
    p_pr.add_argument("--no-ready", action="store_true", help="skip type=17 HandlePairedDeviceReady")
    p_pr.add_argument("--wait-settled", action="store_true", help="settle session state 1->2->0 first")
    p_pr.add_argument("--priority-flags", action="store_true", help="set f49=1, f50=1, f56=2")
    p_pr.add_argument("--timeout", type=float, default=15.0)

    p_q = sub.add_parser("quit", help="cleanly stop daemon and console")
    p_q.add_argument("--socket", default=DAEMON_SOCKET)

    args = ap.parse_args()

    if args.cmd == "selftest":
        selftest()
        return

    if args.cmd == "daemon":
        daemon = BulletinDaemon(args.ctl_socket, args.socket, args.events)

        def _sig(_signum, _frame):
            daemon.stop = True

        signal.signal(signal.SIGTERM, _sig)
        signal.signal(signal.SIGINT, _sig)
        daemon.serve()
        return

    if args.cmd == "status":
        res = rpc_call(args.socket, {"cmd": "status"}, timeout=10.0)
    elif args.cmd == "wait-ready":
        res = rpc_call(
            args.socket,
            {
                "cmd": "wait_ready",
                "timeout": args.timeout,
                "require_d": args.require_d,
                "require_blt_mapped": args.require_blt_mapped,
            },
            timeout=args.timeout + 10.0,
        )
    elif args.cmd == "probe":
        extra = {}
        if args.section_extra:
            for item in args.section_extra.split(","):
                if "=" in item:
                    k, v = item.split("=", 1)
                    extra[k.strip()] = v.strip()
        res = rpc_call(
            args.socket,
            {
                "cmd": "probe",
                "section": args.section,
                "display": args.display,
                "title": args.title,
                "subtitle": args.subtitle,
                "body": args.body,
                "update_type": args.update_type,
                "sirens": args.sirens,
                "sync_section": args.sync_section,
                "section_naked": args.section_naked,
                "watch_section_id": args.watch_section_id,
                "phone_mirrored": args.phone_mirrored,
                "section_extra": extra,
                "send_ready": not args.no_ready,
                "wait_settled": args.wait_settled,
                "priority_flags": args.priority_flags,
                "timeout": args.timeout,
            },
            timeout=args.timeout + 20.0,
        )
    elif args.cmd == "quit":
        res = rpc_call(args.socket, {"cmd": "quit"}, timeout=10.0)
    else:
        raise SystemExit(2)

    print(json.dumps(res, ensure_ascii=False))
    sys.exit(0 if res.get("ok") else 1)


if __name__ == "__main__":
    main()
