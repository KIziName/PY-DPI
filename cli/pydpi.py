import argparse
import copy
import ctypes
import functools
import heapq
import ipaddress
import os
import queue
import random
import signal
import struct
import sys
import threading
import time
import traceback
from dataclasses import dataclass, replace

# Проверка версии Python
if sys.version_info < (3, 10):
    print("КРИТИЧЕСКАЯ ОШИБКА: Для работы PY-DPI требуется Python 3.10 или выше!", file=sys.stderr)
    sys.exit(1) # Мгновенный выход

if sys.version_info < (3, 11):
    print(
        f"!! PY-DPI: рекомендуется Python 3.11+ "
        f"(текущая {sys.version_info.major}.{sys.version_info.minor}). "
        f"Продолжаю работу.",
        file=sys.stderr,
    )

if sys.platform == "win32":
    try:
        sys.stdout.reconfigure(encoding='utf-8')
        sys.stderr.reconfigure(encoding='utf-8')
    except Exception:
        pass

try:
    import pydivert
except ImportError:
    pydivert = None


APP_TITLE = "PY-DPI"
APP_VERSION = "V1.5.6-CLI"
PORT_HTTP = 80
PORT_HTTPS = 443

# Методы HTTP для парсинга
HTTP_METHODS = (
    b"GET", b"POST", b"HEAD", b"PUT", b"DELETE",
    b"OPTIONS", b"PATCH", b"CONNECT", b"TRACE", b"PRI",
)
_HTTP_METHOD_MAX_LEN = max(len(m) for m in HTTP_METHODS)
HTTP_HEADER_MAX_SCAN = 8192

# Константы TLS/SSL
TLS_CONTENT_HANDSHAKE = 0x16
TLS_HANDSHAKE_CLIENT_HELLO = 0x01
TLS_SNI_EXT_TYPE = 0x0000
TLS_ECH_EXT_TYPE = 0xfe0d  # Encrypted Client Hello
TLS_RECORD_HEADER_LEN = 5
TLS_HANDSHAKE_HEADER_LEN = 4
TLS_CLIENT_HELLO_VERSION_LEN = 2
TLS_CLIENT_HELLO_RANDOM_LEN = 32
TLS_EXT_HEADER_LEN = 4
TLS_MIN_CLIENTHELLO_LEN = 43

# Константы для порчи контрольной суммы (фейк)
BADSUM_XOR_MIN = 0x0002
BADSUM_XOR_MAX = 0xFFFE
BADSUM_FALLBACK = 0x8000

# Интервал вывода статистики в CLI 
STATS_REPORT_INTERVAL_S = 3600.0

_U16 = struct.Struct(">H")

# Быстрая проверка первого байта пакета
_PAYLOAD_FIRST_BYTES = frozenset(
    (TLS_CONTENT_HANDSHAKE,) + tuple(m[0] for m in HTTP_METHODS)
)

# Константы для TCP Sequence (чтобы избежать переполнения)
SEQ_MASK = 0xFFFFFFFF
SEQ_HALF = 0x7FFFFFFF

CRLF = b"\r\n"
CRLFCRLF = b"\r\n\r\n"
HOST_HEADER = b"host:"
HOST_PORT_SEP = b":"
DOT_BYTE = 0x2E

# --- Ограничения TTL для фейков ---
TTL_MIN = 1
TTL_MAX = 16

# Обновленный список режимов (добавлены triple)
MODES = (
    "split", "disorder", 
    "triple_split", "triple_disorder",
    "fake+split", "fake+disorder"
)
MODES_SPLIT = ("random", "midsld", "midsld_rand")

# Белые списки локальных IP (их не трогаем)
IP_WHITELIST_V4 = (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
    "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4",
    "240.0.0.0/4",
)
IP_WHITELIST_V6 = (
    "::1/128", "::/128", "fc00::/7", "fe80::/10", "ff00::/8",
)

_WHITELIST_V4_NETS = tuple(ipaddress.ip_network(c) for c in IP_WHITELIST_V4)
_WHITELIST_V6_NETS = tuple(ipaddress.ip_network(c) for c in IP_WHITELIST_V6)

AUTO_TEST_HOST = "youtube.com"
AUTO_TEST_CDN_DOMAINS = ["googlevideo.com", "youtubei.googleapis.com", "ytimg.com", "ggpht.com"]
# Домены, handshake к которым обязателен для «режим работает»
AUTO_TEST_CRITICAL_HOSTS = ["youtube.com", "www.youtube.com"]

AUTO_TEST_MODES = [
    "split", "disorder", "triple_split", 
    "triple_disorder", "fake+split", "fake+disorder"
]
AUTO_TEST_INIT_DELAY = 2.0
AUTO_TEST_SWITCH_DELAY = 0.5
AUTO_TEST_TIMEOUT = 5  

@dataclass(frozen=True, slots=True)
class DpiConfig:
    """Конфигурация движка обхода"""
    disorder_delay_s: float = 0.005
    fake_split_delay_s: float = 0.003
    fake_ttl: int = 3
    fake_repeats: int = 1
    fake_badsum: bool = True
    split_pos: str = "midsld"

    pending_max_bytes: int = 8192
    pending_timeout_s: float = 1.0
    pending_max_packets: int = 32
    pending_flush_interval_s: float = 0.2

    block_quic: bool = True
    fake_sni_tld: bytes = b"com"

    @property
    def windivert_filter(self) -> str:
        """Фильтр для перехвата пакетов (TCP 80/443 и UDP 443)"""
        return (
            f"(tcp and ((tcp.DstPort == {PORT_HTTPS} or tcp.DstPort == {PORT_HTTP}) "
            f"and tcp.PayloadLength > 0)) "
            f"or (udp and (udp.DstPort == {PORT_HTTPS} and udp.PayloadLength > 0))"
        )


# Таймауты и лимиты потоков
RT_SHUTDOWN_GRACE_S = 1.0
RT_PACKET_QUEUE_MAX = 7000
RT_WORKER_JOIN_TIMEOUT_S = 1.5
RT_RECV_JOIN_TIMEOUT_S = 1.0
RT_QUEUE_GET_TIMEOUT_S = 0.2
RT_QUEUE_PUT_TIMEOUT_S = 0.3
RT_DRAIN_GET_TIMEOUT_S = 0.05
RT_IP_CACHE_SIZE = 8192
RT_TEST_DURATION_S = 5
RT_WORKER_MIN_WAIT_S = 0.001

# Список доменов по умолчанию
DEFAULT_DOMAINS = (
    "facebook.com", "fbcdn.net", "fb.com", "fbsbx.com", "fb.watch",
    "messenger.com", "m.me", "facebook.net",
    "instagram.com", "cdninstagram.com", "threads.net",
    "whatsapp.com", "whatsapp.net", "wa.me",
    "twitter.com", "x.com", "twimg.com", "t.co",
    "twttr.com", "twttr.net", "twvid.com", "tweetdeck.com",
    "twittercommunity.com", "twitteroauth.com", "twtrdns.net",
    "ads-twitter.com", "cms-twdigitalassets.com",
    "twitter.biz", "twitter.jp", "twitterinc.com", "twitterstat.us",
    "reddit.com","redd.it","redditmedia.com","redditstatic.com","twitch.tv",
    "ttvnw.net","jtvnw.net","twitchcdn.net","live-video.net",
    "periscope.tv", "pscp.tv", "vine.co", "twitpic.com",
    "tellapart.com", "twitterflightschool.com",
    "discord.com", "discordapp.com", "discordapp.net", "discord.gg",
    "discord.media", "discordactivities.com", "discord.new", "discord.gift",
    "dis.gd", "discord.co", "discord.design", "discord.dev",
    "discord.gifts", "discord.store", "discord.tools",
    "discordmerch.com", "discordpartygames.com",
    "discord-activities.com", "discordsays.com",
    "telegram.org", "t.me", "telegram.me", "telegra.ph", "telesco.pe",
    "cdn-telegram.org", "telegram-cdn.org", "tdesktop.com",
    "telega.one", "telegram.dog", "telegram.space", "tx.me",
    "fragment.com", "comments.app", "contest.com", "graph.org",
    "quiz.directory", "tg.dev", "usercontent.dev", "ton.org",
    "youtube.com", "youtu.be", "googlevideo.com", "ytimg.com",
    "youtubemusic.com", "yt.be", "ggpht.com",
    "youtubei.googleapis.com", "youtube.googleapis.com",
    "youtube-nocookie.com", "youtubekids.com", "googleusercontent.com",
    "gstatic.com", "wide-youtube.l.google.com", "ytimg.l.google.com",
    "youtubeembeddedplayer.googleapis.com", "youtube-ui.l.google.com",
    "yt-video-upload.l.google.com", "jnn-pa.googleapis.com",
    "returnyoutubedislikeapi.com",
    "tiktok.com", "tiktokcdn.com", "tiktokv.com", "byteoversea.com",
    "ibytedtos.com", "muscdn.com", "musical.ly", "tik-tokapi.com",
    "tiktokcdn-us.com", "tiktokcdn-eu.com", "tiktokd.net", "tiktokd.org",
    "tiktokv.us", "tiktokv.eu", "tiktokw.us", "ttwstatic.com",
    "jut.su", "jut-su.net", "animego.org", "amedia.site", "yummyani.me",
    "kara.su", "animebest.org", "animedia.tv", "animespirit.ru",
    "sovetromantica.com", "adultmult.tv", "anilibria.tv", "anilibria.uno",
    "anilibria.org", "anilibria.wtf", "anilib.me", "anistars.ru",
    "anistar.org", "animaunt.org", "anime-portal.su", "shiza-project.com",
    "snapchat.com", "snap.com", "sc-cdn.net", "sc-gw.com",
    "bitmoji.com", "bitstrips.com", "snapkit.com", "snap-dev.net",
    "github.com", "githubusercontent.com", "githubassets.com",
    "github.io", "githubapp.com", "githubstatus.com", "ghcr.io",
    "torproject.org", "torproject.net", "tor.eff.org",
    "gettor.me", "onion.link", "onion.ws", "onion.pet",
    "meek.azureedge.net", "signal.org", "whispersystems.org", "signal.art",
    "signal.group", "signal.me", "signal.tube", "signalcdn.org",
    "rutracker.org", "rutracker.net", "rutracker.ru", "rutracker.cc",
    "rutrk.org", "static.rutracker.org", "api.rutracker.org",
    "roblox.com", "rbxcdn.com", "rbx.com", "rbxtrk.com",
    "robloxlabs.com", "robloxdev.com",
    "ig.me", "meta.com", "oculus.com", "internalfb.com",
    "whatsapp.biz", "threads.com",
    "discord-attachments-uploads-prd.storage.googleapis.com",
    "mangadex.org", "mangapark.net", "mangahub.ru", "bato.to", "manga-chan.me",
    "wikipedia.org", "wikipedia.com", "wikimedia.org", "wikimediafoundation.org",
    "mediawiki.org", "wiktionary.org", "wikibooks.org", "wikinews.org",
    "wikiquote.org", "wikisource.org", "wikispecies.org", "wikiversity.org",
    "wikivoyage.org", "wikidata.org", "wikifunctions.org", "wikimedia.cloud",
    "w.wiki", "wmflabs.org", "toolforge.org",
)


# Домены для проверки подмены DNS
DNS_CHECK_DOMAINS = (
    "youtube.com",       
    "googlevideo.com",   
    "instagram.com",
    "facebook.com",          
    "x.com",            
    "discord.com",     
    "telegram.org",      
    "tiktok.com",      
    "rutracker.org",     
    "torproject.org",   
    "openai.com",      
    "github.com",
)

# Диапазон TTL фейка, который перебирает авто-подбор 
AUTO_TEST_TTLS = (2, 3, 4, 5, 6, 7, 8)

# Сколько попыток сгенерировать уникальный SNI для одного фейка
FAKE_SNI_UNIQUE_ATTEMPTS = 12

# Популярные домены для маскировки фейковых SNI
_FAKE_POPULAR = (
    # 5–6 символов
    b"ya.ru", b"rzd.ru", b"ntv.ru", b"max.ru", b"psb.ru", b"ok.ru",
    b"vk.com", b"mts.ru", b"vtb.ru", b"ria.ru", b"rbc.ru", b"mos.ru",
    # 7–8
    b"mail.ru", b"ozon.ru", b"dzen.ru", b"sber.ru", b"2gis.ru", b"tass.ru",
    b"kion.ru", b"wink.ru", b"avito.ru", b"lenta.ru", b"tele2.ru",
    b"ibm.com", b"amd.com", b"sony.com", b"pypi.org",
    # 9–10
    b"yandex.ru", b"rutube.ru", b"gazeta.ru", b"apple.com", b"intel.com",
    b"adobe.com", b"opera.com", b"tinkoff.ru", b"beeline.ru", b"megafon.ru",
    b"rustore.ru", b"vkvideo.ru", b"rambler.ru", b"yandex.com", b"yandex.net",
    b"python.org", b"ubuntu.com", b"debian.org", b"nvidia.com",
    b"huawei.com", b"xiaomi.com",
    # 11–12
    b"sberbank.ru", b"kinopoisk.ru", b"sportbox.ru", b"firefox.com",
    b"igromania.ru", b"aviasales.ru", b"yaplakal.com", b"nalog.gov.ru",
    b"kaspersky.ru", b"mozilla.org", b"gosuslugi.ru",
    # 13–14
    b"wildberries.ru", b"yandexcloud.ru", b"microsoft.com", b"kaspersky.com",
    b"rostelecom.ru", b"raiffeisen.ru", b"gazprombank.ru",
    b"cloudflare.com", b"cloudfront.net",
    # 15 символов
    b"yandexmarket.ru", b"yandexrealty.ru", b"yandextravel.ru",
    b"yandexafisha.ru", b"sberbusiness.ru", b"kazanexpress.ru",
    b"minzdrav.gov.ru", b"minstroy.gov.ru", b"rosguard.gov.ru",
    b"music.yandex.ru", b"video.yandex.ru", b"money.yandex.ru",
    b"apps.rustore.ru", b"yandexcloud.com", b"wildberries.com",
    # 16–17
    b"steampowered.com", b"market.yandex.ru", b"travel.yandex.ru",
    b"realty.yandex.ru", b"transport.gov.ru", b"vseinstrumenti.ru",
    b"stackoverflow.com", b"windowsupdate.com",
)


# --- Валидация fake-повторов ---
FAKE_REPEATS_MIN = 1
FAKE_REPEATS_MAX = 6

# --- Пути AppData ---
APPDATA_DIR_NAME = "PY-DPI"
DOMAINS_FILENAME = "domains.txt"

def is_admin() -> bool:
    """Проверка прав администратора (Windows)"""
    try:
        return ctypes.windll.shell32.IsUserAnAdmin() != 0
    except Exception:
        return False


@functools.lru_cache(maxsize=RT_IP_CACHE_SIZE)
def _ip_is_local(s: str, is_v4: bool) -> bool:
    """Кэшированная проверка: является ли IP локальным"""
    nets = _WHITELIST_V4_NETS if is_v4 else _WHITELIST_V6_NETS
    try:
        addr = ipaddress.ip_address(s)
    except Exception:
        return True # При ошибке считаем локальным, чтобы не трогать
    for net in nets:
        if addr in net:
            return True
    return False


@dataclass(slots=True)
class PendingState:
    """Буфер для склейки раздробленных пакетов"""
    buf: bytes
    ts: float
    packets: list
    first_seq: int


class DpiBypass:
    def __init__(self, domains, mode, log_cb, done_cb=None, config=None,
                bypass_all=False):
        self.domains = set()
        for d in domains:
            d = d.strip().lower().rstrip(".")
            if not d:
                continue
            try:
                b = d.encode("ascii")
            except UnicodeEncodeError:
                continue
            if b:
                self.domains.add(b)

        self.mode = mode
        self.log = log_cb
        self.done_cb = done_cb
        self.cfg = config or DpiConfig()
        self.bypass_all = bool(bypass_all)

        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._shutting_down = False
        self._started = False
        self.running = False
        self.w = None
        self._send_has_recalc = None
        self._send_lock = threading.Lock()
        
        self._ech_logged = False

        self._pending = {}
        self._pending_lock = threading.RLock()

        self.packets_bypassed = 0
        self.bytes_bypassed = 0

        self._pq = []
        self._pq_seq = 0
        self._pq_cond = threading.Condition(threading.Lock())
        self._worker_thread = None

    def get_stats(self):
        """Возвращает текущую статистику (для CLI)"""
        return {
            "bypassed": self.packets_bypassed,
            "bytes": self.bytes_bypassed,
        }

    def _mark_bypassed(self, nbytes):
        self.packets_bypassed += 1
        self.bytes_bypassed += nbytes

    def _schedule(self, delay, func):
        with self._pq_cond:
            self._pq_seq += 1
            heapq.heappush(self._pq,
                        (time.monotonic() + delay, self._pq_seq, func))
            self._pq_cond.notify()

    def _worker_loop(self):
        last_flush = time.monotonic()
        while not self._stop_event.is_set():
            due = []
            with self._pq_cond:
                now = time.monotonic()
                while self._pq and self._pq[0][0] <= now:
                    _, _, func = heapq.heappop(self._pq)
                    due.append(func)
            for func in due:
                try:
                    func()
                except Exception:
                    pass

            now = time.monotonic()
            if now - last_flush >= self.cfg.pending_flush_interval_s:
                last_flush = now
                try:
                    self._flush_expired()
                except Exception:
                    pass

            with self._pq_cond:
                if self._stop_event.is_set():
                    return
                now2 = time.monotonic()
                if self._pq:
                    wait = max(0.0, self._pq[0][0] - now2)
                else:
                    wait = self.cfg.pending_flush_interval_s
                next_flush = last_flush + self.cfg.pending_flush_interval_s
                wait = min(wait, max(0.0, next_flush - now2))
                self._pq_cond.wait(max(wait, RT_WORKER_MIN_WAIT_S))

    def stop(self):
        if self._stop_event.is_set():
            return
        self._stop_event.set()
        with self._pq_cond:
            self._pq_cond.notify_all()

    def _send_one(self, packet):
        with self._lock:
            w = self.w
        if w is None:
            return
        with self._send_lock:
            state = self._send_has_recalc

            if state is False:
                try:
                    w.send(packet)
                except Exception:
                    pass
                return

            try:
                w.send(packet, recalculate_checksum=False)
                if state is None:
                    self._send_has_recalc = True
                return
            except TypeError:
                pass
            except Exception:
                return

            try:
                w.send(packet)
            except Exception:
                return

            if state is None:
                self._send_has_recalc = False
                if self._started:
                    self.log("send: старая версия pydivert, работаю в совместимом режиме, рекомендовано (pip install --upgrade pydivert)")

    def _send_with_checksum(self, packet):
        try:
            packet.recalculate_checksums()
        except Exception:
            pass
        self._send_one(packet)

    def _send_badsum(self, packet):
        try:
            packet.recalculate_checksums()
        except Exception:
            pass
        try:
            tcp = packet.tcp
            if tcp is not None:
                cs = tcp.checksum
                if cs is not None:
                    new_cs = cs ^ random.randint(BADSUM_XOR_MIN, BADSUM_XOR_MAX)
                    if new_cs == 0:
                        new_cs = BADSUM_FALLBACK
                    tcp.checksum = new_cs
        except Exception:
            pass
        self._send_one(packet)

    @staticmethod
    def _clone_packet(packet):
        try:
            return pydivert.Packet(bytes(packet.raw), packet.interface,
                                packet.direction)
        except Exception:
            return copy.deepcopy(packet)

    @staticmethod
    def _conn_key(packet):
        tcp = packet.tcp
        if tcp is None:
            return None
        if packet.ipv4 is not None:
            ip = packet.ipv4
        elif packet.ipv6 is not None:
            ip = packet.ipv6
        else:
            return None
        return (ip.src_addr, tcp.src_port, ip.dst_addr, tcp.dst_port)

    @staticmethod
    def _is_dst_local(packet):
        if packet.ipv4 is not None:
            return _ip_is_local(packet.ipv4.dst_addr, True)
        if packet.ipv6 is not None:
            return _ip_is_local(packet.ipv6.dst_addr, False)
        return False

    def process(self, packet):
        if self._stop_event.is_set():
            self._send_one(packet)
            return

        if packet.tcp is None:
            if packet.udp is not None and self.cfg.block_quic:
                if not self._is_dst_local(packet):
                    try:
                        if packet.udp.dst_port == PORT_HTTPS:
                            return
                    except Exception:
                        pass
            self._send_one(packet)
            return

        payload = packet.payload
        if not payload:
            self._send_one(packet)
            return

        if self._is_dst_local(packet):
            self._send_one(packet)
            return

        key = self._conn_key(packet)

        if key is not None:
            with self._pending_lock:
                has_pending = key in self._pending
            if has_pending:
                self._continue_pending(key, packet, payload)
                return

        if payload[0] not in _PAYLOAD_FIRST_BYTES:
            self._send_one(packet)
            return

        self._dispatch_fresh(key, packet, payload)

    def _dispatch_fresh(self, key, packet, payload):
        kind, data = self._detect_host(payload)

        if kind == "match":
            host_off, hostname = data
            if self.bypass_all or self._host_matches(hostname):
                self._fragment_and_send(packet, payload, host_off, hostname)
            else:
                self._send_one(packet)
            return

        if kind == "ech":
            if data is not None:
                host_off, hostname = data
                if self.bypass_all or self._host_matches(hostname):
                    if not self._ech_logged:
                        outer = hostname.decode("ascii", "replace")
                        self.log(
                            f"⚠ ECH: outer SNI = {outer!r}. "
                            f"Режем outer SNI, чтобы DPI не блокировал."
                        )
                        self._ech_logged = True
                    
                    self._fragment_and_send(packet, payload, host_off, hostname)
                    return
            self._send_one(packet)
            return 

        if kind == "incomplete":
            if key is not None:
                with self._pending_lock:
                    self._pending[key] = PendingState(
                        buf=payload, ts=time.monotonic(),
                        packets=[packet], first_seq=packet.tcp.seq_num)
                return
            self._send_one(packet)
            return

        self._send_one(packet)

    def _continue_pending(self, key, packet, payload):
        action = None
        with self._pending_lock:
            state = self._pending.get(key)
            if state is None:
                action = ("fresh", key, packet, payload)
            else:
                expected_seq = (state.first_seq + len(state.buf)) & SEQ_MASK
                seq = packet.tcp.seq_num
                
                if seq != expected_seq:
                    delta = (seq - expected_seq) & SEQ_MASK
                    if delta > SEQ_HALF:
                        rel = (seq - state.first_seq) & SEQ_MASK
                        if rel + len(payload) <= len(state.buf):
                            return
                        action = ("send", packet)
                    else:
                        del self._pending[key]
                        action = ("flush_fresh", state, key, packet, payload)
                else:
                    combined = state.buf + payload
                    if (len(combined) > self.cfg.pending_max_bytes
                            or len(state.packets) >= self.cfg.pending_max_packets):
                        del self._pending[key]
                        action = ("flush_fresh", state, key, packet, payload)
                    else:
                        kind, data = self._detect_host(combined)
                        if kind == "match" or (kind == "ech" and data is not None):
                            host_off, hostname = data
                            del self._pending[key]
                            if not (self.bypass_all
                                    or self._host_matches(hostname)):
                                action = ("flush_send", state, packet)
                            else:
                                action = ("fragment_combined", state, combined, host_off, hostname)
                                
                        elif kind == "incomplete":
                            state.buf = combined
                            state.ts = time.monotonic()
                            state.packets.append(packet)
                            return
                        else:
                            del self._pending[key]
                            action = ("flush_fresh", state, key, packet, payload)

        if action is None:
            return
        match action:
            case ("send", p):
                self._send_one(p)
            case ("fresh", k, p, pl):
                self._dispatch_fresh(k, p, pl)
            case ("flush_fresh", st, k, pk, pl):
                self._flush_as_is(st)
                self._dispatch_fresh(k, pk, pl)
            case ("flush_send", st, pk):
                self._flush_as_is(st)
                self._send_one(pk)
            case ("fragment_combined", st, comb, h_off, h_name):
                p = self._clone_packet(st.packets[0])
                p.payload = comb
                self._fragment_and_send(p, comb, h_off, h_name)
                
    def _flush_expired(self):
        if self._stop_event.is_set():
            return
        with self._pending_lock:
            if not self._pending:
                return
            now = time.monotonic()
            expired = [k for k, s in self._pending.items()
                    if now - s.ts > self.cfg.pending_timeout_s]
            states = [self._pending.pop(k) for k in expired]
        for state in states:
            self._flush_as_is(state)

    def _flush_as_is(self, state):
        for p in state.packets:
            self._send_one(p)

    @staticmethod
    def _is_tls_clienthello_start(payload):
        if len(payload) < TLS_RECORD_HEADER_LEN + 1:
            return False
        if payload[0] != TLS_CONTENT_HANDSHAKE:
            return False
        if payload[5] != TLS_HANDSHAKE_CLIENT_HELLO:
            return False
        return True

    @staticmethod
    def _tls_record_incomplete(payload):
        if len(payload) < TLS_RECORD_HEADER_LEN:
            return True
        if payload[0] != TLS_CONTENT_HANDSHAKE:
            return False
        record_len = _U16.unpack_from(payload, 3)[0]
        return len(payload) < TLS_RECORD_HEADER_LEN + record_len

    @staticmethod
    def _is_http_request_start(payload):
        if not payload:
            return False
        for m in HTTP_METHODS:
            if payload.startswith(m):
                nxt = payload[len(m):len(m) + 1]
                if nxt in (b" ", b"\t", b""):
                    return True
        return False

    @staticmethod
    def _is_http_request_partial(payload):
        if not payload:
            return False
        if len(payload) > _HTTP_METHOD_MAX_LEN:
            return False
        for m in HTTP_METHODS:
            if m.startswith(payload):
                return True
        return False

    @staticmethod
    def _http_host(payload):
        if not payload:
            return None
        
        first_line_end = payload.find(CRLF)
        if first_line_end < 0:
            return None

        hdr_end = payload.find(CRLFCRLF, first_line_end,
                            first_line_end + HTTP_HEADER_MAX_SCAN)
        if hdr_end < 0:
            hdr_end = min(len(payload),
                        first_line_end + HTTP_HEADER_MAX_SCAN)

        pos = first_line_end + 2
        hl = len(HOST_HEADER)

        while pos <= hdr_end:
            line_end = payload.find(CRLF, pos)
            if line_end < 0 or line_end > hdr_end:
                return None
            if line_end == pos:
                return None
            
            if (line_end - pos >= hl
                    and payload[pos] in (0x48, 0x68)
                    and payload[pos:pos + hl].lower() == HOST_HEADER):
                value_start = pos + hl

                while (value_start < line_end
                    and payload[value_start:value_start + 1] in (b" ", b"\t")):
                    value_start += 1

                value_end = line_end
                while (value_end > value_start
                    and payload[value_end - 1:value_end] in (b" ", b"\t")):
                    value_end -= 1

                host_bytes = payload[value_start:value_end]

                if host_bytes.startswith(b"["):
                    close = host_bytes.find(b"]")
                    if close >= 0:
                        host_bytes = host_bytes[:close + 1]
                else:
                    sep = host_bytes.find(HOST_PORT_SEP)
                    if sep >= 0:
                        host_bytes = host_bytes[:sep]

                if not host_bytes:
                    return None
                return (value_start, host_bytes)
            
            pos = line_end + 2

        return None

    def _detect_host(self, payload):
        if not payload:
            return ("none", None)
        if payload[0] == TLS_CONTENT_HANDSHAKE:
            return self._detect_tls(payload)
        if (self._is_http_request_start(payload)
                or self._is_http_request_partial(payload)):
            return self._detect_http(payload)
        return ("none", None)

    def _detect_tls(self, payload):
        if len(payload) < TLS_RECORD_HEADER_LEN + 1:
            return ("incomplete", None)
        
        if not self._is_tls_clienthello_start(payload):
            return ("none", None)
        
        sni = self._tls_sni(payload)

        if sni is not None:
            if sni[0] == "ech":
                if sni[1] is not None:
                    return ("ech", sni[1])
                # ECH прочитан, но SNI не встретился до обрыва записи —
                # возможно, ClientHello разбит на несколько пакетов.
                if self._tls_record_incomplete(payload):
                    return ("incomplete", None)
                return ("ech", None)
            return ("match", sni)
        
        if self._tls_record_incomplete(payload):
            return ("incomplete", None)
        return ("none", None)

    def _detect_http(self, payload):
        """Парсит HTTP-пакет, возвращая заголовок Host."""
        if self._is_http_request_partial(payload):
            return ("incomplete", None)

        host = self._http_host(payload)

        if host is not None:
            return ("match", host)

        first_line_end = payload.find(CRLF)
        if first_line_end < 0:
            if len(payload) < HTTP_HEADER_MAX_SCAN:
                return ("incomplete", None)
            return ("none", None)

        if payload.find(
            CRLFCRLF,
            first_line_end,
            first_line_end + HTTP_HEADER_MAX_SCAN) < 0:
            return ("incomplete", None)

        return ("none", None)

    def _host_matches(self, host):
        domains = self.domains
        if host in domains:
            return True
        h = host.rstrip(b".").lower()
        if h in domains:
            return True
        idx = h.find(b".")
        while idx >= 0:
            if h[idx + 1:] in domains:
                return True
            idx = h.find(b".", idx + 1)
        return False

    @staticmethod
    def _tls_sni(payload):
        """Извлекает SNI из корректного TLS ClientHello или определяет ECH."""
        if len(payload) < TLS_MIN_CLIENTHELLO_LEN:
            return None

        if payload[0] != TLS_CONTENT_HANDSHAKE:
            return None

        # Проверяем границы TLS-записи.
        record_len = _U16.unpack_from(payload, 3)[0]
        record_end = TLS_RECORD_HEADER_LEN + record_len

        if record_len < TLS_HANDSHAKE_HEADER_LEN:
            return None

        data_end = min(record_end, len(payload))

        pos = TLS_RECORD_HEADER_LEN

        # Проверяем тип TLS handshake.
        if payload[pos] != TLS_HANDSHAKE_CLIENT_HELLO:
            return None

        # Длина handshake — 3 байта.
        handshake_len = (
            (payload[pos + 1] << 16)
            | (payload[pos + 2] << 8)
            | payload[pos + 3]
        )

        handshake_end = pos + TLS_HANDSHAKE_HEADER_LEN + handshake_len

        pos += TLS_HANDSHAKE_HEADER_LEN

        # Legacy version + Random.
        fixed_len = (
            TLS_CLIENT_HELLO_VERSION_LEN
            + TLS_CLIENT_HELLO_RANDOM_LEN
        )

        if pos + fixed_len > handshake_end or pos + fixed_len > data_end:
            return None

        pos += fixed_len

        # Session ID.
        if pos + 1 > handshake_end:
            return None

        session_id_len = payload[pos]
        pos += 1

        if (
            session_id_len > 32
            or pos + session_id_len > handshake_end
            or pos + session_id_len > data_end
        ):
            return None

        pos += session_id_len

        # Cipher Suites.
        if pos + 2 > handshake_end or pos + 2 > data_end:
            return None

        cipher_suites_len = _U16.unpack_from(payload, pos)[0]
        pos += 2

        if (
            cipher_suites_len < 2
            or cipher_suites_len % 2 != 0
            or pos + cipher_suites_len > handshake_end
            or pos + cipher_suites_len > data_end
        ):
            return None

        pos += cipher_suites_len

        # Compression Methods.
        if pos + 1 > handshake_end or pos + 1 > data_end:
            return None

        compression_len = payload[pos]
        pos += 1

        if (
            compression_len < 1
            or pos + compression_len > handshake_end
            or pos + compression_len > data_end
        ):
            return None

        pos += compression_len

        # Extensions.
        if pos + 2 > handshake_end or pos + 2 > data_end:
            return None

        extensions_len = _U16.unpack_from(payload, pos)[0]
        pos += 2

        extensions_end = pos + extensions_len

        if extensions_end != handshake_end:
            return None

        has_ech = False
        sni = None

        while pos < min(extensions_end, data_end):
            # Заголовок расширения: type + length.
            if (
                pos + TLS_EXT_HEADER_LEN > extensions_end
                or pos + TLS_EXT_HEADER_LEN > data_end
            ):
                break

            ext_type = _U16.unpack_from(payload, pos)[0]
            ext_len = _U16.unpack_from(payload, pos + 2)[0]
            pos += TLS_EXT_HEADER_LEN

            ext_end = pos + ext_len

            if ext_end > extensions_end:
                return None

            if ext_end > data_end:
                break

            if ext_type == TLS_ECH_EXT_TYPE:
                has_ech = True

            elif ext_type == TLS_SNI_EXT_TYPE and sni is None:
                # Server Name List.
                if pos + 2 > ext_end or pos + 2 > data_end:
                    break

                names_len = _U16.unpack_from(payload, pos)[0]
                names_start = pos + 2
                names_end = names_start + names_len

                if names_end > ext_end:
                    return None

                if names_end > data_end:
                    break

                if names_end != ext_end:
                    return None

                name_pos = names_start

                while name_pos < names_end:
                    if name_pos + 3 > names_end:
                        return None

                    if name_pos + 3 > data_end:
                        break

                    name_type = payload[name_pos]
                    name_len = _U16.unpack_from(
                        payload, name_pos + 1
                    )[0]

                    host_start = name_pos + 3
                    host_end = host_start + name_len

                    if host_end > names_end:
                        return None

                    if host_end > data_end:
                        break

                    if name_type == 0 and name_len > 0:
                        sni = (
                            host_start,
                            payload[host_start:host_end],
                        )
                        break

                    name_pos = host_end

            pos = ext_end

        if has_ech:
            return ("ech", sni)

        return sni

    @staticmethod
    def _midsld_offset(hostname):
        hostname = hostname.rstrip(b".")
        n = len(hostname)
        if n < 3:
            return None
        dots = [i for i, b in enumerate(hostname) if b == DOT_BYTE]
        if not dots:
            mid = n // 2
            return mid if 0 < mid < n else None
        if len(dots) == 1:
            sld_start, sld_end = 0, dots[0]
        else:
            sld_start, sld_end = dots[-2] + 1, dots[-1]
        sld_len = sld_end - sld_start
        if sld_len < 2:
            return None
        mid = sld_start + sld_len // 2
        if mid <= 0 or mid >= n:
            return None
        return mid

    def _split_offset_for_match(self, host_off, hostname):
        """Определяет индекс байта для разрыва пакета."""
        h = hostname.rstrip(b".")
        mode = self.cfg.split_pos
        
        if mode in ("midsld", "midsld_rand"):
            rel = self._midsld_offset(h)
            if rel is not None:
                if mode == "midsld_rand":
                    jitter = random.choice((-2, -1, 1, 2))
                    cand = rel + jitter
                    if 0 < cand < len(h):
                        return host_off + cand
                return host_off + rel
            
        n = len(h)
        if n >= 2:
            return host_off + random.randint(1, n - 1)
        return host_off + max(0, n)

    def _fragment_and_send(self, packet, payload, host_off, hostname):
        split_at = self._split_offset_for_match(host_off, hostname)
        if split_at < 1:
            split_at = 1
        if split_at >= len(payload) - 1:
            self._send_with_checksum(packet)
            return

        self._mark_bypassed(len(payload))

        first = payload[:split_at]
        second = payload[split_at:]
        seq = packet.tcp.seq_num
        
        disorder = self.mode.endswith("disorder")
        use_fake = self.mode.startswith("fake")
        use_triple = "triple" in self.mode

        try:
            if use_fake:
                if not self._send_fakes(packet, payload, host_off, hostname):
                    self._send_pair(packet, first, second, seq, split_at, disorder)
                    return
                self._schedule(
                    self.cfg.fake_split_delay_s,
                    lambda: self._send_pair(packet, first, second, seq, split_at, disorder),
                )
                return

            if use_triple:
                self._send_triple(packet, payload, host_off, hostname, seq, disorder)
                return

            self._send_pair(packet, first, second, seq, split_at, disorder)

        except Exception as e:
            self.log(f"frag error: {e}")
            try:
                self._send_with_checksum(packet)
            except Exception:
                pass

    def _send_fakes(self, packet, payload, host_off, hostname) -> bool:
        """Отправляет N фейковых пакетов с РАЗНЫМИ фейковыми SNI и низким TTL.

        Возвращает True, если хотя бы один фейк был отправлен.
        False — если SNI слишком короткий и подменить его не удалось.
        """
        repeats = max(1, int(self.cfg.fake_repeats))
        n = len(hostname)
        if n == 0:
            return False

        # Клонируем пакет ОДИН раз и переиспользуем
        fake = self._clone_packet(packet)
        if fake.ipv4 is not None:
            fake.ipv4.ttl = self.cfg.fake_ttl
        elif fake.ipv6 is not None:
            fake.ipv6.hop_limit = self.cfg.fake_ttl

        seen: set[bytes] = set()
        fallback = None
        sent = 0

        for _ in range(repeats):
            fake_payload = None
            for _attempt in range(FAKE_SNI_UNIQUE_ATTEMPTS):
                cand = self._make_fake(payload, host_off, hostname,
                                    self.cfg.fake_sni_tld)
                if cand is None:
                    break
                sni = cand[host_off:host_off + n]
                if sni not in seen:
                    seen.add(sni)
                    fake_payload = cand
                    break

            if fake_payload is None:
                if fallback is None:
                    fallback = self._make_fake(payload, host_off, hostname,
                                            self.cfg.fake_sni_tld)
                if fallback is None:
                    return sent > 0
                fake_payload = fallback

            fake.payload = fake_payload

            if self.cfg.fake_badsum:
                self._send_badsum(fake)
            else:
                self._send_with_checksum(fake)
            sent += 1

        return sent > 0

    @staticmethod
    def _fake_sni(n, tld, exclude=None):
        """Генерирует фейковый SNI длины n (подмена реального hostname).

        Порядок подбора:
        1) точное совпадение длины с популярным доменом;
        2) случайный поддомен популярного домена (метка >= 2 символов);
        3) фолбэк: случайная метка + tld.
        """
        exclude_l = exclude.lower() if exclude else None

        # 1. Точное совпадение длины
        exact = [d for d in _FAKE_POPULAR if len(d) == n]
        if exact:
            for _ in range(4):
                d = random.choice(exact)
                if exclude_l is None or d.lower() != exclude_l:
                    return d

        # 2. Поддомен популярного домена (метка >= 2 символов)
        bases = []
        for d in _FAKE_POPULAR:
            dl = d.lower()
            if len(dl) + 3 > n:
                continue
            if exclude_l and (dl == exclude_l or exclude_l.endswith(b"." + dl)):
                continue
            bases.append(d)

        if bases:
            base = random.choice(bases)
            label_len = n - len(base) - 1
            first = bytes((random.choice(b"abcdefghijklmnopqrstuvwxyz"),))
            rest = bytes(random.choices(
                b"abcdefghijklmnopqrstuvwxyz0123456789",
                k=label_len - 1,
            ))
            result = first + rest + b"." + base
            if exclude_l is None or result.lower() != exclude_l:
                return result

        # 3. Фолбэк: случайная метка + tld
        suffix = b"." + tld
        label_len = n - len(suffix)
        if label_len < 1:
            return None
        label = bytes(random.choices(b"abcdefghijklmnopqrstuvwxyz", k=label_len))
        result = label + suffix
        if exclude_l is not None and result.lower() == exclude_l:
            first_b = label[0:1]
            new_first = b"a" if first_b != b"a" else b"b"
            result = new_first + label[1:] + suffix

        return result

    @staticmethod
    def _make_fake(payload, host_off, hostname, tld):
        n = len(hostname)
        if n == 0:
            return None
        rep = DpiBypass._fake_sni(n, tld, exclude=hostname)
        if rep is None or len(rep) != n:
            return None
        fake = bytearray(payload)
        fake[host_off:host_off + n] = rep
        return bytes(fake)

    def _send_triple(self, packet, payload, host_off, hostname, seq, disorder=False):
        h = hostname.rstrip(b".")
        n = len(h)
        
        if n >= 3:
            mid1 = host_off + max(1, n // 3)
            mid2 = host_off + max(2, (2 * n) // 3)
        else:
            mid1 = len(payload) // 3
            mid2 = (len(payload) * 2) // 3

        if mid1 < 1 or mid2 <= mid1 or mid2 >= len(payload) - 1:
            fallback_split = len(payload) // 2
            first = payload[:fallback_split]
            second = payload[fallback_split:]
            self._send_pair(packet, first, second, seq, fallback_split, disorder)
            return

        first = payload[:mid1]
        second = payload[mid1:mid2]
        third = payload[mid2:]

        if disorder:
            p3 = self._clone_packet(packet)
            p3.payload = third
            p3.tcp.seq_num = (seq + mid2) & SEQ_MASK
            p3.tcp.psh = False
            self._send_with_checksum(p3)
            
            p1 = self._clone_packet(packet)
            p1.payload = first
            p1.tcp.seq_num = seq
            p1.tcp.psh = False
            self._send_with_checksum(p1)

            def resend_mid():
                p2 = self._clone_packet(packet)
                p2.payload = second
                p2.tcp.seq_num = (seq + mid1) & SEQ_MASK
                p2.tcp.psh = True
                self._send_with_checksum(p2)
                
            self._schedule(self.cfg.disorder_delay_s, resend_mid)
        else:
            packet.payload = first
            packet.tcp.seq_num = seq
            packet.tcp.psh = False
            self._send_with_checksum(packet)

            packet.payload = second
            packet.tcp.seq_num = (seq + mid1) & SEQ_MASK
            packet.tcp.psh = False
            self._send_with_checksum(packet)

            packet.payload = third
            packet.tcp.seq_num = (seq + mid2) & SEQ_MASK
            packet.tcp.psh = True
            self._send_with_checksum(packet)

    def _send_pair(self, packet, first, second, seq, split_at, disorder=False):
        if disorder:
            p2 = self._clone_packet(packet)
            p2.payload = second
            p2.tcp.seq_num = (seq + split_at) & SEQ_MASK
            p2.tcp.psh = False
            self._send_with_checksum(p2)

            def resend_first():
                packet.payload = first
                packet.tcp.seq_num = seq
                packet.tcp.psh = True
                self._send_with_checksum(packet)

            self._schedule(self.cfg.disorder_delay_s, resend_first)
        else:
            packet.payload = first
            packet.tcp.seq_num = seq
            packet.tcp.psh = False
            self._send_with_checksum(packet)

            packet.payload = second
            packet.tcp.seq_num = (seq + split_at) & SEQ_MASK
            packet.tcp.psh = True
            self._send_with_checksum(packet)

    def _shutdown(self, w, pkt_queue, recv_thread):
        with self._lock:
            self._shutting_down = True
        self._stop_event.set()
        with self._pq_cond:
            self._pq_cond.notify_all()

        t = self._worker_thread
        self._worker_thread = None
        if t is not None and t.is_alive() and t is not threading.current_thread():
            t.join(timeout=RT_WORKER_JOIN_TIMEOUT_S)

        deadline = time.monotonic() + RT_SHUTDOWN_GRACE_S
        while time.monotonic() < deadline:
            remaining = []
            with self._pq_cond:
                while self._pq:
                    _, _, func = heapq.heappop(self._pq)
                    remaining.append(func)
            if not remaining:
                break
            for func in remaining:
                try:
                    func()
                except Exception:
                    pass
            time.sleep(0.001)

        with self._pending_lock:
            pending_states = list(self._pending.values())
            self._pending.clear()

        with self._lock:
            w_now = self.w

        if w_now is not None:
            for state in pending_states:
                for p in state.packets:
                    with self._send_lock:
                        try:
                            w_now.send(p)
                        except Exception:
                            pass

        if w_now is not None and pkt_queue is not None:
            t_end = time.monotonic() + RT_SHUTDOWN_GRACE_S
            while time.monotonic() < t_end:
                if (recv_thread is not None and not recv_thread.is_alive()
                        and pkt_queue.empty()):
                    break
                try:
                    p = pkt_queue.get(timeout=RT_DRAIN_GET_TIMEOUT_S)
                except queue.Empty:
                    continue
                with self._send_lock:
                    try:
                        w_now.send(p)
                    except Exception:
                        pass
            while True:
                try:
                    p = pkt_queue.get_nowait()
                except queue.Empty:
                    break
                with self._send_lock:
                    try:
                        w_now.send(p)
                    except Exception:
                        pass

        with self._lock:
            self.running = False

        if w is not None:
            try:
                w.close()
            except Exception:
                pass

        if w_now is not None and w_now is not w:
            try:
                w_now.close()
            except Exception:
                pass

        if (recv_thread is not None and recv_thread.is_alive()
                and recv_thread is not threading.current_thread()):
            recv_thread.join(timeout=RT_RECV_JOIN_TIMEOUT_S)

        with self._lock:
            self.w = None

        if self._started:
            self.log("Остановлено")
        if self.done_cb:
            try:
                self.done_cb()
            except Exception:
                pass

    def run(self):
        pkt_queue = queue.Queue(maxsize=RT_PACKET_QUEUE_MAX)
        recv_thread = None
        w = None
        try:
            self.log(f"Запуск — режим {self.mode}"
                    f"{' (обход всего)' if self.bypass_all else ''}")
            with self._lock:
                self.running = True

            if self._stop_event.is_set():
                return
            if pydivert is None:
                self.log("ОШИБКА: pydivert не установлен")
                return

            self._worker_thread = threading.Thread(
                target=self._worker_loop, daemon=True, name="dpi-worker")
            self._worker_thread.start()

            w = pydivert.WinDivert(self.cfg.windivert_filter)
            w.open()
            with self._lock:
                self.w = w
            self._started = True

            if self._stop_event.is_set():
                return

            def _receiver():
                try:
                    while not self._stop_event.is_set():
                        try:
                            p = w.recv()
                        except Exception as e:
                            if self._stop_event.is_set() or self._shutting_down:
                                return
                            self.log(f"recv: критическая ошибка WinDivert: {e}")
                            self.stop()
                            return

                        if self._shutting_down:
                            self._send_one(p)
                            return
                        try:
                            pkt_queue.put(p, timeout=RT_QUEUE_PUT_TIMEOUT_S)
                        except queue.Full:
                            self._send_one(p)
                finally:
                    if not self._stop_event.is_set():
                        self.stop()

            recv_thread = threading.Thread(target=_receiver, daemon=True,
                                        name="dpi-recv")
            recv_thread.start()

            last_report = time.monotonic()
            last_stats = None
            while not self._stop_event.is_set():
                try:
                    packet = pkt_queue.get(timeout=RT_QUEUE_GET_TIMEOUT_S)
                except queue.Empty:
                    pass
                else:
                    try:
                        self.process(packet)
                    except Exception as e:
                        self.log(f"process error: {e}")
                        self._send_one(packet)

                now = time.monotonic()
                if now - last_report >= STATS_REPORT_INTERVAL_S:
                    last_report = now
                    s = self.get_stats()
                    snapshot = (s["bypassed"], s["bytes"])

                    if snapshot == last_stats:
                        continue
                    last_stats = snapshot

                    self.log(f"stats: пакетов={s['bypassed']:,} "
                            f"байт={s['bytes']:,}")

        except Exception:
            self.log("КРИТИЧЕСКАЯ ОШИБКА:")
            for line in traceback.format_exc().splitlines():
                self.log("  " + line)
        finally:
            self._shutdown(w, pkt_queue, recv_thread)


# --- CLI ФУНКЦИИ ---

def get_appdata_domains_path():
    """Возвращает путь к файлу доменов в AppData (как в GUI)."""
    appdata = os.environ.get('APPDATA')
    if appdata:
        base_dir = os.path.join(appdata, APPDATA_DIR_NAME)
    else:
        base_dir = os.path.join(os.path.expanduser('~'), '.config',
                                APPDATA_DIR_NAME)
    return os.path.join(base_dir, DOMAINS_FILENAME)

def load_domains(args):
    """Загружает домены. Приоритет: --domains-file > AppData > DEFAULT_DOMAINS."""

    def clean_domains(lines):
        """Удаляет пустые строки, комментарии и дубликаты с сохранением порядка."""
        domains = []
        seen = set()

        for line in lines:
            domain = line.strip()

            if not domain or domain.startswith("#"):
                continue

            key = domain.casefold()
            if key in seen:
                continue

            seen.add(key)
            domains.append(domain)

        return domains

    # 1. Пользовательский файл имеет наивысший приоритет.
    if args.domains_file:
        try:
            with open(args.domains_file, "r", encoding="utf-8") as f:
                domains = clean_domains(f)

        except (OSError, UnicodeError) as e:
            print(f"!! Не удалось прочитать файл доменов "
                f"{args.domains_file}: {e}")
            return []

        if not domains:
            print(f"!! Файл доменов {args.domains_file} пуст.")

        return domains

    # 2. Список доменов из AppData.
    appdata_path = get_appdata_domains_path()

    if os.path.exists(appdata_path):
        try:
            with open(appdata_path, "r", encoding="utf-8") as f:
                domains = clean_domains(f)

            if domains:
                print(f"ℹ Загружено {len(domains)} доменов из AppData")
                return domains

        except (OSError, UnicodeError) as e:
            print(f"!! Ошибка чтения AppData: {e}")

    # 3. Встроенный список доменов.
    if args.no_defaults:
        return []

    return sorted(clean_domains(DEFAULT_DOMAINS))

def build_config(args):
    return replace(
        DpiConfig(),
        fake_ttl=args.ttl,
        fake_repeats=args.repeats,
        fake_badsum=not args.no_badsum,
        split_pos=args.split,
    )


def cmd_list_modes(_args):
    print("Режимы:", ", ".join(MODES))
    print("Split: ", ", ".join(MODES_SPLIT))
    print(f"TTL:     {TTL_MIN}..{TTL_MAX}")
    print(f"Repeats: {FAKE_REPEATS_MIN}..{FAKE_REPEATS_MAX}")
    print()
    print("Примеры:")
    print("  pydpi.py start --mode disorder")
    print("  pydpi.py start --mode fake+disorder --ttl 3 --repeats 1")
    print("  pydpi.py start --mode triple_split")
    print("  pydpi.py start --mode disorder --all")
    print("  pydpi.py start --domains-file my_domains.txt")
    print("  pydpi.py auto")
    print("  pydpi.py diagnose")


def cmd_dns(_args):
    """Проверяет домены на подмену DNS"""
    import socket
    print(f"Проверка {len(DNS_CHECK_DOMAINS)} доменов…")
    bad = []
    resolved = 0
    for d in DNS_CHECK_DOMAINS:
        try:
            ip = socket.gethostbyname(d)
        except Exception:
            continue
        resolved += 1
        try:
            if _ip_is_local(ip, True):
                bad.append((d, ip))
        except Exception:
            continue
    for d, ip in bad:
        print(f"  !! {d} -> {ip} (похоже на подмену DNS)")
    if bad:
        print(f"Найдено {len(bad)}/{resolved} подозрительных. "
            f"Смени DNS на 8.8.8.8 / 1.1.1.1")
    elif resolved == 0:
        print("Не удалось разрешить ни один домен.")
    else:
        print(f"OK: {resolved}/{len(DNS_CHECK_DOMAINS)} резолвятся нормально.")


def cmd_diagnose(_args):
    """Полная диагностика (как в GUI)"""
    import socket
    import subprocess

    print("=== Запуск диагностики ===")
    
    # 1. Права
    print("Шаг 1: Проверка прав администратора...")
    if is_admin():
        print("✅ Права администратора: ДА")
    else:
        print("❌ Права администратора: НЕТ")
        print("   Запустите программу от имени администратора!")
        return 1
        
    # 2. pydivert
    print("\nШаг 2: Проверка библиотеки pydivert...")
    if pydivert is None:
        print("❌ pydivert НЕ УСТАНОВЛЕН")
        print("   Выполните: pip install pydivert")
        return 1
    else:
        print("✅ pydivert: OK")
        
    # 3. DNS
    print("\nШаг 3: Проверка подмены DNS...")
    bad_dns = []
    resolved = 0
    for d in DNS_CHECK_DOMAINS:
        try:
            ip = socket.gethostbyname(d)
            resolved += 1
            if _ip_is_local(ip, True):
                bad_dns.append((d, ip))
        except Exception:
            pass
            
    if bad_dns:
        for d, ip in bad_dns:
            print(f"⚠ {d} -> {ip} (похоже на подмену DNS)")
        print("⚠ Смените DNS на 8.8.8.8 или 1.1.1.1")
    elif resolved == 0:
        print("⚠ Не удалось разрешить ни один домен (проверьте интернет)")
    else:
        print(f"✅ DNS работает нормально ({resolved}/{len(DNS_CHECK_DOMAINS)})")
        
    # 4. Firewall
    print("\nШаг 4: Проверка брандмауэра Windows...")
    try:
        res = subprocess.run(
            ['netsh', 'advfirewall', 'show', 'allprofiles'],
            capture_output=True, text=True, encoding='cp866', errors='ignore',
            creationflags=subprocess.CREATE_NO_WINDOW
        )
        out = res.stdout.upper()
        if "ON" in out or "ВКЛ" in out:
            print("⚠ Брандмауэр Windows включен.")
            print("   Если обход не работает, разрешите Python и PY-DPI в брандмауэре.")
        else:
            print("✅ Брандмауэр Windows выключен (или не блокирует).")
    except Exception as e:
        print(f"ℹ Не удалось проверить брандмауэр: {e}")
        
    # 5. WinDivert
    print(f"\nШаг 5: Тест драйвера WinDivert ({RT_TEST_DURATION_S} сек)...")
    cfg = DpiConfig()
    stop_ev = threading.Event()
    recv_q = queue.Queue(maxsize=RT_PACKET_QUEUE_MAX)
    n = 0
    w = None
    try:
        w = pydivert.WinDivert(cfg.windivert_filter)
        w.open()
    except Exception as e:
        print(f"❌ Ошибка открытия WinDivert: {e}")
        return 1
        
    print("Драйвер открыт. Пересылаю пакеты...")
    
    def receiver():
        while not stop_ev.is_set():
            try:
                packet = w.recv()
            except Exception:
                return

            try:
                recv_q.put(packet, timeout=0.3)
            except queue.Full:
                try:
                    w.send(packet)
                except Exception:
                    return

    rt = threading.Thread(
        target=receiver,
        daemon=True,
        name="pydpi-diagnose-receiver",
    )
    rt.start()

    try:
        deadline = time.monotonic() + RT_TEST_DURATION_S

        while time.monotonic() < deadline:
            try:
                packet = recv_q.get(timeout=0.2)
                w.send(packet)
                n += 1
            except queue.Empty:
                continue
            except Exception as e:
                print(f"⚠ Ошибка пересылки пакета: {e}")

    finally:
        stop_ev.set()

        # Пересылаем пакеты, уже находящиеся в очереди.
        while True:
            try:
                packet = recv_q.get_nowait()
            except queue.Empty:
                break

            try:
                w.send(packet)
                n += 1
            except Exception as e:
                print(f"⚠ Ошибка пересылки пакета: {e}")

        # Закрытие WinDivert должно разблокировать recv().
        try:
            w.close()
        except OSError as e:
            print(f"⚠ Ошибка закрытия WinDivert: {e}")
        except Exception as e:
            print(f"⚠ Неожиданная ошибка закрытия WinDivert: {e}")

        rt.join(timeout=2.0)

        if rt.is_alive():
            print("⚠ Поток приёма пакетов не завершился за 2 секунды.")

        if n > 0:
            print(f"✅ Тест пройден: успешно переслано {n} пакетов")
        else:
            print("⚠ Тест завершён, но переслано 0 пакетов. Нет трафика?")

    print("\n=== Диагностика завершена ===")
    return 0


def cmd_auto(args):
    """Авто-подбор режима (как в GUI) с перебором TTL для fake-режимов"""
    import socket
    import ssl

    if pydivert is None:
        print("!! pydivert не установлен")
        return 2
    if not is_admin():
        print("!! Нужны права администратора.")
        return 1

    print("=== Запуск авто-подбора ===")
    print("⚠ Не используйте браузер во время теста\n")

    modes = AUTO_TEST_MODES
    results = {}
    target_host = AUTO_TEST_HOST
    test_domains = [AUTO_TEST_HOST] + AUTO_TEST_CDN_DOMAINS
    critical_hosts = AUTO_TEST_CRITICAL_HOSTS

    cfg = DpiConfig()
    start_mode = modes[0]
    engine = DpiBypass(
        domains=test_domains,
        mode=start_mode,
        log_cb=lambda x: None,
        config=cfg,
    )

    t = threading.Thread(target=engine.run, daemon=True)
    t.start()

    try:
        print("Инициализация драйвера WinDivert...")
        time.sleep(AUTO_TEST_INIT_DELAY)

        for mode in modes:
            engine.mode = mode
            is_fake = mode.startswith("fake")
            ttls = AUTO_TEST_TTLS if is_fake else (None,)

            for ttl in ttls:
                if ttl is not None:
                    engine.cfg = replace(engine.cfg, fake_ttl=ttl)
                    print(f"\nТестирую: {mode} (TTL={ttl})...")
                else:
                    print(f"\nТестирую: {mode}...")

                time.sleep(AUTO_TEST_SWITCH_DELAY)

                success = True
                elapsed = 0.0

                for host in critical_hosts:
                    try:
                        t0 = time.time()
                        context = ssl.create_default_context()
                        with socket.create_connection(  # noqa: SIM117
                            (host, 443), timeout=AUTO_TEST_TIMEOUT
                        ) as sock:
                            with context.wrap_socket(
                                sock, server_hostname=host
                            ):
                                elapsed += time.time() - t0
                    except Exception:
                        success = False
                        break

                if success:
                    key = (mode, ttl)
                    print(
                        f"✅ {mode}"
                        + (f" TTL={ttl}" if ttl is not None else "")
                        + f" работает! (Время: {elapsed:.2f} сек)"
                    )
                    results[key] = elapsed
                    if is_fake:
                        break  # нашли рабочий TTL — не гоняем остальные
                else:
                    print("❌ не сработал.")
    finally:
        engine.stop()
        t.join(timeout=2)

    if t.is_alive():
        print("⚠ Движок не завершился за отведённое время.")
        return 1

    if not results:
        print("\n⚠ Ни один режим не смог подключиться.")
        print("Возможно, нет интернета или включен VPN.")
    else:
        best_key = min(results, key=results.get)
        best_mode, best_ttl = best_key
        best_time = results[best_key]

        suffix = f" (TTL={best_ttl})" if best_ttl is not None else ""
        print(f"\n🏆 Лучший режим: {best_mode}{suffix} ({best_time:.2f} сек)")

        cmd_str = f"pydpi.py start --mode {best_mode}"
        if best_ttl is not None:
            cmd_str += f" --ttl {best_ttl}"
        print(f"Используйте его: {cmd_str}")

    return 0


def cmd_start(args):
    """Запуск обхода из CLI"""
    if pydivert is None:
        print("!! pydivert не установлен: pip install pydivert")
        return 2
    if not is_admin():
        print("!! Нужны права администратора. Запусти от имени администратора.")
        return 1

    domains = load_domains(args)
    if not domains and not args.all:
        print("!! Список доменов пуст. Укажи --domains-file или --all.")
        return 2

    cfg = build_config(args)
    verbose = not args.quiet

    def log(msg):
        if verbose:
            ts = time.strftime("%H:%M:%S")
            print(f"[{ts}] {msg}", flush=True)

    stop = threading.Event()

    def on_signal(signum, frame):
        log("Сигнал — остановка")
        stop.set()

    try:
        signal.signal(signal.SIGINT, on_signal)
        signal.signal(signal.SIGTERM, on_signal)
    except Exception:
        pass

    engine = DpiBypass(
        domains=domains,
        mode=args.mode,
        log_cb=log,
        done_cb=lambda: stop.set(),
        config=cfg,
        bypass_all=args.all,
    )

    log(f"Доменов: {len(domains)}"
        f"{' + обход всего' if args.all else ''}")
    if args.all:
        log("⚠ РЕЖИМ: обход всего включён — может ломать "
            "отдельные сайты и замедлять трафик")
    log(f"Split: {cfg.split_pos}, TTL={cfg.fake_ttl}, "
        f"repeats={cfg.fake_repeats}, badsum={cfg.fake_badsum}")

    if cfg.fake_ttl > 6 and args.mode.startswith("fake"):
        log("⚠ TTL > 6: только если и DPI, и сервер далеко. "
            "При близком сервере (CDN, VPN, кэш) фейк долетит "
            "и может сломать соединение.")
        
    if cfg.fake_repeats > 3 and args.mode.startswith("fake"):
        log("⚠ Fake-повторы > 3. Много фейков подряд на одно соединение "
            "нагружает сеть и делает трафик заметнее для DPI. "
            "Если обход и так работает — лучше поставить 2–3.")

    t = threading.Thread(target=engine.run, daemon=True, name="pydpi-main")
    t.start()

    try:
        while not stop.is_set() and t.is_alive():
            stop.wait(0.5)
    except KeyboardInterrupt:
        log("Ctrl+C — остановка")

    engine.stop()
    t.join(timeout=RT_WORKER_JOIN_TIMEOUT_S + RT_RECV_JOIN_TIMEOUT_S + 1.0)

    stopped = not t.is_alive()

    if not stopped:
        log("⚠ Движок не завершился за отведённое время.")

    s = engine.get_stats()
    print(f"Итог: пакетов={s['bypassed']:,}, байт={s['bytes']:,}")

    return 0 if stopped else 1


def build_parser():
    """Создает парсер аргументов для CLI"""
    p = argparse.ArgumentParser(
        prog="pydpi",
        description="PY-DPI CLI — обход DPI-блокировок (Windows).",
    )
    p.add_argument("--version", action="version",
                version=f"{APP_TITLE} {APP_VERSION}")
    sub = p.add_subparsers(dest="cmd", required=True)

    def add_common(sp):
        sp.add_argument("--mode", choices=MODES, default="disorder")
        sp.add_argument("--split", choices=MODES_SPLIT, default="midsld")
        sp.add_argument("--ttl", type=int, default=3,
                        choices=range(TTL_MIN, TTL_MAX + 1))
        sp.add_argument("--repeats", type=int, default=1,
                        choices=range(FAKE_REPEATS_MIN, FAKE_REPEATS_MAX + 1))
        sp.add_argument("--no-badsum", action="store_true",
                        help="не портить контрольную сумму фейка")

    sp = sub.add_parser("start", help="запустить обход")
    add_common(sp)
    sp.add_argument("--domains-file",
                    help="файл со списком доменов (по одному в строке)")
    sp.add_argument("--no-defaults", action="store_true",
                    help="не использовать встроенный список доменов")
    sp.add_argument("--all", action="store_true",
                    help="обход всех соединений (осторожно!)")
    sp.add_argument("--quiet", action="store_true",
                    help="меньше логов")
    sp.set_defaults(func=cmd_start)

    sp = sub.add_parser("diagnose", help="полная диагностика (права, драйвер, DNS, фаервол)")
    sp.set_defaults(func=cmd_diagnose)

    sp = sub.add_parser("auto", help="авто-подбор лучшего режима обхода")
    sp.set_defaults(func=cmd_auto)

    sp = sub.add_parser("dns", help="проверка DNS на подмену")
    sp.set_defaults(func=cmd_dns)

    sp = sub.add_parser("list-modes", help="показать режимы и примеры")
    sp.set_defaults(func=cmd_list_modes)

    return p


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args) or 0
    except KeyboardInterrupt:
        print("\nПрервано пользователем")
        return 130


if __name__ == "__main__":
    sys.exit(main())